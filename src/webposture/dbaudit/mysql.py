"""The KISA DBMS items judged for MySQL (the ones that target it).

Each check runs read-only statements through a :class:`~webposture.dbaudit.client.DbClient`.
No password hash is read: D-08 reads the authentication plugin name and D-01 reads only
whether an authentication string is set, never the string itself. Items that rest on
operational policy, a version comparison, the OS process owner, or file permissions a
connection cannot see are left "needs review" with the facts that were read.
"""

from __future__ import annotations

from collections.abc import Callable

from webposture.dbaudit.client import DbClient
from webposture.dbaudit.model import DbFinding, finding, review
from webposture.i18n import tr
from webposture.serverside.model import ItemStatus

# Authentication plugins that store a password hash in the server.
_PASSWORD_PLUGINS = frozenset({"mysql_native_password", "caching_sha2_password", "sha256_password"})
# The plugins the guide treats as safe (SHA-256 based). mysql_native_password is SHA-1.
_STRONG_PLUGINS = frozenset({"caching_sha2_password", "sha256_password"})


def _pass(code: str, summary: str, evidence: list[str] | None = None) -> DbFinding:
    return finding(code, ItemStatus.PASS, summary, evidence)


def _fail(code: str, summary: str, evidence: list[str] | None = None) -> DbFinding:
    return finding(code, ItemStatus.FAIL, summary, evidence)


def d01_default_accounts(client: DbClient) -> DbFinding:
    """D-01: accounts that use a password plugin must have a password set."""
    rows = client.rows(
        "/* d01_users */ SELECT user, host, plugin, LENGTH(authentication_string) > 0 "
        "FROM mysql.user ORDER BY user, host"
    )
    empty = [f"{r[0]}@{r[1]}" for r in rows if str(r[2]) in _PASSWORD_PLUGINS and not r[3]]
    if empty:
        return _fail(
            "D-01",
            tr(
                f"비밀번호가 없는 계정이 있습니다: {', '.join(empty)}",
                f"Accounts with no password: {', '.join(empty)}",
            ),
            [f"{name}: no password" for name in empty],
        )
    return _pass(
        "D-01",
        tr(
            "비밀번호 플러그인을 쓰는 계정에 모두 비밀번호가 설정돼 있습니다(복잡도는 연결로는 "
            "확인하지 못합니다).",
            "Every account that uses a password plugin has a password set (complexity cannot "
            "be checked over a connection).",
        ),
        [f"{r[0]}@{r[1]} ({r[2]})" for r in rows],
    )


def d02_unnecessary_accounts(client: DbClient) -> DbFinding:
    """D-02: whether an account is unused is an operator's judgment; list the accounts."""
    rows = client.rows("/* d02_users */ SELECT user, host FROM mysql.user ORDER BY user, host")
    names = [f"{r[0]}@{r[1]}" for r in rows]
    return review(
        "D-02",
        tr(
            "쓰지 않는 계정이 있는지는 담당자가 판단해야 합니다. 계정 목록을 함께 봅니다.",
            "Whether any account is unused is for the operator to judge; the accounts are listed.",
        ),
        names,
    )


def d03_password_policy(client: DbClient) -> DbFinding:
    """D-03: a password-validation policy must be in force. The real lifetime value is read,
    not assumed (the guide's stated default is out of date)."""
    variables = client.rows("/* d03_validate */ SHOW VARIABLES LIKE 'validate_password%'")
    settings = {str(r[0]): str(r[1]) for r in variables}
    lifetime_rows = client.rows(
        "/* d03_lifetime */ SHOW VARIABLES LIKE 'default_password_lifetime'"
    )
    lifetime = {str(r[0]): str(r[1]) for r in lifetime_rows}
    policy = settings.get("validate_password.policy") or settings.get("validate_password_policy")
    length = settings.get("validate_password.length") or settings.get("validate_password_length")
    evidence = [f"{k}={v}" for k, v in {**settings, **lifetime}.items()]
    if not settings:
        return _fail(
            "D-03",
            tr(
                "비밀번호 복잡도 정책(validate_password)이 설정돼 있지 않습니다.",
                "No password-complexity policy (validate_password) is in force.",
            ),
            evidence,
        )
    if policy and policy.upper() == "LOW":
        return _fail(
            "D-03",
            tr(
                "validate_password 정책이 LOW입니다. 길이만 보고 문자 종류를 보지 않습니다.",
                "The validate_password policy is LOW; it checks length only, not character "
                "classes.",
            ),
            evidence,
        )
    try:
        short = length is not None and int(length) < 8
    except ValueError:
        short = False
    if short:
        return _fail(
            "D-03",
            tr(
                f"validate_password 최소 길이가 {length}로 8자 미만입니다.",
                f"The validate_password minimum length is {length}, under 8.",
            ),
            evidence,
        )
    return _pass(
        "D-03",
        tr(
            "비밀번호 복잡도 정책이 적용돼 있습니다. 사용 기간(default_password_lifetime)은 기관 "
            "정책과 맞는지 확인하세요.",
            "A password-complexity policy is in force; confirm the lifetime "
            "(default_password_lifetime) matches site policy.",
        ),
        evidence,
    )


def d04_admin_privileges(client: DbClient) -> DbFinding:
    """D-04: who holds SUPER is an operator's judgment; list the holders."""
    rows = client.rows(
        "/* d04_super */ SELECT grantee FROM information_schema.user_privileges "
        "WHERE privilege_type = 'SUPER' ORDER BY grantee"
    )
    holders = [str(r[0]) for r in rows]
    return review(
        "D-04",
        tr(
            f"SUPER 권한을 가진 계정이 {len(holders)}개입니다. 꼭 필요한 계정에만 있는지 "
            "담당자가 확인하세요.",
            f"{len(holders)} accounts hold SUPER; confirm with the operator that only the "
            "accounts that need it have it.",
        ),
        holders,
    )


def d06_per_user_accounts(client: DbClient) -> DbFinding:
    """D-06: whether accounts are shared is an operator's judgment."""
    return review(
        "D-06",
        tr(
            "공용 계정 없이 사용자마다 계정을 쓰는지는 담당자가 확인해야 합니다.",
            "Whether each user has a separate account rather than a shared one is for the "
            "operator to confirm.",
        ),
    )


def d07_run_as_root(client: DbClient) -> DbFinding:
    """D-07: the OS account that runs mysqld cannot be read over a connection."""
    return review(
        "D-07",
        tr(
            "DBMS를 실행하는 OS 계정은 연결로는 확인할 수 없습니다. 서버에서 `ps -ef`로 mysqld가 "
            "root가 아닌 전용 계정(mysql)으로 실행되는지 확인하세요.",
            "The OS account that runs the DBMS cannot be read over a connection; on the server "
            "confirm with `ps -ef` that mysqld runs as a dedicated non-root account (mysql).",
        ),
    )


def d08_hash_algorithm(client: DbClient) -> DbFinding:
    """D-08: accounts must use a SHA-256 plugin; mysql_native_password (SHA-1) fails."""
    rows = client.rows(
        "/* d08_plugins */ SELECT plugin, count(*) FROM mysql.user "
        "WHERE LENGTH(authentication_string) > 0 GROUP BY plugin"
    )
    weak = [
        str(r[0])
        for r in rows
        if str(r[0]) in _PASSWORD_PLUGINS and str(r[0]) not in _STRONG_PLUGINS
    ]
    evidence = [f"{r[0]}: {r[1]}" for r in rows]
    if weak:
        return _fail(
            "D-08",
            tr(
                f"SHA-1 기반 플러그인을 쓰는 계정이 있습니다: {', '.join(sorted(set(weak)))}. "
                "caching_sha2_password로 바꾸세요.",
                f"Accounts use a SHA-1 based plugin: {', '.join(sorted(set(weak)))}; move them "
                "to caching_sha2_password.",
            ),
            evidence,
        )
    return _pass(
        "D-08",
        tr(
            "비밀번호가 SHA-256 기반 플러그인으로 저장됩니다.",
            "Passwords are stored with a SHA-256 based plugin.",
        ),
        evidence,
    )


def d10_remote_access(client: DbClient) -> DbFinding:
    """D-10: no account may be allowed from any host (host = '%')."""
    rows = client.rows(
        "/* d10_any_host */ SELECT user, host FROM mysql.user WHERE host = '%' ORDER BY user"
    )
    any_host = [f"{r[0]}@{r[1]}" for r in rows]
    if any_host:
        return _fail(
            "D-10",
            tr(
                f"어느 주소에서나 접속할 수 있는 계정이 있습니다: {', '.join(any_host)}. host를 "
                "특정 IP로 좁히세요.",
                f"Accounts allow connections from any host: {', '.join(any_host)}; narrow host "
                "to specific IPs.",
            ),
            any_host,
        )
    return _pass(
        "D-10",
        tr(
            "host가 '%'인 계정이 없습니다.",
            "No account is allowed from any host.",
        ),
    )


def d11_system_tables(client: DbClient) -> DbFinding:
    """D-11: grants on the mysql schema to non-admin accounts are an operator's judgment."""
    rows = client.rows(
        "/* d11_mysql_grants */ SELECT grantee, privilege_type "
        "FROM information_schema.schema_privileges WHERE table_schema = 'mysql' "
        "ORDER BY grantee LIMIT 50"
    )
    grants = [f"{r[0]} {r[1]}" for r in rows]
    return review(
        "D-11",
        tr(
            "mysql 스키마(시스템 테이블)에 접근 권한을 가진 계정이 DBA뿐인지 담당자가 확인하세요.",
            "The operator should confirm that only DBAs have access to the mysql schema (the "
            "system tables).",
        ),
        grants,
    )


def d14_file_permissions(client: DbClient) -> DbFinding:
    """D-14: file permissions cannot be read over a connection; point to the data directory."""
    datadir = client.scalar("/* d14_datadir */ SELECT @@datadir")
    return review(
        "D-14",
        tr(
            "설정 파일 권한은 연결로는 확인할 수 없습니다. 서버에서 my.cnf를 600 또는 640으로 "
            "두었는지 확인하세요.",
            "File permissions cannot be checked over a connection; on the server confirm that "
            "my.cnf is 600 or 640.",
        ),
        [f"datadir={datadir}"] if datadir else None,
    )


def d21_grant_option(client: DbClient) -> DbFinding:
    """D-21: accounts holding GRANT OPTION directly are an operator's judgment; list them."""
    rows = client.rows(
        "/* d21_grant_priv */ SELECT user, host FROM mysql.user WHERE Grant_priv = 'Y' "
        "ORDER BY user, host"
    )
    holders = [f"{r[0]}@{r[1]}" for r in rows]
    return review(
        "D-21",
        tr(
            "GRANT OPTION을 직접 가진 계정이 있는지 확인하고, 관리자 계정을 빼고 일반 계정에는 "
            "Role을 통해서만 부여됐는지 담당자가 판단하세요.",
            "The operator should check which accounts hold GRANT OPTION directly and confirm "
            "that, apart from admin accounts, it is granted to ordinary accounts only through a "
            "role.",
        ),
        holders,
    )


def d25_patches(client: DbClient) -> DbFinding:
    """D-25: whether the version carries the latest patch is a comparison the operator makes."""
    version = client.scalar("/* d25_version */ SELECT VERSION()")
    return review(
        "D-25",
        tr(
            f"서버 버전은 {version}입니다. 벤더의 최신 버전과 비교해 보안 패치가 적용됐는지 "
            "확인하세요.",
            f"The server version is {version}; compare it with the vendor's latest to confirm "
            "the security patch is applied.",
        ),
        [f"version={version}"],
    )


CHECKS: dict[str, Callable[[DbClient], DbFinding]] = {
    "D-01": d01_default_accounts,
    "D-02": d02_unnecessary_accounts,
    "D-03": d03_password_policy,
    "D-04": d04_admin_privileges,
    "D-06": d06_per_user_accounts,
    "D-07": d07_run_as_root,
    "D-08": d08_hash_algorithm,
    "D-10": d10_remote_access,
    "D-11": d11_system_tables,
    "D-14": d14_file_permissions,
    "D-21": d21_grant_option,
    "D-25": d25_patches,
}

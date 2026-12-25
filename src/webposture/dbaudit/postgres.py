"""The KISA DBMS items judged for PostgreSQL (D-01 to D-26, the ones that target it).

Each check runs read-only queries through a :class:`~webposture.dbaudit.client.DbClient` and
returns one finding. No password hash is ever selected: where a hash matters (D-08) only a
boolean "is it a SCRAM hash" is read, never the hash itself. Items that rest on operational
policy, on a version comparison, or on file permissions that a connection cannot see are left
"needs review" with the facts that were read.
"""

from __future__ import annotations

from collections.abc import Callable

from webposture.dbaudit.client import DbClient
from webposture.dbaudit.model import DbFinding, finding, review
from webposture.i18n import tr
from webposture.serverside.model import ItemStatus


def _pass(code: str, summary: str, evidence: list[str] | None = None) -> DbFinding:
    return finding(code, ItemStatus.PASS, summary, evidence)


def _fail(code: str, summary: str, evidence: list[str] | None = None) -> DbFinding:
    return finding(code, ItemStatus.FAIL, summary, evidence)


def d01_default_accounts(client: DbClient) -> DbFinding:
    """D-01: every login role has a password set (strength is not checkable over a connection)."""
    rows = client.rows(
        "/* d01_login_roles */ SELECT rolname, rolpassword IS NOT NULL "
        "FROM pg_authid WHERE rolcanlogin ORDER BY rolname"
    )
    without = [str(r[0]) for r in rows if not r[1]]
    if without:
        return _fail(
            "D-01",
            tr(
                f"비밀번호가 없는 로그인 계정이 있습니다: {', '.join(without)}",
                f"Login roles with no password: {', '.join(without)}",
            ),
            [f"{name}: no password" for name in without],
        )
    return _pass(
        "D-01",
        tr(
            "모든 로그인 계정에 비밀번호가 설정돼 있습니다(복잡도는 연결로는 확인하지 못합니다).",
            "Every login role has a password set (complexity cannot be checked over a connection).",
        ),
        [f"{r[0]}: password set" for r in rows],
    )


def d02_unnecessary_accounts(client: DbClient) -> DbFinding:
    """D-02: whether an account is unused is an operator's judgment; list the login roles."""
    rows = client.rows(
        "/* d02_roles */ SELECT rolname FROM pg_authid WHERE rolcanlogin ORDER BY rolname"
    )
    names = [str(r[0]) for r in rows]
    return review(
        "D-02",
        tr(
            "쓰지 않는 계정이 있는지는 담당자가 판단해야 합니다. 로그인 계정 목록을 함께 봅니다.",
            "Whether any account is unused is for the operator to judge; the login roles are "
            "listed.",
        ),
        names,
    )


def d03_password_policy(client: DbClient) -> DbFinding:
    """D-03: PostgreSQL core has no password lifetime or complexity feature."""
    return review(
        "D-03",
        tr(
            "PostgreSQL 코어에는 비밀번호 사용 기간·복잡도 기능이 없습니다. passwordcheck 같은 "
            "확장과 기관 정책으로 확인하세요.",
            "PostgreSQL core has no password lifetime or complexity feature; confirm with an "
            "extension such as passwordcheck and with site policy.",
        ),
    )


def d04_admin_privileges(client: DbClient) -> DbFinding:
    """D-04: who should be a superuser is an operator's judgment; list the superusers."""
    rows = client.rows(
        "/* d04_superusers */ SELECT rolname FROM pg_authid WHERE rolsuper ORDER BY rolname"
    )
    supers = [str(r[0]) for r in rows]
    return review(
        "D-04",
        tr(
            f"슈퍼유저가 {len(supers)}개입니다. 꼭 필요한 계정에만 있는지 담당자가 확인하세요.",
            f"There are {len(supers)} superusers; confirm with the operator that only the "
            "accounts that need it have it.",
        ),
        supers,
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


def d08_hash_algorithm(client: DbClient) -> DbFinding:
    """D-08: password hashing must be SCRAM-SHA-256; md5 hashes fail. The hash is never read."""
    encryption = client.scalar("/* d08_password_encryption */ SHOW password_encryption")
    # Read only whether each stored hash is a SCRAM hash, never the hash itself.
    rows = client.rows(
        "/* d08_hash_kinds */ SELECT rolpassword LIKE 'SCRAM-SHA-256%%', count(*) "
        "FROM pg_authid WHERE rolpassword IS NOT NULL GROUP BY 1"
    )
    md5 = sum(int(r[1]) for r in rows if not r[0])
    scram = sum(int(r[1]) for r in rows if r[0])
    enc = str(encryption or "").lower()
    if enc and enc != "scram-sha-256":
        return _fail(
            "D-08",
            tr(
                f"password_encryption이 {encryption}입니다. scram-sha-256을 써야 합니다.",
                f"password_encryption is {encryption}; it should be scram-sha-256.",
            ),
            [f"password_encryption={encryption}"],
        )
    if md5:
        return _fail(
            "D-08",
            tr(
                f"아직 md5 해시를 쓰는 계정이 {md5}개 있습니다. 비밀번호를 다시 설정해 "
                "scram-sha-256으로 바꾸세요.",
                f"{md5} roles still use md5 password hashes; reset their passwords to move them "
                "to scram-sha-256.",
            ),
            [f"password_encryption={encryption}", f"md5 roles={md5}"],
        )
    return _pass(
        "D-08",
        tr(
            "비밀번호 해시가 scram-sha-256입니다.",
            "Password hashing uses scram-sha-256.",
        ),
        [f"password_encryption={encryption}", f"scram roles={scram}"],
    )


def d10_remote_access(client: DbClient) -> DbFinding:
    """D-10: host rules in pg_hba must not open the server to every address."""
    listen = client.scalar("/* d10_listen */ SHOW listen_addresses")
    rows = client.rows(
        "/* d10_hba */ SELECT type, address, auth_method FROM pg_hba_file_rules "
        "WHERE type IN ('host', 'hostssl', 'hostnossl')"
    )
    broad = [
        r
        for r in rows
        if str(r[1]) in {"0.0.0.0/0", "::0/0", "::/0", "all"} and str(r[2]) != "reject"
    ]
    if broad:
        return _fail(
            "D-10",
            tr(
                "모든 주소에서 접속할 수 있는 host 규칙이 pg_hba에 있습니다. 허용 IP를 좁히세요.",
                "pg_hba has host rules open to every address; narrow them to the allowed IPs.",
            ),
            [f"{r[0]} {r[1]} {r[2]}" for r in broad],
        )
    return _pass(
        "D-10",
        tr(
            "접속이 특정 주소로 제한돼 있습니다.",
            "Access is limited to specific addresses.",
        ),
        [f"listen_addresses={listen}", *[f"{r[0]} {r[1]} {r[2]}" for r in rows][:5]],
    )


def d11_system_tables(client: DbClient) -> DbFinding:
    """D-11: catalog grants to non-DBA roles are an operator's judgment (PUBLIC reads catalogs
    by design); list any explicit grant on the system schemas to a role other than PUBLIC."""
    rows = client.rows(
        "/* d11_sys_grants */ SELECT grantee, table_schema, table_name, privilege_type "
        "FROM information_schema.role_table_grants "
        "WHERE table_schema IN ('pg_catalog', 'information_schema') "
        "AND grantee NOT IN ('PUBLIC') ORDER BY grantee, table_name LIMIT 50"
    )
    extra = [f"{r[0]} {r[3]} {r[1]}.{r[2]}" for r in rows]
    return review(
        "D-11",
        tr(
            "PostgreSQL은 시스템 카탈로그를 기본으로 PUBLIC에 읽기 허용합니다. DBA 외 계정에 "
            "추가로 부여된 권한이 있는지 담당자가 확인하세요.",
            "PostgreSQL grants read on the system catalogs to PUBLIC by design; the operator "
            "should confirm whether any extra grant was given to a role other than a DBA.",
        ),
        extra,
    )


def d14_file_permissions(client: DbClient) -> DbFinding:
    """D-14: file permissions cannot be read over a connection; point to the data directory."""
    datadir = client.scalar("/* d14_datadir */ SHOW data_directory")
    return review(
        "D-14",
        tr(
            f"설정·데이터 파일의 권한은 연결로는 확인할 수 없습니다. 서버에서 {datadir} 아래의 "
            "postgresql.conf·pg_hba.conf·pg_ident.conf·로그를 640 이하로 두었는지 확인하세요.",
            f"File permissions cannot be checked over a connection; on the server confirm that "
            f"postgresql.conf, pg_hba.conf, pg_ident.conf and the logs under {datadir} are 640 "
            "or stricter.",
        ),
        [f"data_directory={datadir}"],
    )


def d20_object_owners(client: DbClient) -> DbFinding:
    """D-20: which non-superuser owners are legitimate is an operator's judgment; count them."""
    rows = client.rows(
        "/* d20_nonsuper_owners */ SELECT n.nspname, count(*) "
        "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "JOIN pg_authid a ON a.oid = c.relowner "
        "WHERE c.relkind IN ('r', 'v', 'm', 'S') AND NOT a.rolsuper "
        "AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
        "GROUP BY n.nspname ORDER BY n.nspname LIMIT 50"
    )
    owned = [f"{r[0]}: {r[1]} objects" for r in rows]
    return review(
        "D-20",
        tr(
            "슈퍼유저가 아닌 계정이 소유한 객체가 있는지 확인하고, 응용 프로그램 관리자 계정 등 "
            "정당한 소유자인지 담당자가 판단하세요.",
            "Objects owned by non-superuser roles exist; the operator should judge whether each "
            "owner (for example an application admin account) is legitimate.",
        ),
        owned,
    )


def d25_patches(client: DbClient) -> DbFinding:
    """D-25: whether the version carries the latest patch is a comparison the operator makes."""
    version = client.scalar("/* d25_version */ SHOW server_version")
    return review(
        "D-25",
        tr(
            f"서버 버전은 {version}입니다. 벤더의 최신 버전과 비교해 보안 패치가 적용됐는지 "
            "확인하세요.",
            f"The server version is {version}; compare it with the vendor's latest to confirm "
            "the security patch is applied.",
        ),
        [f"server_version={version}"],
    )


def d26_audit_logging(client: DbClient) -> DbFinding:
    """D-26: logging settings are read; whether the policy is met is an operator's judgment."""
    collector = client.scalar("/* d26_collector */ SHOW logging_collector")
    statement = client.scalar("/* d26_log_statement */ SHOW log_statement")
    connections = client.scalar("/* d26_log_connections */ SHOW log_connections")
    evidence = [
        f"logging_collector={collector}",
        f"log_statement={statement}",
        f"log_connections={connections}",
    ]
    return review(
        "D-26",
        tr(
            "감사 로그 저장 정책이 있고 실제로 적용되는지는 담당자가 확인해야 합니다. 현재 로깅 "
            "설정을 함께 봅니다.",
            "Whether an audit-logging policy exists and is actually applied is for the operator "
            "to confirm; the current logging settings are listed.",
        ),
        evidence,
    )


CHECKS: dict[str, Callable[[DbClient], DbFinding]] = {
    "D-01": d01_default_accounts,
    "D-02": d02_unnecessary_accounts,
    "D-03": d03_password_policy,
    "D-04": d04_admin_privileges,
    "D-06": d06_per_user_accounts,
    "D-08": d08_hash_algorithm,
    "D-10": d10_remote_access,
    "D-11": d11_system_tables,
    "D-14": d14_file_permissions,
    "D-20": d20_object_owners,
    "D-25": d25_patches,
    "D-26": d26_audit_logging,
}

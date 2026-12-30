"""Tomcat: read ``conf/server.xml``, ``conf/web.xml``, ``conf/tomcat-users.xml`` and the
context files, and judge the guide items from them."""

from __future__ import annotations

import glob
import itertools
import os
import re
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final
from xml.etree import ElementTree

from webposture import confine
from webposture.i18n import tr
from webposture.serverside import files
from webposture.serverside.model import (
    ItemStatus,
    ServerInfo,
    ServerKind,
    Verdict,
    cut,
    hold_back,
)
from webposture.serverside.processes import Process, tomcat_processes

MAX_BYTES = 5_000_000
MAX_APPS = 500
MAX_LOG_FILES = 5000

DEFAULT_BASES = (
    "/opt/tomcat",
    "/usr/local/tomcat",
    "/usr/share/tomcat",
    "/var/lib/tomcat",
)
_BASE_PATTERNS = ("/opt/tomcat*", "/opt/apache-tomcat*", "/usr/share/tomcat*", "/var/lib/tomcat*")

UNIT_DIRECTORIES = (
    "/etc/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
)

DEFAULT_ACCOUNT_NAMES = frozenset(
    {"tomcat", "admin", "manager", "administrator", "root", "both", "role1"}
)
"""Account names the guide calls default (tomcat, admin), the sample names of
``tomcat-users.xml`` and a few names that are as easy to guess."""

SAMPLE_APPS = ("docs", "examples")
ADMIN_APPS = ("manager", "host-manager")

WEAK_PASSWORDS = frozenset(
    {"<must-be-changed>", "tomcat", "s3cret", "admin", "password", "changeit", "manager"}
)

_STRONG = re.compile(r"^(SHA-?(256|384|512)(/\d+)?|SHA3-\d+|PBKDF2.*)$", re.IGNORECASE)


class ConfigError(Exception):
    """A configuration file could not be read or is not well formed."""


def _name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


_INTERNAL_SUBSET = re.compile(rb"<!DOCTYPE[^>\[]*\[")


def read_xml(path: Path) -> ElementTree.Element:
    """The root element of an XML file. Files that define entities are refused.

    A document type declaration that only names a DTD, as the deployment descriptors of
    older applications have, is accepted: the parser does not fetch the DTD.
    """
    try:
        confine.check(path)
        if path.stat().st_size > MAX_BYTES:
            raise ConfigError(f"{path}: file is too large to be a configuration file")
        data = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"{path}: {exc.strerror or exc}") from exc
    wide = data.replace(b"\x00", b"") if b"\x00" in data[:4] else data  # UTF-16 or UTF-32
    if b"<!ENTITY" in wide or _INTERNAL_SUBSET.search(wide):
        # Entity definitions are the one part of XML that can make a parser read other
        # files or use unbounded memory. Tomcat's own files do not need them.
        raise ConfigError(f"{path}: XML with entity definitions is not read")
    try:
        return ElementTree.fromstring(data)
    except (ElementTree.ParseError, ValueError, LookupError) as exc:
        # ValueError and LookupError: an encoding the parser does not support.
        raise ConfigError(f"{path}: {exc}") from exc


def elements(root: ElementTree.Element, name: str) -> list[ElementTree.Element]:
    """Every element of that name, whatever its namespace."""
    return [item for item in root.iter() if _name(item.tag) == name]


def _child_text(parent: ElementTree.Element, name: str) -> list[str]:
    return [
        (child.text or "").strip() for child in parent if _name(child.tag) == name and child.text
    ]


def find_base() -> Path | None:
    """The Tomcat base directory, from the environment or a usual place."""
    candidates = [os.environ.get("CATALINA_BASE", ""), os.environ.get("CATALINA_HOME", "")]
    candidates += DEFAULT_BASES
    for pattern in _BASE_PATTERNS:
        candidates += sorted(glob.glob(pattern))
    for candidate in candidates:
        if candidate and (Path(candidate) / "conf" / "server.xml").is_file():
            return Path(candidate)
    return None


@dataclass(frozen=True)
class User:
    name: str
    password: str
    roles: tuple[str, ...]

    @property
    def is_admin(self) -> bool:
        return any(role.startswith(("manager", "admin")) for role in self.roles)


@dataclass
class Mapping:
    file: str
    servlet: str
    servlet_class: str
    patterns: tuple[str, ...]
    is_filter: bool = False


GAP_CODES: Final[dict[str, tuple[str, ...]]] = {
    "users": ("WEB-01", "WEB-02"),
    "user-file": ("WEB-01", "WEB-02", "WEB-03"),
    "web": ("WEB-05", "WEB-15", "WEB-19"),
    "descriptor": ("WEB-05", "WEB-19"),
    "application": ("WEB-05", "WEB-19", "WEB-06", "WEB-12", "WEB-13", "WEB-17", "WEB-23"),
    "context": ("WEB-06", "WEB-11", "WEB-12", "WEB-13", "WEB-17", "WEB-23", "WEB-26"),
    "paths": ("WEB-11", "WEB-14"),
}
"""The items that cannot pass when a file of each kind was not read."""


@dataclass
class Installation:
    """What was read from one Tomcat base directory."""

    base: Path
    home: Path
    files: list[str] = field(default_factory=list)
    server: ElementTree.Element | None = None
    contexts: list[tuple[str, ElementTree.Element]] = field(default_factory=list)
    """Every file that can hold ``<Context>`` settings, with its root element."""

    users: list[User] = field(default_factory=list)
    users_files: list[Path] = field(default_factory=list)
    """The user database files the configuration names, as far as they exist."""

    global_mappings: list[Mapping] = field(default_factory=list)
    app_mappings: list[Mapping] = field(default_factory=list)
    upload_locations: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    gaps: dict[str, list[str]] = field(default_factory=dict)
    """What was not read, by the kind of file (a key of :data:`GAP_CODES`)."""

    @property
    def conf(self) -> Path:
        return self.base / "conf"

    def expand(self, value: str) -> str:
        """The value with ``${catalina.base}`` and ``${catalina.home}`` filled in."""
        value = value.replace("${catalina.base}", str(self.base))
        return value.replace("${catalina.home}", str(self.home))

    def known(self, value: str) -> bool:
        """Whether the value is free of properties this inspection cannot fill in."""
        return "${" not in self.expand(value)

    def resolve(self, value: str) -> Path:
        path = Path(self.expand(value))
        return Path(os.path.normpath(path if path.is_absolute() else self.base / path))

    def hosts(self) -> list[ElementTree.Element]:
        return elements(self.server, "Host") if self.server is not None else []

    def app_base_values(self) -> list[str]:
        return [host.get("appBase", "webapps") for host in self.hosts()] or ["webapps"]

    def app_bases(self) -> list[Path]:
        """The application directories whose place is known."""
        values = [value for value in self.app_base_values() if self.known(value)]
        return list(dict.fromkeys(self.resolve(value) for value in values))

    def gap(self, kind: str, reason: str) -> None:
        self.gaps.setdefault(kind, []).append(reason)
        self.problems.append(reason)

    def gaps_for(self, code: str) -> list[str]:
        return [
            reason
            for kind, reasons in self.gaps.items()
            if code in GAP_CODES[kind]
            for reason in reasons
        ]


Declared = tuple[dict[str, str], dict[str, str]]
"""Servlet names and filter names of a descriptor, each with its class."""


def _declared(root: ElementTree.Element) -> Declared:
    classes = {}
    for servlet in elements(root, "servlet"):
        names = _child_text(servlet, "servlet-name")
        kinds = _child_text(servlet, "servlet-class")
        if names:
            classes[names[0]] = kinds[0] if kinds else ""
    filters = {}
    for item in elements(root, "filter"):
        names = _child_text(item, "filter-name")
        kinds = _child_text(item, "filter-class")
        if names:
            filters[names[0]] = kinds[0] if kinds else ""
    return classes, filters


def _mappings(
    root: ElementTree.Element, file: str, inherited: Declared = ({}, {})
) -> tuple[list[Mapping], list[str]]:
    """The mappings of a descriptor.

    An application may map a servlet that only ``conf/web.xml`` declares, so the
    declarations of that file are passed in as ``inherited``.
    """
    own_classes, own_filters = _declared(root)
    classes = {**inherited[0], **own_classes}
    filters = {**inherited[1], **own_filters}
    found = []
    for mapping in elements(root, "servlet-mapping"):
        names = _child_text(mapping, "servlet-name")
        if names:
            patterns = tuple(_child_text(mapping, "url-pattern"))
            found.append(Mapping(file, names[0], classes.get(names[0], ""), patterns))
    for mapping in elements(root, "filter-mapping"):
        names = _child_text(mapping, "filter-name")
        if names:
            patterns = tuple(_child_text(mapping, "url-pattern"))
            found.append(Mapping(file, names[0], filters.get(names[0], ""), patterns, True))
    locations = [
        text
        for config in elements(root, "multipart-config")
        for text in _child_text(config, "location")
    ]
    return found, locations


def _user_file_names(found: Installation) -> list[str]:
    """The user files the configuration names. Empty when it names none."""
    names = []
    if found.server is not None:
        for resource in elements(found.server, "Resource"):
            kind = (resource.get("type") or "") + (resource.get("factory") or "")
            if "UserDatabase" in kind and resource.get("pathname"):
                names.append(resource.get("pathname") or "")
        for realm in elements(found.server, "Realm"):
            if _class(realm) == "MemoryRealm" and realm.get("pathname"):
                names.append(realm.get("pathname") or "")
    return list(dict.fromkeys(names))


def _roles(value: str | None) -> tuple[str, ...]:
    return tuple(role.strip() for role in (value or "").split(",") if role.strip())


def _read_users(root: ElementTree.Element) -> list[User]:
    groups = {
        group.get("groupname") or group.get("name") or "": _roles(group.get("roles"))
        for group in elements(root, "group")
    }
    users = []
    for user in elements(root, "user"):
        name = user.get("username") or user.get("name") or ""
        roles = list(_roles(user.get("roles")))
        for group in _roles(user.get("groups")):
            roles += groups.get(group, ())
        users.append(User(name, user.get("password") or "", tuple(dict.fromkeys(roles))))
    return users


def load(base: Path) -> Installation:
    """Read the configuration files under ``base``.

    Raises :class:`ConfigError` when ``conf/server.xml`` cannot be read. A problem with
    any other file is recorded as a gap, and the items that depend on that file cannot
    pass.
    """
    home = Path(os.environ.get("CATALINA_HOME", "") or base)
    if not (home / "lib").is_dir():
        home = base
    found = Installation(base=base, home=home)

    def optional(path: Path, kind: str) -> ElementTree.Element | None:
        try:
            os.stat(path)
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError as exc:
            # The file may be there: this account is not allowed to look.
            found.gap(kind, f"{path}: {exc.strerror or exc}")
            return None
        if not path.is_file():
            return None
        try:
            root = read_xml(path)
        except ConfigError as exc:
            found.gap(kind, str(exc))
            return None
        found.files.append(str(path))
        return root

    server_path = found.conf / "server.xml"
    found.server = read_xml(server_path)
    found.files.append(str(server_path))
    found.contexts.append((str(server_path), found.server))

    host_files = {*found.conf.glob("*/*/*.xml"), *found.conf.glob("*/*/context.xml.default")}
    for host in found.hosts():
        # A Host may keep its context files somewhere else.
        xml_base = host.get("xmlBase")
        if xml_base and found.known(xml_base):
            host_files |= {*found.resolve(xml_base).glob("*.xml")}
        elif xml_base:
            found.gap("context", f'<Host xmlBase="{xml_base}">')
    for path in (found.conf / "context.xml", *sorted(host_files)):
        root = optional(path, "context")
        if root is not None:
            found.contexts.append((str(path), root))

    for value in found.app_base_values():
        if not found.known(value):
            for kind in ("application", "paths"):
                found.gap(
                    kind,
                    tr(
                        f'appBase="{value}": 값을 알 수 없는 속성이 있어 위치를 알 수 없습니다',
                        f'appBase="{value}": its place is not known, a property has no value',
                    ),
                )
    apps: list[Path] = []
    for app_base in found.app_bases():
        try:
            confine.check(app_base)
            entries = sorted(app_base.iterdir())
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            for kind in ("application", "paths"):
                found.gap(kind, f"{app_base}: {exc.strerror or exc}")
            continue
        apps += [path for path in entries if path.is_dir()]
        packed = [
            path.name
            for path in entries
            if path.suffix == ".war" and not (app_base / path.stem).is_dir()
        ]
        for name in packed:
            found.gap(
                "application",
                tr(
                    f"{name}: 풀리지 않은 WAR 파일은 읽지 않습니다",
                    f"{name}: a WAR file that is not unpacked is not read",
                ),
            )
    # An application outside appBase, named by the docBase of a Context.
    for file, root in list(found.contexts):
        for context in root.iter():
            doc_base = context.get("docBase") if _name(context.tag) == "Context" else None
            if not doc_base:
                continue
            places = [found.resolve(doc_base)] if found.known(doc_base) else []
            if places and not Path(found.expand(doc_base)).is_absolute():
                places = [app_base / doc_base for app_base in found.app_bases()] + places
            unpacked = [place for place in places if place.is_dir()]
            if unpacked:
                apps.append(unpacked[0])
            else:
                found.gap(
                    "application",
                    tr(
                        f'{file} docBase="{doc_base}": 풀려 있는 디렉터리가 아니어서 '
                        "읽지 못했습니다",
                        f'{file} docBase="{doc_base}": not read, it is not an unpacked directory',
                    ),
                )
    apps = list(dict.fromkeys(apps))
    if len(apps) > MAX_APPS:
        found.gap(
            "application",
            tr(
                f"애플리케이션이 {len(apps)}개여서 처음 {MAX_APPS}개만 읽었습니다",
                f"there are {len(apps)} applications and only the first {MAX_APPS} were read",
            ),
        )
        apps = apps[:MAX_APPS]
    for app in apps:
        path = app / "META-INF" / "context.xml"
        root = optional(path, "context")
        if root is not None:
            found.contexts.append((str(path), root))

    named = _user_file_names(found)
    for name in named or ["conf/tomcat-users.xml"]:
        if not found.known(name):
            found.gap(
                "user-file",
                tr(
                    f'pathname="{name}": 값을 알 수 없는 속성이 있어 계정 파일을 찾지 못했습니다',
                    f'pathname="{name}": the user file was not found, a property has no value',
                ),
            )
            continue
        path = found.resolve(name)
        try:
            there = path.is_file()
        except OSError:
            there = True  # it cannot be looked at; reading it below records the gap
        if there:
            found.users_files.append(path)
        elif named:
            # The configuration names the file, so the accounts are somewhere unread.
            found.gap(
                "user-file",
                tr(
                    f"{path}: 설정이 가리키는 계정 파일이 없습니다",
                    f"{path}: the user file the configuration names does not exist",
                ),
            )
        users = optional(path, "users")
        if users is not None:
            found.users += _read_users(users)

    web_path = found.conf / "web.xml"
    web = optional(web_path, "web")
    inherited: Declared = ({}, {})
    if web is not None:
        inherited = _declared(web)
        found.global_mappings, locations = _mappings(web, str(web_path))
        found.upload_locations += locations
    for app in apps:
        path = app / "WEB-INF" / "web.xml"
        root = optional(path, "descriptor")
        if root is not None:
            mappings, locations = _mappings(root, str(path), inherited)
            found.app_mappings += mappings
            found.upload_locations += locations
    return found


def weak_reason(name: str, password: str) -> str | None:
    """Why a password does not meet the guide's rule, or ``None`` when it does.

    The rule: eight characters or more with three of the four kinds (upper case, lower
    case, digit, special character), or ten or more with two kinds; not the account name;
    no run of four characters in sequence or repeated.
    """
    if not password:
        return tr("비밀번호가 비어 있습니다", "the password is empty")
    lowered = password.lower()
    if lowered in WEAK_PASSWORDS:
        return tr("널리 알려진 기본 비밀번호입니다", "it is a well-known default password")
    if name and name.lower() in lowered:
        return tr("계정명이 들어 있습니다", "it contains the account name")
    kinds = sum(
        (
            any(char.islower() for char in password),
            any(char.isupper() for char in password),
            any(char.isdigit() for char in password),
            any(not char.isalnum() for char in password),
        )
    )
    if not ((len(password) >= 8 and kinds >= 3) or (len(password) >= 10 and kinds >= 2)):
        return tr(
            "길이와 문자 종류가 기준에 못 미칩니다(8자 이상 3종류 또는 10자 이상 2종류)",
            "its length and mix of character kinds fall short (8 or more with 3 kinds, or "
            "10 or more with 2 kinds)",
        )
    for index in range(len(password) - 3):
        run = [ord(char) for char in lowered[index : index + 4]]
        steps = {second - first for first, second in itertools.pairwise(run)}
        if steps in ({0}, {1}, {-1}):
            return tr(
                "같은 문자나 연속된 문자가 4자 이상 이어집니다",
                "it has four or more repeated or sequential characters in a row",
            )
    return None


def _verdict(code: str, status: ItemStatus, summary: str, evidence: list[str]) -> Verdict:
    return Verdict(
        code=code, server=ServerKind.TOMCAT, status=status, summary=summary, evidence=cut(evidence)
    )


def version(home: Path) -> str | None:
    """The ``server.info`` line of ``lib/catalina.jar``."""
    jar = home / "lib" / "catalina.jar"
    try:
        with zipfile.ZipFile(jar) as archive:
            info = archive.getinfo("org/apache/catalina/util/ServerInfo.properties")
            if info.file_size > 100_000:
                return None
            text = archive.read(info).decode("utf-8", "replace")
    except Exception:
        return None
    for line in text.splitlines():
        if line.startswith("server.info="):
            return line.split("=", 1)[1].strip() or None
    return None


# --- the items ---------------------------------------------------------------------------


def _realms(found: Installation) -> list[ElementTree.Element]:
    """Every ``<Realm>``: those of ``server.xml`` and those inside a Context file."""
    return [realm for _, root in found.contexts for realm in elements(root, "Realm")]


def _class(element: ElementTree.Element) -> str:
    return (element.get("className") or "").rsplit(".", 1)[-1]


_FILE_REALMS: Final = frozenset({"UserDatabaseRealm", "MemoryRealm"})


def _external_realms(found: Installation) -> list[str]:
    local = {"UserDatabaseRealm", "MemoryRealm", "LockOutRealm", "CombinedRealm", "NullRealm"}
    return sorted({_class(realm) for realm in _realms(found)} - local - {""})


def _algorithms(realm: ElementTree.Element) -> list[str]:
    """The digest algorithms a realm is configured with."""
    found = [realm.get("digest") or ""]
    for handler in elements(realm, "CredentialHandler"):
        if _class(handler) == "SecretKeyCredentialHandler":
            found.append(handler.get("algorithm") or "PBKDF2WithHmacSHA1")
        else:
            found.append(handler.get("algorithm") or "")
    return [value for value in found if value]


def _admins(found: Installation) -> list[User]:
    return [user for user in found.users if user.is_admin]


def _admin_line(user: User) -> str:
    return tr(
        f"계정 {user.name} (역할: {', '.join(user.roles)})",
        f"account {user.name} (roles: {', '.join(user.roles)})",
    )


def _no_admin(code: str, found: Installation) -> Verdict:
    external = _external_realms(found)
    if external:
        return _verdict(
            code,
            ItemStatus.REVIEW,
            tr(
                "tomcat-users.xml에는 관리자 역할의 계정이 없으나, 계정을 외부 저장소에서 "
                "읽는 Realm이 있습니다. 그 저장소의 관리자 계정을 확인하십시오.",
                "tomcat-users.xml has no account with an administrator role, but a Realm "
                "reads accounts from an external store. Check the administrator accounts "
                "in that store.",
            ),
            [f"Realm {name}" for name in external],
        )
    return _verdict(
        code,
        ItemStatus.PASS,
        tr(
            "관리자 역할(manager-*, admin-*)을 가진 계정이 없어 관리자 페이지에 로그인할 "
            "수 없습니다.",
            "No account has an administrator role (manager-*, admin-*), so nobody can log "
            "in to the administration pages.",
        ),
        [],
    )


def _account_names(found: Installation) -> Verdict:
    admins = _admins(found)
    if not admins:
        return _no_admin("WEB-01", found)
    default = [user for user in admins if user.name.lower() in DEFAULT_ACCOUNT_NAMES]
    if default:
        return _verdict(
            "WEB-01",
            ItemStatus.FAIL,
            tr(
                "관리자 역할의 계정이 기본 계정명이거나 추측하기 쉬운 이름입니다.",
                "An account with an administrator role has a default or easily guessed name.",
            ),
            [_admin_line(user) for user in default],
        )
    return _verdict(
        "WEB-01",
        ItemStatus.PASS,
        tr(
            "관리자 역할의 계정명이 기본 계정명이 아닙니다.",
            "No account with an administrator role has a default name.",
        ),
        [_admin_line(user) for user in admins],
    )


_DIGESTED: Final = re.compile(r"(?:[0-9a-fA-F]{32,}|[0-9a-fA-F]+\$\d+\$[0-9a-fA-F]+)\Z")
"""A stored credential as Tomcat's digest tools write it: hex, or ``salt$iterations$hash``."""


def _passwords(found: Installation) -> Verdict:
    admins = _admins(found)
    if not admins:
        return _no_admin("WEB-02", found)
    # Only the realms that read the user files: a digest on another realm says nothing
    # about how these passwords are stored.
    local = [realm for realm in _realms(found) if _class(realm) in _FILE_REALMS]
    algorithms = sorted({value for realm in local for value in _algorithms(realm)})
    if algorithms:
        weak = [value for value in algorithms if not _STRONG.match(value)]
        evidence = [
            tr(f"다이제스트 알고리즘: {value}", f"digest algorithm: {value}")
            for value in algorithms
        ]
        if weak:
            return _verdict(
                "WEB-02",
                ItemStatus.FAIL,
                tr(
                    "비밀번호를 다이제스트로 저장하지만 알고리즘이 SHA-256보다 약합니다.",
                    "Passwords are stored as digests, but with an algorithm weaker than SHA-256.",
                ),
                evidence,
            )
        plain = [user for user in admins if not _DIGESTED.match(user.password)]
        if plain:
            return _verdict(
                "WEB-02",
                ItemStatus.FAIL,
                tr(
                    "다이제스트 알고리즘을 지정했으나 다이제스트 형식이 아닌 값이 저장된 "
                    "관리자 계정이 있습니다. 평문 비밀번호로 보이며, 평문으로는 로그인할 수 "
                    "없거나(다이제스트를 쓰는 경우) 평문 그대로 비교됩니다(설정이 무시되는 "
                    "경우). 비밀번호 값은 기록하지 않습니다.",
                    "A digest algorithm is configured, but some administrator accounts "
                    "hold a value that is not in the form of a digest. It looks like a "
                    "plain password: either it cannot log in (when digests are in use) or "
                    "it is compared as plain text (when the setting is ignored). The "
                    "values themselves are not recorded.",
                ),
                evidence + [_admin_line(user) for user in plain],
            )
        return _verdict(
            "WEB-02",
            ItemStatus.PASS,
            tr(
                "비밀번호를 SHA-256 이상의 다이제스트로 저장합니다. 원래 비밀번호의 복잡도는 "
                "파일에서 확인할 수 없습니다.",
                "Passwords are stored as digests of SHA-256 or stronger. The complexity of "
                "the original passwords cannot be told from the file.",
            ),
            evidence,
        )
    weak_users = [
        (user, reason)
        for user in admins
        if (reason := weak_reason(user.name, user.password)) is not None
    ]
    if weak_users:
        return _verdict(
            "WEB-02",
            ItemStatus.FAIL,
            tr(
                "관리자 비밀번호가 평문으로 저장되어 있고 복잡도 기준에 맞지 않습니다. "
                "비밀번호 값은 기록하지 않습니다.",
                "Administrator passwords are stored in plain text and do not meet the "
                "complexity rule. The passwords themselves are not recorded.",
            ),
            [f"{_admin_line(user)}: {reason}" for user, reason in weak_users],
        )
    return _verdict(
        "WEB-02",
        ItemStatus.PASS,
        tr(
            "관리자 비밀번호가 복잡도 기준에 맞습니다. 다만 평문으로 저장되어 있으므로 "
            "다이제스트 저장(CredentialHandler)을 권장합니다.",
            "The administrator passwords meet the complexity rule. They are stored in "
            "plain text, though, so storing digests (CredentialHandler) is recommended.",
        ),
        [_admin_line(user) for user in admins],
    )


def _no_modes() -> str:
    return tr(
        "이 운영체제에서는 파일 권한 비트로 판정하지 않습니다.",
        "File permission bits are not judged on this operating system.",
    )


def _password_file(found: Installation) -> Verdict:
    if not files.POSIX:
        return _verdict("WEB-03", ItemStatus.UNKNOWN, _no_modes(), [])
    entries = files.entries(list(found.users_files))
    if not entries:
        return _verdict(
            "WEB-03",
            ItemStatus.NOT_APPLICABLE,
            tr(
                "설정이 가리키는 계정 파일(기본값 conf/tomcat-users.xml)이 없습니다.",
                "The account file the configuration names (conf/tomcat-users.xml by "
                "default) does not exist.",
            ),
            [],
        )
    wide = [item for item in entries if item.beyond(0o600)]
    if wide:
        return _verdict(
            "WEB-03",
            ItemStatus.FAIL,
            tr(
                "비밀번호 파일의 권한이 600보다 넓습니다.",
                "The mode of the password file is wider than 600.",
            ),
            [item.text for item in wide],
        )
    return _verdict(
        "WEB-03",
        ItemStatus.PASS,
        tr(
            "비밀번호 파일의 권한이 600 이하입니다.",
            "The mode of the password file is 600 or stricter.",
        ),
        [item.text for item in entries],
    )


def _mapping_line(mapping: Mapping) -> str:
    kind = "filter-mapping" if mapping.is_filter else "servlet-mapping"
    return f"{mapping.file} {kind} {mapping.servlet} ({', '.join(mapping.patterns)})"


def _all_mappings(found: Installation) -> list[Mapping]:
    return [*found.global_mappings, *found.app_mappings]


def _cgi(found: Installation) -> Verdict:
    used = [
        mapping
        for mapping in _all_mappings(found)
        if mapping.servlet_class.endswith("CGIServlet")
        or (not mapping.servlet_class and mapping.servlet == "cgi")
    ]
    if not used:
        return _verdict(
            "WEB-05",
            ItemStatus.PASS,
            tr("CGI 서블릿 매핑이 없습니다.", "There is no mapping for the CGI servlet."),
            [],
        )
    return _verdict(
        "WEB-05",
        ItemStatus.REVIEW,
        tr(
            "CGI 서블릿이 매핑되어 있습니다. 필요한 경우가 아니면 매핑을 제거하고, "
            "필요하면 실행 경로가 한정되어 있는지 확인하십시오.",
            "The CGI servlet is mapped. Remove the mapping unless it is needed, and if it "
            "is, confirm that the path scripts run from is limited.",
        ),
        [_mapping_line(mapping) for mapping in used],
    )


def _linking(found: Installation) -> list[str]:
    lines = []
    for file, root in found.contexts:
        for element in root.iter():
            if (element.get("allowLinking") or "").lower() == "true":
                lines.append(f'{file} <{_name(element.tag)} allowLinking="true">')
    return lines


def _allow_linking(code: str, found: Installation) -> Verdict:
    lines = _linking(found)
    if lines:
        return _verdict(
            code,
            ItemStatus.FAIL,
            tr(
                "allowLinking이 true여서 웹 애플리케이션 경로 밖을 가리키는 심볼릭 링크를 "
                "따라갑니다.",
                "allowLinking is true, so symbolic links that point outside the web "
                "application are followed.",
            ),
            lines,
        )
    return _verdict(
        code,
        ItemStatus.PASS,
        tr(
            "allowLinking을 켠 설정이 없습니다(기본값 false).",
            "No setting turns allowLinking on (the default is false).",
        ),
        [],
    )


def _connectors(found: Installation) -> list[ElementTree.Element]:
    return elements(found.server, "Connector") if found.server is not None else []


def _connector_line(connector: ElementTree.Element, *attributes: str) -> str:
    shown = [f'port="{connector.get("port", "")}"']
    shown += [f'{name}="{connector.get(name)}"' for name in attributes if connector.get(name)]
    return "server.xml <Connector " + " ".join(shown) + ">"


def _post_size(found: Installation) -> Verdict:
    unlimited = []
    zero = []
    limited = []
    for connector in _connectors(found):
        value = connector.get("maxPostSize")
        if value is None:
            continue
        line = _connector_line(connector, "maxPostSize")
        try:
            number = int(value)
        except ValueError:
            zero.append(line)
            continue
        if number < 0:
            unlimited.append(line)
        elif number == 0:
            zero.append(line)
        else:
            limited.append(line)
    if unlimited:
        return _verdict(
            "WEB-08",
            ItemStatus.FAIL,
            tr(
                "maxPostSize가 음수여서 요청 본문 크기 제한이 꺼져 있습니다.",
                "maxPostSize is negative, which turns the limit on the request body off.",
            ),
            unlimited,
        )
    if zero:
        return _verdict(
            "WEB-08",
            ItemStatus.REVIEW,
            tr(
                "maxPostSize가 0이거나 숫자가 아닙니다. Tomcat 7 이하에서는 0이 제한 없음을 "
                "뜻하므로 버전에 맞는 값인지 확인하십시오.",
                "maxPostSize is 0 or not a number. Up to Tomcat 7, 0 means no limit, so "
                "confirm that the value suits the version.",
            ),
            zero,
        )
    return _verdict(
        "WEB-08",
        ItemStatus.PASS,
        tr(
            "요청 본문 크기 제한이 켜져 있습니다. maxPostSize를 지정하지 않은 Connector에는 "
            "기본값 2MiB가 적용됩니다. 파일 업로드 크기는 각 애플리케이션의 multipart-config도 "
            "확인하십시오.",
            "The limit on the request body is on. A Connector without maxPostSize uses the "
            "default of 2 MiB. For file uploads, check the multipart-config of each "
            "application as well.",
        ),
        limited,
    )


_UNIT_USER: Final = re.compile(r"\s*User\s*=(.*)")


def _unit_user(text: str, current: str | None) -> str | None:
    for line in text.splitlines():
        match = _UNIT_USER.match(line)
        if match:
            current = match.group(1).strip()
    return current


def _unit_users(directories: tuple[str, ...]) -> list[tuple[str, str | None]]:
    """``(unit file, User= value)`` of the systemd units that start Tomcat.

    A drop-in under ``<unit>.d/`` overrides the unit, as systemd applies it.
    """
    found = []
    for directory in directories:
        try:
            units = sorted(Path(directory).glob("*tomcat*.service"))
        except OSError:
            continue
        for unit in units:
            try:
                user = _unit_user(unit.read_text("utf-8", errors="replace"), None)
            except OSError:
                continue
            for other in directories:
                for drop_in in sorted(Path(other).glob(f"{unit.name}.d/*.conf")):
                    try:
                        user = _unit_user(drop_in.read_text("utf-8", errors="replace"), user)
                    except OSError:
                        continue
            found.append((str(unit), user))
    return found


def _account(
    found: Installation, running: list[Process], unit_directories: tuple[str, ...]
) -> Verdict:
    live = tomcat_processes(running)
    if live:
        evidence = [
            tr(
                f"실행 중인 프로세스 {item.pid}: 계정 {item.user}",
                f"running process {item.pid}: account {item.user}",
            )
            for item in live
        ]
        if any(item.uid == 0 for item in live):
            return _verdict(
                "WEB-09",
                ItemStatus.FAIL,
                tr("Tomcat이 root 계정으로 실행 중입니다.", "Tomcat is running as root."),
                evidence,
            )
        return _verdict(
            "WEB-09",
            ItemStatus.PASS,
            tr(
                "Tomcat이 root가 아닌 계정으로 실행 중입니다.",
                "Tomcat is running as an account other than root.",
            ),
            evidence,
        )
    units = _unit_users(unit_directories)
    if units:
        evidence = [f"{unit} User={user or ''}" for unit, user in units]
        if any(user in {None, "", "root", "0"} for _, user in units):
            return _verdict(
                "WEB-09",
                ItemStatus.FAIL,
                tr(
                    "systemd 유닛에 User=가 없거나 root여서 Tomcat이 root 계정으로 시작됩니다.",
                    "The systemd unit has no User= or names root, so Tomcat starts as root.",
                ),
                evidence,
            )
        return _verdict(
            "WEB-09",
            ItemStatus.PASS,
            tr(
                "systemd 유닛이 Tomcat을 root가 아닌 계정으로 시작합니다.",
                "The systemd unit starts Tomcat as an account other than root.",
            ),
            evidence,
        )
    return _verdict(
        "WEB-09",
        ItemStatus.REVIEW,
        tr(
            "실행 중인 Tomcat 프로세스와 systemd 유닛을 찾지 못했습니다. Tomcat을 "
            "시작하는 계정을 직접 확인하십시오.",
            "Neither a running Tomcat process nor a systemd unit was found. Check the "
            "account that starts Tomcat yourself.",
        ),
        [],
    )


def _proxy(found: Installation) -> Verdict:
    used = [
        _connector_line(connector, "proxyName", "proxyPort")
        for connector in _connectors(found)
        if connector.get("proxyName") or connector.get("proxyPort")
    ]
    if not used:
        return _verdict(
            "WEB-10",
            ItemStatus.PASS,
            tr(
                "Connector에 프록시 설정(proxyName, proxyPort)이 없습니다.",
                "No Connector has proxy settings (proxyName, proxyPort).",
            ),
            [],
        )
    return _verdict(
        "WEB-10",
        ItemStatus.REVIEW,
        tr(
            "Connector에 프록시 설정이 있습니다. 앞단 프록시를 실제로 쓰는 경우가 아니면 "
            "제거하십시오.",
            "A Connector has proxy settings. Remove them unless a proxy in front is actually used.",
        ),
        used,
    )


def _present(found: Installation, names: tuple[str, ...]) -> list[str]:
    # A sample or admin application counts whether it is unpacked (a directory) or still a
    # packed WAR waiting to be deployed; Tomcat serves both, so a packed docs.war or
    # examples.war must not read as "not there".
    found_paths = []
    for app_base in found.app_bases():
        for name in names:
            if (app_base / name).is_dir():
                found_paths.append(str(app_base / name))
            elif (app_base / f"{name}.war").is_file():
                found_paths.append(str(app_base / f"{name}.war"))
    return found_paths


def _server_contexts(found: Installation) -> list[tuple[str, ElementTree.Element]]:
    """``<Context>`` elements that name a docBase, in server.xml and the host files."""
    conf = str(found.conf)
    result = []
    for file, root in found.contexts:
        if not file.startswith(conf) or file.endswith(os.sep + "context.xml"):
            continue
        for context in root.iter():
            listed = (file, context) in result
            if _name(context.tag) == "Context" and context.get("docBase") and not listed:
                result.append((file, context))
    return result


def _context_line(file: str, context: ElementTree.Element) -> str:
    return f'{file} <Context path="{context.get("path", "")}" docBase="{context.get("docBase")}">'


def _is_root_context(found: Installation, file: str, context: ElementTree.Element) -> bool:
    """Whether a Context is the application of the root path.

    In ``server.xml`` the ``path`` attribute says so. A host file is named after its
    path, and the root application's file is ``ROOT.xml``.
    """
    if file == str(found.conf / "server.xml"):
        return context.get("path") in {"", "/"}
    return os.path.basename(file) == "ROOT.xml"


def _document_root(found: Installation) -> Verdict:
    samples = _present(found, SAMPLE_APPS)
    if samples:
        return _verdict(
            "WEB-11",
            ItemStatus.FAIL,
            tr(
                "설치 시 함께 들어오는 문서·예제 애플리케이션이 남아 있습니다.",
                "The documentation and example applications that come with the "
                "installation are still there.",
            ),
            samples + _present(found, ADMIN_APPS),
        )
    contexts = _server_contexts(found)
    hosts = elements(found.server, "Host") if found.server is not None else []
    default = found.resolve("webapps")
    default_base = [
        host for host in hosts if found.resolve(host.get("appBase", "webapps")) == default
    ]
    # The guide's example: the root application is served from a path of its own.
    moved = [
        context
        for file, context in contexts
        if _is_root_context(found, file, context)
        and Path(found.expand(context.get("docBase") or "")).is_absolute()
        and default
        not in (
            found.resolve(context.get("docBase") or ""),
            *found.resolve(context.get("docBase") or "").parents,
        )
    ]
    evidence = []
    for host in hosts:
        name, app_base = host.get("name", ""), host.get("appBase", "webapps")
        evidence.append(f'server.xml <Host name="{name}" appBase="{app_base}">')
    evidence += [_context_line(file, context) for file, context in contexts]
    evidence += _present(found, ADMIN_APPS)
    if (default_base or not hosts) and not moved:
        return _verdict(
            "WEB-11",
            ItemStatus.REVIEW,
            tr(
                "appBase가 설치 시 기본값(webapps)이고, 루트 경로의 docBase를 별도의 경로로 "
                "지정한 Context가 없습니다. 가이드의 조치 사례는 docBase를 별도의 경로로 "
                "지정하는 것입니다. manager, host-manager를 쓰지 않으면 함께 제거하십시오.",
                "appBase is the installation default (webapps) and no Context sets the "
                "docBase of the root path to a path of its own. The guide's example is to "
                "set docBase to a separate path. Remove manager and host-manager as well if "
                "they are not used.",
            ),
            evidence,
        )
    return _verdict(
        "WEB-11",
        ItemStatus.PASS,
        tr(
            "웹 애플리케이션 경로를 별도로 지정했고 문서·예제 애플리케이션이 없습니다.",
            "The web application path is set separately and the documentation and example "
            "applications are not there.",
        ),
        evidence,
    )


def _resource_line(file: str, resource: ElementTree.Element) -> str:
    shown = [f'{name}="{resource.get(name)}"' for name in ("name", "type") if resource.get(name)]
    return f"{file} <Resource {' '.join(shown)}>"


def _database_files(found: Installation) -> dict[str, list[str]]:
    """Files that hold database connection settings, with the settings in each.

    A ``<Resource>`` that is a data source, and a ``<Realm>`` that connects to a database
    itself. Only names and kinds are recorded, never the URL or the password.
    """
    result: dict[str, list[str]] = {}
    for file, root in found.contexts:
        for resource in elements(root, "Resource"):
            kind = resource.get("type") or ""
            if "DataSource" in kind or resource.get("url") or resource.get("driverClassName"):
                result.setdefault(file, []).append(_resource_line(file, resource))
        for realm in elements(root, "Realm"):
            if (realm.get("connectionURL") or "").startswith("jdbc:") or realm.get("driverName"):
                result.setdefault(file, []).append(f"{file} <Realm {_class(realm)}>")
    return result


def _database(found: Installation) -> Verdict:
    holders = _database_files(found)
    if not holders:
        return _verdict(
            "WEB-13",
            ItemStatus.PASS,
            tr(
                "Tomcat 설정 파일에 DB 연결 리소스가 없습니다. 애플리케이션이 자체 설정 "
                "파일에 DB 접속 정보를 두는 경우 그 파일의 권한은 따로 확인하십시오.",
                "The Tomcat configuration files hold no database connection resource. "
                "Where an application keeps database credentials in a file of its own, "
                "check the mode of that file separately.",
            ),
            [],
        )
    resources = [line for lines in holders.values() for line in lines]
    if not files.POSIX:
        return _verdict("WEB-13", ItemStatus.UNKNOWN, _no_modes(), resources)
    wide = [item for item in files.entries(list(holders)) if item.beyond(0o600)]
    if wide:
        return _verdict(
            "WEB-13",
            ItemStatus.FAIL,
            tr(
                "DB 연결 리소스가 있는 설정 파일의 권한이 600보다 넓습니다.",
                "A configuration file that holds a database connection resource has a "
                "mode wider than 600.",
            ),
            [item.text for item in wide] + resources,
        )
    return _verdict(
        "WEB-13",
        ItemStatus.PASS,
        tr(
            "DB 연결 리소스가 있는 설정 파일의 권한이 600 이하입니다. 쓰지 않는 리소스는 "
            "제거하십시오.",
            "The configuration files that hold database connection resources have a mode "
            "of 600 or stricter. Remove the resources that are not used.",
        ),
        resources,
    )


def _config_files(found: Installation) -> Verdict:
    if not files.POSIX:
        return _verdict("WEB-14", ItemStatus.UNKNOWN, _no_modes(), [])
    paths: list[Path | str] = [found.conf]
    if found.conf.is_dir():
        paths += sorted(path for path in found.conf.iterdir() if path.is_file())
    paths += found.app_bases()
    entries = files.entries(paths)
    wide = [item for item in entries if item.beyond(0o770)]
    if wide:
        return _verdict(
            "WEB-14",
            ItemStatus.FAIL,
            tr(
                "설정 파일이나 웹 애플리케이션 경로에 일반 사용자(other) 권한이 있습니다. "
                "가이드의 조치 사례는 소유자를 Tomcat 계정으로 하고 권한을 750으로 하는 것입니다.",
                "Configuration files or the web application path grant permissions to "
                "other users. The guide's example is to make the Tomcat account the owner "
                "and set the mode to 750.",
            ),
            [item.text for item in wide],
        )
    return _verdict(
        "WEB-14",
        ItemStatus.PASS,
        tr(
            f"설정 파일과 웹 애플리케이션 경로 {len(entries)}개에 일반 사용자 권한이 없습니다.",
            f"None of the {len(entries)} configuration files and web application paths "
            "grants permissions to other users.",
        ),
        [],
    )


def _script_mappings(found: Installation) -> Verdict:
    extra = [
        mapping
        for mapping in found.global_mappings
        if not mapping.is_filter and mapping.servlet not in {"default", "jsp"}
    ]
    invoker = [mapping for mapping in extra if mapping.servlet == "invoker"]
    if invoker:
        return _verdict(
            "WEB-15",
            ItemStatus.FAIL,
            tr(
                "invoker 서블릿이 매핑되어 있습니다. 클래스 이름만으로 서블릿을 실행하게 "
                "하는 매핑이므로 제거하십시오.",
                "The invoker servlet is mapped. It runs servlets by class name alone and "
                "should be removed.",
            ),
            [_mapping_line(mapping) for mapping in invoker],
        )
    if extra:
        return _verdict(
            "WEB-15",
            ItemStatus.REVIEW,
            tr(
                "conf/web.xml에 기본 매핑(default, jsp) 외의 서블릿 매핑이 있습니다. "
                "필요 없는 것은 제거하십시오.",
                "conf/web.xml maps servlets other than the default ones (default, jsp). "
                "Remove the ones that are not needed.",
            ),
            [_mapping_line(mapping) for mapping in extra],
        )
    return _verdict(
        "WEB-15",
        ItemStatus.PASS,
        tr(
            "conf/web.xml에 기본 매핑(default, jsp) 외의 서블릿 매핑이 없습니다.",
            "conf/web.xml maps no servlet other than the default ones (default, jsp).",
        ),
        [],
    )


_RESOURCE_SETS: Final = frozenset({"PreResources", "PostResources", "JarResources"})


def _virtual_directories(found: Installation) -> Verdict:
    lines = [_context_line(file, context) for file, context in _server_contexts(found)]
    for file, root in found.contexts:
        for element in root.iter():
            if _name(element.tag) in _RESOURCE_SETS and element.get("base"):
                mount = element.get("webAppMount", "/")
                lines.append(
                    f'{file} <{_name(element.tag)} base="{element.get("base")}" '
                    f'webAppMount="{mount}">'
                )
    if not lines:
        return _verdict(
            "WEB-17",
            ItemStatus.PASS,
            tr(
                "docBase나 리소스 설정으로 다른 경로를 연결한 Context가 없습니다.",
                "No Context maps another path with docBase or a resource set.",
            ),
            [],
        )
    return _verdict(
        "WEB-17",
        ItemStatus.REVIEW,
        tr(
            "docBase나 리소스 설정(PreResources 등)으로 경로를 연결한 Context가 있습니다. "
            "필요 없는 것은 제거하십시오.",
            "Some Contexts map a path with docBase or a resource set (PreResources and the "
            "like). Remove the ones that are not needed.",
        ),
        lines,
    )


def _ssi(found: Installation) -> Verdict:
    used = [
        mapping
        for mapping in _all_mappings(found)
        if mapping.servlet_class.endswith(("SSIServlet", "SSIFilter"))
        or (not mapping.servlet_class and mapping.servlet == "ssi")
    ]
    if used:
        return _verdict(
            "WEB-19",
            ItemStatus.FAIL,
            tr("SSI 서블릿이나 필터가 매핑되어 있습니다.", "The SSI servlet or filter is mapped."),
            [_mapping_line(mapping) for mapping in used],
        )
    return _verdict(
        "WEB-19",
        ItemStatus.PASS,
        tr(
            "SSI 서블릿과 필터의 매핑이 없습니다.",
            "Neither the SSI servlet nor the SSI filter is mapped.",
        ),
        [],
    )


def _ldap(found: Installation) -> Verdict:
    realms = [realm for realm in _realms(found) if _class(realm) == "JNDIRealm"]
    if not realms:
        return _verdict(
            "WEB-23",
            ItemStatus.NOT_APPLICABLE,
            tr(
                "LDAP 인증(JNDIRealm)을 쓰지 않습니다.",
                "LDAP authentication (JNDIRealm) is not used.",
            ),
            [],
        )
    algorithms = sorted({value for realm in realms for value in _algorithms(realm)})
    evidence = [
        tr(f"다이제스트 알고리즘: {value}", f"digest algorithm: {value}") for value in algorithms
    ]
    for realm in realms:
        scheme = (realm.get("connectionURL") or "").split("://", 1)[0]
        if scheme:
            evidence.append(tr(f"연결 방식: {scheme}", f"connection scheme: {scheme}"))
    weak = [value for value in algorithms if not _STRONG.match(value)]
    if weak:
        return _verdict(
            "WEB-23",
            ItemStatus.FAIL,
            tr(
                "LDAP 인증의 비밀번호 다이제스트 알고리즘이 SHA-256보다 약합니다.",
                "The password digest algorithm of LDAP authentication is weaker than SHA-256.",
            ),
            evidence,
        )
    if not algorithms:
        return _verdict(
            "WEB-23",
            ItemStatus.REVIEW,
            tr(
                "JNDIRealm에 다이제스트 알고리즘 설정이 없습니다. 디렉터리 서버가 "
                "비밀번호를 저장하는 알고리즘과 연결 구간의 암호화(ldaps)를 확인하십시오.",
                "The JNDIRealm names no digest algorithm. Check the algorithm the "
                "directory server stores passwords with and whether the connection is "
                "encrypted (ldaps).",
            ),
            evidence,
        )
    return _verdict(
        "WEB-23",
        ItemStatus.PASS,
        tr(
            "LDAP 인증의 비밀번호 다이제스트 알고리즘이 SHA-256 이상입니다.",
            "The password digest algorithm of LDAP authentication is SHA-256 or stronger.",
        ),
        evidence,
    )


def _uploads(found: Installation) -> Verdict:
    return _verdict(
        "WEB-24",
        ItemStatus.REVIEW,
        tr(
            "업로드 파일이 저장되는 경로는 애플리케이션이 정하므로 설정 파일만으로 알 수 "
            "없습니다. 업로드 경로가 웹 애플리케이션 경로와 분리되어 있는지, 권한이 750 "
            "이하인지, 그 경로에서 JSP가 실행되지 않는지 확인하십시오.",
            "Where uploaded files are stored is decided by the application and cannot be "
            "told from the configuration alone. Confirm that the upload path is separate "
            "from the web application path, that its mode is 750 or stricter and that "
            "JSPs do not run from it.",
        ),
        [f"multipart-config location: {value}" for value in found.upload_locations],
    )


def _patch(installed: str | None) -> Verdict:
    evidence = (
        [tr(f"설치 버전: {installed}", f"installed version: {installed}")] if installed else []
    )
    return _verdict(
        "WEB-25",
        ItemStatus.REVIEW,
        tr(
            "설치 버전을 제조사의 최신 보안 패치와 대조하고, 주기적인 패치 적용 절차가 "
            "있는지 확인하십시오.",
            "Compare the installed version with the vendor's latest security patches and "
            "confirm that there is a procedure for applying patches regularly.",
        ),
        evidence,
    )


def _logs(found: Installation) -> Verdict:
    if not files.POSIX:
        return _verdict("WEB-26", ItemStatus.UNKNOWN, _no_modes(), [])
    directories = {found.base / "logs"}
    unplaced = []
    for _, root in found.contexts:
        for valve in elements(root, "Valve"):
            if not _class(valve).endswith("AccessLogValve"):
                continue
            place = valve.get("directory") or "logs"
            if found.known(place):
                directories.add(found.resolve(place))
            else:
                unplaced.append(f'<Valve AccessLogValve directory="{place}">')
    paths: list[Path | str] = []
    left_out = 0
    for directory in sorted(directories):
        paths.append(directory)
        if directory.is_dir():
            inside = sorted(path for path in directory.iterdir() if path.is_file())
            left_out += max(0, len(inside) - MAX_LOG_FILES)
            paths += inside[:MAX_LOG_FILES]
    entries = files.entries(paths)
    wide = [item for item in entries if item.beyond(0o770)]
    if wide:
        return _verdict(
            "WEB-26",
            ItemStatus.FAIL,
            tr(
                "로그 디렉터리나 로그 파일에 일반 사용자(other) 권한이 있습니다.",
                "The log directory or log files grant permissions to other users.",
            ),
            [item.text for item in wide],
        )
    if not entries or left_out or unplaced:
        return _verdict(
            "WEB-26",
            ItemStatus.UNKNOWN,
            tr(
                "로그 디렉터리를 찾지 못했거나 파일이 너무 많아 전부 확인하지 못했습니다. "
                "로그 디렉터리와 파일의 권한을 직접 확인하십시오.",
                "The log directory was not found, or it holds too many files to check them "
                "all. Check the modes of the log directory and files yourself.",
            ),
            unplaced + [item.text for item in entries if item.is_dir],
        )
    return _verdict(
        "WEB-26",
        ItemStatus.PASS,
        tr(
            "로그 디렉터리와 로그 파일에 일반 사용자 권한이 없습니다.",
            "The log directory and log files grant no permissions to other users.",
        ),
        [item.text for item in entries if item.is_dir],
    )


def _guarded(code: str, judge: Callable[[], Verdict]) -> Verdict:
    """The verdict of one item. A file error while judging it costs that item only."""
    try:
        return judge()
    except OSError as exc:
        return _verdict(
            code,
            ItemStatus.UNKNOWN,
            tr(
                f"판정에 필요한 파일을 읽지 못했습니다: {exc}",
                f"A file needed for the verdict could not be read: {exc}",
            ),
            [],
        )


def inspect(
    base: Path,
    *,
    running: list[Process],
    unit_directories: tuple[str, ...] = UNIT_DIRECTORIES,
) -> tuple[ServerInfo, list[Verdict], list[str]]:
    """Read the Tomcat under ``base`` and judge each item.

    Returns the server, the verdicts and what could not be read. An item that depends on
    a file that was not read is held back from a pass to "could not check". Raises
    :class:`ConfigError` when ``conf/server.xml`` cannot be read.
    """
    found = load(base)
    installed = version(found.home)
    info = ServerInfo(
        kind=ServerKind.TOMCAT, config=str(base), version=installed, files=len(found.files)
    )
    items: list[tuple[str, Callable[[], Verdict]]] = [
        ("WEB-01", lambda: _account_names(found)),
        ("WEB-02", lambda: _passwords(found)),
        ("WEB-03", lambda: _password_file(found)),
        ("WEB-05", lambda: _cgi(found)),
        ("WEB-06", lambda: _allow_linking("WEB-06", found)),
        ("WEB-08", lambda: _post_size(found)),
        ("WEB-09", lambda: _account(found, running, unit_directories)),
        ("WEB-10", lambda: _proxy(found)),
        ("WEB-11", lambda: _document_root(found)),
        ("WEB-12", lambda: _allow_linking("WEB-12", found)),
        ("WEB-13", lambda: _database(found)),
        ("WEB-14", lambda: _config_files(found)),
        ("WEB-15", lambda: _script_mappings(found)),
        ("WEB-17", lambda: _virtual_directories(found)),
        ("WEB-19", lambda: _ssi(found)),
        ("WEB-23", lambda: _ldap(found)),
        ("WEB-24", lambda: _uploads(found)),
        ("WEB-25", lambda: _patch(installed)),
        ("WEB-26", lambda: _logs(found)),
    ]
    verdicts = [hold_back(_guarded(code, judge), found.gaps_for(code)) for code, judge in items]
    return info, verdicts, found.problems

"""Read IIS configuration and judge the KISA server-side items it can decide.

IIS keeps its settings as XML: ``applicationHost.config`` holds the server-wide settings
(the application pools, the sites and the defaults of ``system.webServer``), and a site or
application may override parts of ``system.webServer`` in its own ``web.config``. This
module reads ``applicationHost.config`` and any ``web.config`` files beside it, and judges
each item from what the XML says.

The settings and their documented defaults are from Microsoft's IIS configuration
reference. The verdicts were checked against test configurations, not a running IIS server
(IIS runs only on Windows). Several items turn on Windows file permissions or on the
accounts in IIS Manager, which are not in these files; those are left as "needs review".
Where a setting a site could override in its own ``web.config`` was not read, a pass is
held back, like the other servers.

Nothing here opens a network connection or writes to the server.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from xml.etree import ElementTree

from webposture import confine
from webposture.i18n import tr
from webposture.serverside.model import ItemStatus, ServerInfo, ServerKind, Verdict, cut, hold_back
from webposture.serverside.processes import Process

# applicationHost.config lives here on a default install; these paths do not exist on the
# Linux host webposture usually runs on, so detection simply finds nothing there.
DEFAULT_CONFIGS = (
    r"C:\Windows\System32\inetsrv\config\applicationHost.config",
    r"C:\Windows\SysWOW64\inetsrv\config\applicationHost.config",
)

MAX_CONFIG_BYTES = 10_000_000
MAX_WEB_CONFIGS = 50
"""At most this many web.config files are read beside applicationHost.config."""

# The IIS default upload limit, from the requestFiltering requestLimits reference.
DEFAULT_MAX_CONTENT_LENGTH = 30_000_000

# Application pool identities that run with high privilege. ApplicationPoolIdentity,
# NetworkService and a dedicated low-privilege account are the safe choices.
HIGH_PRIVILEGE = {"localsystem"}

# Handler extensions the guide's examples call out as script mappings to remove when unused.
SCRIPT_EXTENSIONS = (".printer", ".htr", ".idc", ".shtml", ".shtm", ".stm", ".idq", ".ida")

# Extensions IIS denies by default so source and configuration files cannot be downloaded.
# Re-allowing one, or removing its deny, exposes the file; .config (web.config) is the one
# the guide names, with a few other source and database files kept alongside it.
DENIED_EXTENSIONS = frozenset(
    {".config", ".cs", ".vb", ".asax", ".ascx", ".master", ".resx", ".mdb", ".mdf", ".ldf"}
)

# Path segments IIS hides by default; removing one of these exposes it.
HIDDEN_SEGMENTS = frozenset({"web.config", "bin", "app_data", "app_code", "app_globalresources"})

# Items whose verdict rests on system.webServer settings a site may override in its own
# web.config. When no site web.config was read, a pass on one of these is only "needs
# review": the server-wide setting is safe, but a site could set it otherwise.
OVERRIDABLE = frozenset({"WEB-06", "WEB-08", "WEB-10", "WEB-13", "WEB-15", "WEB-19"})


class ConfigError(Exception):
    """applicationHost.config could not be read or parsed; the server cannot be judged."""


def find_config() -> Path | None:
    for candidate in DEFAULT_CONFIGS:
        if Path(candidate).is_file():
            return Path(candidate)
    return None


def _tag(element: ElementTree.Element) -> str:
    """The local name of an element, without any namespace (IIS config uses none)."""
    tag = element.tag
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _bool(value: str | None) -> bool | None:
    """An IIS boolean attribute: ``true``/``false``, or ``None`` when absent."""
    if value is None:
        return None
    return value.strip().lower() == "true"


@dataclass
class Section:
    """One ``system.webServer`` section, with where it was read and whether it is global.

    ``scope`` is ``"server"`` for the applicationHost.config defaults, a ``<location>``
    path, or the path of a ``web.config`` file, so evidence can name the spot.
    """

    scope: str
    element: ElementTree.Element


@dataclass
class Installation:
    """Everything read from an IIS configuration, with what could not be read."""

    config: str
    pools: list[ElementTree.Element] = field(default_factory=list)
    sites: list[ElementTree.Element] = field(default_factory=list)
    isapi_cgi: ElementTree.Element | None = None
    sections: list[Section] = field(default_factory=list)
    files: int = 0
    problems: list[str] = field(default_factory=list)
    sites_accounted: bool = True
    """True only when every site's own web.config was read, so a server-wide pass on a
    setting a site could override is trustworthy. False when any site's web.config could not
    be located (the usual case on a live server, where the site roots are elsewhere)."""

    def web_servers(self) -> list[Section]:
        return self.sections

    def gaps(self) -> list[str]:
        """Files that could not be read at all. A web.config that failed to parse is here;
        an item that rests on it cannot pass."""
        return list(self.problems)


def _parse(path: Path) -> ElementTree.Element:
    try:
        confine.check(path)
        size = path.stat().st_size
    except OSError as exc:
        raise ConfigError(str(exc)) from exc
    if size > MAX_CONFIG_BYTES:
        raise ConfigError(tr(f"{path}이(가) 너무 큽니다.", f"{path} is too large to read."))
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ConfigError(str(exc)) from exc
    # IIS configuration files never carry a DTD. A document type declaration is the way in
    # for both external entities (XXE) and entity-expansion blowups (a "billion laughs" file
    # is tiny on disk, so the size guard above does not stop it), so reject any DOCTYPE
    # outright. This closes both without expanding a single entity.
    if _has_doctype(data):
        raise ConfigError(
            tr(
                f"{path}에 문서 형식 선언(DOCTYPE)이 있어 읽지 않습니다.",
                f"{path} declares a document type (DOCTYPE), so it is not read.",
            )
        )
    try:
        return ElementTree.fromstring(data)
    except (ElementTree.ParseError, OSError, ValueError) as exc:
        raise ConfigError(
            tr(f"{path}을(를) XML로 읽지 못했습니다: {exc}", f"{path} is not readable XML: {exc}")
        ) from exc


def _has_doctype(data: bytes) -> bool:
    """True when the document declares a DTD. Only markup before the root element is
    considered, so a literal ``<!DOCTYPE`` inside text or an attribute does not count."""
    head = data[:65536]
    i = 0
    n = len(head)
    while i < n:
        byte = head[i]
        if byte in b" \t\r\n":
            i += 1
            continue
        if head.startswith(b"<?", i):  # XML or processing-instruction prolog
            end = head.find(b"?>", i)
            if end == -1:
                return False
            i = end + 2
            continue
        if head.startswith(b"<!--", i):  # comment
            end = head.find(b"-->", i)
            if end == -1:
                return False
            i = end + 3
            continue
        # The root element (or anything else) has begun; a DOCTYPE could only be here.
        return head.startswith(b"<!DOCTYPE", i) or head.startswith(b"<!doctype", i)
    return False


def _system_web_server(root: ElementTree.Element) -> ElementTree.Element | None:
    for child in root:
        if _tag(child) == "system.webServer":
            return child
    return None


def load(path: Path) -> Installation:
    """Read applicationHost.config at ``path`` (or in the directory ``path``) and the
    web.config files beside it. Raises :class:`ConfigError` when the main file fails."""
    if path.is_dir():
        main = path / "applicationHost.config"
        base = path
    else:
        main = path
        base = path.parent
    root = _parse(main)
    found = Installation(config=str(main), files=1)

    app_host = next((c for c in root if _tag(c) == "system.applicationHost"), None)
    if app_host is not None:
        for child in app_host:
            if _tag(child) == "applicationPools":
                found.pools = [p for p in child if _tag(p) == "add"]
            elif _tag(child) == "sites":
                found.sites = [s for s in child if _tag(s) == "site"]

    server = _system_web_server(root)
    if server is not None:
        found.sections.append(Section("server", server))
        security = next((c for c in server if _tag(c) == "security"), None)
        if security is not None:
            found.isapi_cgi = next((c for c in security if _tag(c) == "isapiCgiRestriction"), None)
    for child in root:
        if _tag(child) == "location":
            loc_server = _system_web_server(child)
            if loc_server is not None:
                found.sections.append(Section(f"location {child.get('path', '')}", loc_server))

    _read_web_configs(found, base)
    return found


def _read_web_configs(found: Installation, base: Path) -> None:
    """Read the web.config files that can override ``system.webServer``, and record whether
    every site was accounted for so an overridable pass can be trusted.

    A site's own web.config sits at its physical path on a live server. That path rarely
    resolves where webposture runs (a Windows path, or a live install whose site roots are
    elsewhere), so a site counts as accounted for only when its own web.config is read. When
    any site is left unaccounted, a server-wide pass on an overridable item is downgraded to
    "needs review" rather than trusted. Files found under ``base`` (a copied configuration
    laid out for offline review) are still read, so a weakened setting in one is caught, but
    they do not by themselves make a site accounted for, since they cannot be tied to it.
    """
    read: set[str] = set()

    def read_one(web: Path) -> bool:
        """Parse one web.config into a section. True when it was read (so it counts toward the
        cap); a parse failure is a gap and still counts as read."""
        key = str(web)
        if key in read:
            return True
        try:
            if not web.is_file():
                return False
        except OSError:
            return False
        read.add(key)
        try:
            web_root = _parse(web)
        except ConfigError as exc:
            found.problems.append(str(exc))
            return True
        found.files += 1
        server = _system_web_server(web_root)
        if server is not None:
            found.sections.append(Section(str(web), server))
        return True

    # Each site is accounted for only when its own web.config (at its physical path) is read.
    for site in found.sites:
        paths = []
        for app in site:
            if _tag(app) != "application":
                continue
            for vdir in app:
                physical = (vdir.get("physicalPath") or "").strip()
                if _tag(vdir) == "virtualDirectory" and physical:
                    paths.append(Path(os.path.expandvars(physical)) / "web.config")
        if not paths or not any(read_one(p) for p in paths):
            found.sites_accounted = False

    # A copied configuration may lay the web.config files under the base directory. Read them
    # for their settings, but they do not make a site accounted for (they cannot be tied to
    # one). Stop at the cap and record a gap, so an overridable pass is not trusted past it.
    try:
        extra = sorted(p for p in base.rglob("web.config") if str(p) not in read)
    except OSError:
        extra = []
    for web in extra:
        if len(read) >= MAX_WEB_CONFIGS:
            found.problems.append(
                tr(
                    "web.config 파일이 너무 많아 일부만 읽었습니다.",
                    "There are too many web.config files; only some were read.",
                )
            )
            break
        read_one(web)


def _verdict(code: str, status: ItemStatus, summary: str, evidence: list[str]) -> Verdict:
    return Verdict(
        code=code, server=ServerKind.IIS, status=status, summary=summary, evidence=cut(evidence)
    )


def _review(code: str, summary: str, evidence: list[str] | None = None) -> Verdict:
    return _verdict(code, ItemStatus.REVIEW, summary, evidence or [])


def _find(section: ElementTree.Element, *path: str) -> ElementTree.Element | None:
    """Walk child elements by local name, e.g. ``_find(server, "directoryBrowse")``. Takes
    the first match at each step. Use :func:`_find_all` where a weakening could sit in a
    second sibling that shares a name."""
    current: ElementTree.Element | None = section
    for name in path:
        if current is None:
            return None
        current = next((c for c in current if _tag(c) == name), None)
    return current


def _find_all(section: ElementTree.Element, *path: str) -> list[ElementTree.Element]:
    """Every element reached by walking child elements by local name, following all siblings
    that share a name at each step. A hand-copied or adversarial config could carry a benign
    block and a weakened one under the same name; this reaches both."""
    current = [section]
    for name in path:
        current = [c for parent in current for c in parent if _tag(c) == name]
    return current


# --- the items IIS can be judged on ------------------------------------------------------


def _passwords(found: Installation) -> Verdict:
    """WEB-02: IIS Manager account passwords are not in these files."""
    return _review(
        "WEB-02",
        tr(
            "IIS 관리자 계정과 그 비밀번호는 Windows 계정 정책과 IIS 관리자 사용자 저장소"
            "(administration.config)에 있어 이 파일로는 확인하지 못합니다. 운영자가 확인하십시오.",
            "The IIS administrator accounts and their passwords live in the Windows account "
            "policy and the IIS Manager user store (administration.config), not in these "
            "files, so the operator confirms them.",
        ),
    )


def _password_file(found: Installation) -> Verdict:
    """WEB-03: the permissions of the IIS Manager user store are not in these files."""
    return _review(
        "WEB-03",
        tr(
            "IIS 관리자 사용자 저장소(administration.config)의 접근 권한은 NTFS 권한에 있어 "
            "이 파일로는 확인하지 못합니다. 운영자가 확인하십시오.",
            "The permissions of the IIS Manager user store (administration.config) are NTFS "
            "permissions, not in these files, so the operator confirms them.",
        ),
    )


def _isapi_cgi(found: Installation) -> Verdict:
    """WEB-05: unlisted ISAPI extensions and CGI programs must not be allowed to run."""
    restriction = found.isapi_cgi
    isapis = _bool(restriction.get("notListedIsapisAllowed")) if restriction is not None else None
    cgis = _bool(restriction.get("notListedCgisAllowed")) if restriction is not None else None
    # Both default to false (unlisted modules are blocked). Only an explicit true is unsafe.
    allowed = [
        label
        for value, label in ((isapis, "notListedIsapisAllowed"), (cgis, "notListedCgisAllowed"))
        if value is True
    ]
    if allowed:
        return _verdict(
            "WEB-05",
            ItemStatus.FAIL,
            tr(
                "등록되지 않은 ISAPI/CGI의 실행이 허용되어 있습니다. 목록에 없는 모듈은 실행되지 "
                "않도록 하십시오.",
                "Unlisted ISAPI extensions or CGI programs are allowed to run. Set them to "
                "be blocked unless listed.",
            ),
            [f'isapiCgiRestriction {name}="true"' for name in allowed],
        )
    return _verdict(
        "WEB-05",
        ItemStatus.PASS,
        tr(
            "등록되지 않은 ISAPI/CGI의 실행이 허용되어 있지 않습니다(기본값 차단).",
            "Unlisted ISAPI extensions and CGI programs are not allowed to run (blocked by "
            "default).",
        ),
        ["isapiCgiRestriction notListedIsapisAllowed/notListedCgisAllowed != true"],
    )


def _parent_paths(found: Installation) -> Verdict:
    """WEB-06: double-escaped and parent-path sequences must not reach files."""
    evidence = []
    for section in found.web_servers():
        for filtering in _find_all(section.element, "security", "requestFiltering"):
            if _bool(filtering.get("allowDoubleEscaping")) is True:
                evidence.append(f'{section.scope}: requestFiltering allowDoubleEscaping="true"')
    if evidence:
        return _verdict(
            "WEB-06",
            ItemStatus.FAIL,
            tr(
                "요청 필터링에서 이중 인코딩이 허용되어 경로 조작으로 상위 디렉터리에 닿을 수 "
                "있습니다. allowDoubleEscaping을 끄십시오.",
                "Request filtering allows double escaping, so a path can reach a parent "
                "directory. Turn allowDoubleEscaping off.",
            ),
            evidence,
        )
    return _verdict(
        "WEB-06",
        ItemStatus.PASS,
        tr(
            "요청 필터링에서 이중 인코딩이 허용되어 있지 않아(기본값) 경로 조작이 차단됩니다.",
            "Request filtering does not allow double escaping (the default), so path "
            "traversal is blocked.",
        ),
        ["requestFiltering allowDoubleEscaping != true"],
    )


def _upload_size(found: Installation) -> Verdict:
    """WEB-08: a request size limit must be set."""
    for section in found.web_servers():
        limits = _find(section.element, "security", "requestFiltering", "requestLimits")
        if limits is not None and limits.get("maxAllowedContentLength") is not None:
            value = limits.get("maxAllowedContentLength")
            return _verdict(
                "WEB-08",
                ItemStatus.PASS,
                tr(
                    f"요청 본문 크기 제한이 설정되어 있습니다(maxAllowedContentLength={value}). "
                    "값이 서비스에 맞는지는 운영자가 확인하십시오.",
                    f"A request size limit is set (maxAllowedContentLength={value}). The "
                    "operator confirms the value suits the service.",
                ),
                [f'{section.scope}: requestLimits maxAllowedContentLength="{value}"'],
            )
    return _review(
        "WEB-08",
        tr(
            f"요청 본문 크기 제한을 명시하지 않아 IIS 기본값({DEFAULT_MAX_CONTENT_LENGTH}바이트, "
            "약 28.6MB)이 적용됩니다. 이 값이 서비스에 맞는지 운영자가 확인하십시오.",
            f"No request size limit is set, so the IIS default ({DEFAULT_MAX_CONTENT_LENGTH} "
            "bytes, about 28.6 MB) applies. The operator confirms the value suits the "
            "service.",
        ),
    )


def _process_privilege(found: Installation) -> Verdict:
    """WEB-09: the application pools must not run with high privilege."""
    high = []
    named = []
    identities = []
    for pool in found.pools:
        name = pool.get("name", "")
        model = next((c for c in pool if _tag(c) == "processModel"), None)
        identity = (model.get("identityType") if model is not None else None) or (
            "ApplicationPoolIdentity"
        )
        identities.append(f"{name}: {identity}")
        if identity.strip().lower() in HIGH_PRIVILEGE:
            high.append(f'{name}: identityType="{identity}"')
        elif identity.strip().lower() == "specificuser":
            # A named account; its privilege is not in this file (and its credentials are
            # deliberately not read). It could be an administrator, so it needs review.
            named.append(f'{name}: identityType="SpecificUser"')
    if not found.pools:
        return _review(
            "WEB-09",
            tr(
                "응용 프로그램 풀을 찾지 못했습니다. 각 풀이 낮은 권한 계정으로 실행되는지 "
                "운영자가 확인하십시오.",
                "No application pool was found. The operator confirms each pool runs as a "
                "low-privilege account.",
            ),
        )
    if high:
        return _verdict(
            "WEB-09",
            ItemStatus.FAIL,
            tr(
                "LocalSystem처럼 높은 권한으로 실행되는 응용 프로그램 풀이 있습니다. "
                "ApplicationPoolIdentity 등 낮은 권한 계정으로 바꾸십시오.",
                "An application pool runs with high privilege, such as LocalSystem. Change "
                "it to a low-privilege account such as ApplicationPoolIdentity.",
            ),
            high,
        )
    if named:
        return _review(
            "WEB-09",
            tr(
                "지정 계정(SpecificUser)으로 실행되는 응용 프로그램 풀이 있습니다. 그 계정의 "
                "권한은 이 파일에 없으므로, 관리자 권한이 아닌 낮은 권한 계정인지 운영자가 "
                "확인하십시오.",
                "An application pool runs as a named account (SpecificUser). Its privilege is "
                "not in this file, so the operator confirms the account is a low-privilege "
                "one, not an administrator.",
            ),
            named,
        )
    return _verdict(
        "WEB-09",
        ItemStatus.PASS,
        tr(
            "응용 프로그램 풀이 LocalSystem 같은 높은 권한으로 실행되지 않습니다.",
            "No application pool runs with high privilege such as LocalSystem.",
        ),
        identities,
    )


def _proxy(found: Installation) -> Verdict:
    """WEB-10: a forwarding proxy (ARR) must be turned on only when it is needed."""
    for section in found.web_servers():
        proxy = _find(section.element, "proxy")
        if proxy is not None and _bool(proxy.get("enabled")) is True:
            return _review(
                "WEB-10",
                tr(
                    "Application Request Routing 프록시가 켜져 있습니다. 포워딩 프록시가 "
                    "필요한지, 열린 프록시가 아닌지 운영자가 확인하십시오.",
                    "The Application Request Routing proxy is on. The operator confirms a "
                    "forwarding proxy is needed and is not an open proxy.",
                ),
                [f'{section.scope}: proxy enabled="true"'],
            )
    return _verdict(
        "WEB-10",
        ItemStatus.PASS,
        tr(
            "포워딩 프록시(ARR)가 켜져 있지 않습니다.",
            "No forwarding proxy (ARR) is turned on.",
        ),
        ["proxy enabled != true"],
    )


def _document_root(found: Installation) -> Verdict:
    """WEB-11: the content should be served from a path of its own, not the default root."""
    default_roots = ("%systemdrive%\\inetpub\\wwwroot", "c:\\inetpub\\wwwroot")
    defaults = []
    paths = []
    for site in found.sites:
        name = site.get("name", "")
        for app in (c for c in site if _tag(c) == "application"):
            for vdir in (c for c in app if _tag(c) == "virtualDirectory"):
                physical = (vdir.get("physicalPath") or "").strip()
                if not physical:
                    continue
                paths.append(f"{name}: {physical}")
                if physical.lower().rstrip("\\") in [r.rstrip("\\") for r in default_roots]:
                    defaults.append(f'{name}: physicalPath="{physical}"')
    if not paths:
        return _review(
            "WEB-11",
            tr(
                "사이트의 실제 경로를 찾지 못했습니다. 콘텐츠를 기본 경로가 아닌 별도의 경로에서 "
                "제공하는지 운영자가 확인하십시오.",
                "No site physical path was found. The operator confirms the content is "
                "served from a path of its own, not the default root.",
            ),
        )
    if defaults:
        return _review(
            "WEB-11",
            tr(
                "기본 경로(inetpub\\wwwroot)에서 제공하는 사이트가 있습니다. 가이드의 조치 "
                "사례는 콘텐츠를 별도의 경로로 옮기는 것입니다.",
                "A site is served from the default path (inetpub\\wwwroot). The guide's "
                "example is to move the content to a path of its own.",
            ),
            defaults,
        )
    return _verdict(
        "WEB-11",
        ItemStatus.PASS,
        tr(
            "사이트가 기본 경로(inetpub\\wwwroot)가 아닌 별도의 경로에서 제공됩니다.",
            "The sites are served from a path of their own, not the default inetpub\\wwwroot.",
        ),
        paths,
    )


def _links(found: Installation) -> Verdict:
    """WEB-12: IIS has no symbolic-link option; junctions are a Windows matter."""
    return _review(
        "WEB-12",
        tr(
            "IIS에는 심볼릭 링크를 따라가는 설정이 없습니다. 콘텐츠 경로에 외부로 연결되는 "
            "정션이나 심볼릭 링크가 없는지 운영자가 확인하십시오.",
            "IIS has no setting to follow symbolic links. The operator confirms the content "
            "path has no junction or symbolic link that leads outside it.",
        ),
    )


def _config_files(found: Installation) -> Verdict:
    """WEB-13: web.config and other hidden segments must not be downloadable."""
    exposed = []
    for section in found.web_servers():
        for filtering in _find_all(section.element, "security", "requestFiltering"):
            for extensions in _find_all(filtering, "fileExtensions"):
                for entry in extensions:
                    ext = (entry.get("fileExtension") or "").lower()
                    tag = _tag(entry)
                    # A denied extension is undone either by adding it back as allowed, or by
                    # removing the default deny for it.
                    if ext in DENIED_EXTENSIONS and (
                        (tag == "add" and _bool(entry.get("allowed"))) or tag == "remove"
                    ):
                        exposed.append(f"{section.scope}: fileExtensions {tag} {ext}")
            for hidden in _find_all(filtering, "hiddenSegments"):
                for entry in hidden:
                    segment = (entry.get("segment") or "").lower()
                    if _tag(entry) == "remove" and segment in HIDDEN_SEGMENTS:
                        exposed.append(
                            f'{section.scope}: hiddenSegments remove segment="{segment}"'
                        )
    if exposed:
        return _verdict(
            "WEB-13",
            ItemStatus.FAIL,
            tr(
                "설정 파일 등을 가리는 요청 필터링이 약화되어 web.config나 숨김 경로가 외부에 "
                "노출될 수 있습니다.",
                "The request filtering that hides configuration files is weakened, so "
                "web.config or a hidden segment could be exposed.",
            ),
            exposed,
        )
    return _verdict(
        "WEB-13",
        ItemStatus.PASS,
        tr(
            "요청 필터링이 web.config와 숨김 경로(bin, App_Data 등)의 다운로드를 "
            "기본값대로 막습니다.",
            "Request filtering blocks web.config and the hidden segments (bin, App_Data and "
            "the like) from being downloaded, as by default.",
        ),
        ["requestFiltering keeps the default hiddenSegments and denies .config"],
    )


def _file_permissions(found: Installation) -> Verdict:
    """WEB-14: NTFS permissions on the content files are not in these files."""
    return _review(
        "WEB-14",
        tr(
            "웹 경로 파일의 접근 권한은 NTFS 권한에 있어 이 파일로는 확인하지 못합니다. 콘텐츠 "
            "파일에 필요한 계정만 접근할 수 있는지 운영자가 확인하십시오.",
            "Access control for the files in the web path is set by NTFS permissions, not in "
            "these files. The operator confirms only the needed accounts can reach the "
            "content files.",
        ),
    )


def _script_mappings(found: Installation) -> Verdict:
    """WEB-15: handler mappings for extensions the service does not use should be removed."""
    mappings = []
    for section in found.web_servers():
        handlers = _find(section.element, "handlers")
        if handlers is None:
            continue
        for entry in handlers:
            if _tag(entry) != "add":
                continue
            path = (entry.get("path") or "").lower()
            if any(path.endswith(ext) for ext in SCRIPT_EXTENSIONS):
                mappings.append(f"{section.scope}: handler {entry.get('path')}")
    if mappings:
        return _review(
            "WEB-15",
            tr(
                "서비스가 쓰지 않을 수 있는 스크립트 매핑이 있습니다. 사용하지 않는 핸들러 "
                "매핑은 제거하십시오.",
                "There are handler mappings the service may not use. Remove the handler "
                "mappings that are not used.",
            ),
            mappings,
        )
    return _verdict(
        "WEB-15",
        ItemStatus.PASS,
        tr(
            "가이드가 사례로 드는 불필요한 스크립트 매핑(.printer, .htr 등)이 없습니다.",
            "None of the unneeded script mappings the guide gives as examples (.printer, "
            ".htr and the like) is present.",
        ),
        ["no handler for the sample script extensions"],
    )


def _ssi(found: Installation) -> Verdict:
    """WEB-19: server-side includes should be on only when they are needed."""
    present = []
    for section in found.web_servers():
        handlers = _find(section.element, "handlers")
        if handlers is None:
            continue
        for entry in handlers:
            path = (entry.get("path") or "").lower()
            name = (entry.get("name") or "").lower()
            if _tag(entry) == "add" and (
                "ssinc" in name or path.endswith((".stm", ".shtm", ".shtml"))
            ):
                present.append(f"{section.scope}: handler {entry.get('path')}")
    if present:
        return _review(
            "WEB-19",
            tr(
                "서버 측 포함(SSI) 핸들러가 설정되어 있습니다. SSI가 필요한지, 필요 없으면 "
                "제거할지 운영자가 확인하십시오.",
                "A server-side include (SSI) handler is configured. The operator confirms "
                "SSI is needed, and removes it if not.",
            ),
            present,
        )
    return _verdict(
        "WEB-19",
        ItemStatus.PASS,
        tr(
            "서버 측 포함(SSI) 핸들러(.stm, .shtm 등)가 설정되어 있지 않습니다.",
            "No server-side include (SSI) handler (.stm, .shtm and the like) is configured.",
        ),
        ["no SSI handler mapping"],
    )


def _uploads(found: Installation) -> Verdict:
    """WEB-24: a separate upload path with its own permissions is an operator matter."""
    return _review(
        "WEB-24",
        tr(
            "업로드 경로와 그 권한은 애플리케이션 설정과 NTFS 권한에 있어 이 파일로는 확인하지 "
            "못합니다. 업로드 디렉터리가 별도로 있고 실행 권한이 없는지 운영자가 확인하십시오.",
            "The upload path and its permissions are in the application settings and NTFS "
            "permissions, not in these files. The operator confirms a separate upload "
            "directory exists and that it cannot execute scripts.",
        ),
    )


def _patch() -> Verdict:
    """WEB-25: the patch level cannot be judged from configuration files."""
    return _review(
        "WEB-25",
        tr(
            "보안 패치 적용 여부는 설정 파일로 판정할 수 없습니다. Windows Update와 IIS 보안 "
            "공지로 운영자가 확인하십시오. ASP.NET 애플리케이션을 운영하는 서버는 .NET "
            "Framework의 보안 업데이트가 설치되어 있는지도 확인하십시오. 업데이트에 따라서는 "
            "서버를 다시 시작해야 적용됩니다.",
            "Whether security patches are applied cannot be judged from configuration files. "
            "The operator confirms it with Windows Update and the IIS security advisories. "
            "On a server that runs ASP.NET applications, confirm as well that the security "
            "updates of .NET Framework are installed. Some updates take effect only after "
            "the server is restarted.",
        ),
    )


def _logs(found: Installation) -> Verdict:
    """WEB-26: logging config is in applicationHost.config; log file permissions are NTFS.

    Only the sites that carry a logFile element can be spoken to. When none does, the
    configuration says nothing about logging and the item is left unknown, as it is for the
    other servers when no log is found."""
    directories = []
    for site in found.sites:
        log = next((c for c in site if _tag(c) == "logFile"), None)
        if log is not None and log.get("directory"):
            directories.append(f"{site.get('name', '')}: {log.get('directory')}")
    if not directories:
        return _verdict(
            "WEB-26",
            ItemStatus.UNKNOWN,
            tr(
                "사이트의 로그 설정(logFile)이 이 설정 파일에 없어 로그 보관 여부와 위치를 "
                "확인하지 못했습니다. 운영자가 직접 확인하십시오.",
                "No site logging setting (logFile) is in this configuration, so whether and "
                "where logs are kept was not seen. The operator confirms it directly.",
            ),
            [],
        )
    return _review(
        "WEB-26",
        tr(
            "로그 디렉터리는 설정에 있으나 그 파일과 디렉터리의 접근 권한은 NTFS 권한에 있어 "
            "이 파일로는 확인하지 못합니다. 로그에 필요한 계정만 접근할 수 있는지 운영자가 "
            "확인하십시오.",
            "The log directory is in the configuration, but the permissions of the log "
            "files and directory are NTFS permissions, not in these files. The operator "
            "confirms only the needed accounts can reach the logs.",
        ),
        directories,
    )


def inspect(
    path: Path,
    *,
    running: list[Process] | None = None,
) -> tuple[ServerInfo, list[Verdict], list[str]]:
    """Read the IIS configuration at ``path`` and judge each item IIS is a target of.

    Returns the server, the verdicts and what could not be read. A pass that a site's
    unread web.config could change is held back to "could not check". Raises
    :class:`ConfigError` when applicationHost.config cannot be read or parsed.
    """
    found = load(path)
    info = ServerInfo(kind=ServerKind.IIS, config=found.config, files=found.files)
    items: list[tuple[str, Callable[[], Verdict]]] = [
        ("WEB-02", lambda: _passwords(found)),
        ("WEB-03", lambda: _password_file(found)),
        ("WEB-05", lambda: _isapi_cgi(found)),
        ("WEB-06", lambda: _parent_paths(found)),
        ("WEB-08", lambda: _upload_size(found)),
        ("WEB-09", lambda: _process_privilege(found)),
        ("WEB-10", lambda: _proxy(found)),
        ("WEB-11", lambda: _document_root(found)),
        ("WEB-12", lambda: _links(found)),
        ("WEB-13", lambda: _config_files(found)),
        ("WEB-14", lambda: _file_permissions(found)),
        ("WEB-15", lambda: _script_mappings(found)),
        ("WEB-19", lambda: _ssi(found)),
        ("WEB-24", lambda: _uploads(found)),
        ("WEB-25", lambda: _patch()),
        ("WEB-26", lambda: _logs(found)),
    ]
    gaps = found.gaps()
    verdicts = []
    for code, judge in items:
        verdict = hold_back(_guarded(code, judge), gaps)
        if code in OVERRIDABLE and verdict.status is ItemStatus.PASS and not found.sites_accounted:
            verdict = Verdict(
                code=verdict.code,
                server=ServerKind.IIS,
                status=ItemStatus.REVIEW,
                summary=tr(
                    "서버 전체 설정에서는 안전하지만, 일부 사이트의 web.config를 읽지 못해 "
                    "그 사이트가 이 설정을 재정의했는지 확인하지 못했습니다. 사이트별로 "
                    "확인하십시오. 읽은 범위에서는 다음과 같습니다: " + verdict.summary,
                    "The server-wide setting is safe, but a site's web.config was not read, "
                    "so whether that site overrides it was not seen. Confirm it per site. "
                    "Within what was read: " + verdict.summary,
                ),
                evidence=verdict.evidence,
            )
        verdicts.append(verdict)
    return info, verdicts, found.problems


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

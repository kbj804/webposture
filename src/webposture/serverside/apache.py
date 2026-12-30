"""Apache HTTP Server: read ``apache2.conf`` or ``httpd.conf`` with its includes."""

from __future__ import annotations

import fnmatch
import glob
import posixpath
import re
import shutil
import subprocess
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Final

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
    piped,
    redact,
)
from webposture.serverside.processes import Process, apache_processes

MAX_FILES = 5000
MAX_DEPTH = 10
MAX_BYTES = 2_000_000

DEFAULT_CONFIGS = (
    "/etc/apache2/apache2.conf",
    "/etc/httpd/conf/httpd.conf",
    "/usr/local/apache2/conf/httpd.conf",
    "/usr/local/etc/apache24/httpd.conf",
    "/etc/apache2/httpd.conf",
)

_VARIABLE_AWARE: Final = frozenset(
    {"user", "group", "errorlog", "customlog", "transferlog", "include", "includeoptional"}
)
"""Directives whose items handle a variable without a value themselves."""

DEFAULT_ROOTS = frozenset(
    {
        "/var/www/html",
        "/var/www",
        "/usr/local/apache2/htdocs",
        "/usr/local/apache/htdocs",
        "/srv/www/htdocs",
        "/var/www/localhost/htdocs",
        "/usr/local/www/apache24/data",
    }
)
"""Document roots an installation comes with."""

SYSTEM_PATHS = frozenset(
    {"/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/opt", "/proc", "/root"}
    | {"/sbin", "/srv", "/sys", "/tmp", "/usr", "/var"}
)

_TRANSPARENT = frozenset(
    {"ifmodule", "ifdefine", "ifversion", "iffile", "ifdirective", "ifsection"}
)
"""Sections that only decide whether their content applies. Their content is read as if
it applied: an inspection cannot evaluate the condition."""


class ConfigError(Exception):
    """The configuration could not be read or is not well formed."""


@dataclass(frozen=True)
class Node:
    """One directive, or a section such as ``<Directory>`` with what it contains."""

    name: str
    args: tuple[str, ...]
    children: tuple[Node, ...] | None
    file: str
    line: int

    @property
    def key(self) -> str:
        return self.name.lower()

    @property
    def where(self) -> str:
        return f"{self.file}:{self.line}"

    @property
    def text(self) -> str:
        body = " ".join((self.name, *self.args))
        if self.children is not None:
            body = f"<{body}>"
        return f"{self.where} {body}"


_ARGUMENT = re.compile(r'"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'|(\S+)')
_VARIABLE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_EXPORT = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")


def split_arguments(text: str) -> list[str]:
    """The arguments of a directive, with quotes removed."""
    found = []
    for double, single, bare in _ARGUMENT.findall(text):
        if bare:
            found.append(bare)
        elif double or not single:
            found.append(re.sub(r"\\(.)", r"\1", double))
        else:
            found.append(single)
    return found


def read_envvars(path: Path) -> dict[str, str]:
    """The variables a Debian-style ``envvars`` file exports, as far as they are literal."""
    values: dict[str, str] = {}
    try:
        confine.check(path)
        text = path.read_text("utf-8", errors="replace")
    except OSError:
        return values
    for line in text.splitlines():
        match = _EXPORT.match(line.split("#", 1)[0])
        if not match:
            continue
        value = match.group(2).strip().strip("\"'").replace("$SUFFIX", "")
        if "$" not in value and "`" not in value:
            values[match.group(1)] = value
    return values


def _read(path: Path) -> str:
    try:
        confine.check(path)
        if path.stat().st_size > MAX_BYTES:
            raise ConfigError(f"{path}: file is too large to be a configuration file")
        return path.read_text("utf-8", errors="replace")
    except OSError as exc:
        raise ConfigError(f"{path}: {exc.strerror or exc}") from exc


def _logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """Lines with continuation lines joined, without blank lines and comments."""
    pending = ""
    start = 0
    # The server ends a line at a newline only, and joins a continued line as it is.
    for number, raw in enumerate(text.split("\n"), start=1):
        raw = raw.removesuffix("\r")
        if not pending:
            start = number
        if raw.endswith("\\"):
            pending += raw[:-1]
            continue
        line = (pending + raw).strip()
        pending = ""
        if line and not line.startswith("#"):
            yield start, line


class Config:
    """The directives of the main configuration file with every include in its place."""

    def __init__(self, main: Path) -> None:
        self.main = main
        self.root = main.parent.parent if main.parent.name == "conf" else main.parent
        self.variables = read_envvars(main.parent / "envvars")
        self.files: list[str] = []
        self.unresolved: set[str] = set()
        self.gaps: list[str] = []
        """What could not be read although the configuration refers to it."""

        self._loose: list[str] = []
        """Lines that keep a variable without a value, where no item allows for that."""

        self._loading: list[str] = []
        self._loads = 0
        self.nodes = self._load(main, 0)
        for line in self._loose:
            self.gaps.append(
                tr(
                    f"{line}: 변수의 값을 알 수 없습니다",
                    f"{line}: the value of the variable is not known",
                )
            )

    def _substitute(self, value: str) -> str:
        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name in self.variables:
                return self.variables[name]
            self.unresolved.add(name)
            return match.group(0)

        return _VARIABLE.sub(replace, value)

    def path(self, value: str) -> Path:
        """A path of the configuration, relative to ``ServerRoot`` when it is relative."""
        path = Path(value)
        return path if path.is_absolute() else self.root / path

    def resolved(self, value: str) -> str:
        """The path as the server resolves it, as text without ``.`` or a trailing slash."""
        return _normal(str(self.path(value)))

    def _include(self, pattern: str, depth: int, where: str) -> list[Node]:
        if "${" in pattern:
            self.gaps.append(
                tr(
                    f"{where} Include {pattern}: 변수의 값을 알 수 없어 읽지 못했습니다",
                    f"{where} Include {pattern}: not read, the value of the variable is not known",
                )
            )
            return []
        target = self.path(pattern)
        closed = files.closed_directories(str(target / "x" if target.is_dir() else target))
        for directory in closed:
            self.gaps.append(
                tr(
                    f"{where} Include {pattern}: {directory} 디렉터리를 읽을 권한이 없습니다",
                    f"{where} Include {pattern}: no permission to read the directory {directory}",
                )
            )
        if closed and not glob.has_magic(str(target.parent)):
            return []
        if target.is_dir():
            # A directory that may not be read is not walked at all.
            walk = target.rglob("*") if confine.inside(target) else iter([target])
            names = sorted(str(path) for path in walk if path.is_file() or path == target)
        else:
            names = sorted(glob.glob(str(target)))
        if any(not confine.inside(name) for name in names):
            self.gaps.append(f"{where} Include {pattern}: {confine.refusal()}")
            names = [name for name in names if confine.inside(name)]
        found: list[Node] = []
        for name in names:
            path = Path(name)
            # A file may be included in several places; only a loop is skipped.
            if path.is_file() and name not in self._loading:
                found.extend(self._load(path, depth + 1))
        return found

    def _load(self, path: Path, depth: int) -> tuple[Node, ...]:
        if depth > MAX_DEPTH:
            raise ConfigError(f"{path}: includes are nested too deeply")
        self._loads += 1
        if self._loads > MAX_FILES:
            raise ConfigError(f"{path}: too many configuration files")
        if str(path) not in self.files:
            self.files.append(str(path))
        self._loading.append(str(path))
        try:
            return self._parse(path, depth)
        finally:
            self._loading.pop()

    def _parse(self, path: Path, depth: int) -> tuple[Node, ...]:
        stack: list[tuple[str, tuple[str, ...], int, list[Node]]] = []
        current: list[Node] = []
        for line, text in _logical_lines(_read(path)):
            if text.startswith("</"):
                if not stack:
                    raise ConfigError(f"{path}:{line}: closing tag without a section")
                name, args, opened, outer = stack.pop()
                outer.append(Node(name, args, tuple(current), str(path), opened))
                current = outer
                continue
            if text.startswith("<"):
                if not text.endswith(">"):
                    raise ConfigError(f"{path}:{line}: section tag is not closed")
                words = split_arguments(self._substitute(text[1:-1]))
                if not words:
                    raise ConfigError(f"{path}:{line}: section without a name")
                stack.append((words[0], tuple(words[1:]), line, current))
                current = []
                continue
            words = split_arguments(self._substitute(text))
            if not words:
                continue
            name, args = words[0], tuple(words[1:])
            key = name.lower()
            if key not in _VARIABLE_AWARE and any("${" in arg for arg in args):
                self._loose.append(redact(f"{path}:{line} {text}"))
            if key == "define" and len(args) >= 2:
                self.variables[args[0]] = args[1]
            elif key == "serverroot" and args and not stack:
                self.root = Path(args[0])
            elif key in {"include", "includeoptional"} and args:
                current.extend(self._include(args[0], depth, f"{path}:{line}"))
                continue
            elif key == "use" and args and not any(item[0].lower() == "macro" for item in stack):
                self.gaps.append(
                    tr(
                        f"{path}:{line} Use {args[0]}: 매크로는 펼쳐서 읽지 않습니다",
                        f"{path}:{line} Use {args[0]}: macros are not expanded",
                    )
                )
            current.append(Node(name, args, None, str(path), line))
        if stack:
            raise ConfigError(f"{path}:{stack[-1][2]}: section <{stack[-1][0]}> is not closed")
        return tuple(current)

    def walk(self) -> Iterator[tuple[Node, tuple[Node, ...]]]:
        """Every node with the sections it sits in, outermost first."""

        def visit(
            items: tuple[Node, ...], parents: tuple[Node, ...]
        ) -> Iterator[tuple[Node, tuple[Node, ...]]]:
            for item in items:
                yield item, parents
                # The body of a <Macro> is a template with $parameters, not settings.
                if item.children and item.key != "macro":
                    yield from visit(item.children, (*parents, item))

        return visit(self.nodes, ())

    def find(self, *names: str) -> list[Node]:
        wanted = {name.lower() for name in names}
        return [node for node, _ in self.walk() if node.children is None and node.key in wanted]

    def modules(self) -> set[str]:
        """The identifiers of the modules loaded with ``LoadModule``."""
        return {node.args[0] for node in self.find("LoadModule") if node.args}


def scope(parents: tuple[Node, ...]) -> Node | None:
    """The innermost section that limits where a directive applies."""
    for parent in reversed(parents):
        if parent.key not in _TRANSPARENT:
            return parent
    return None


def _scope_text(parents: tuple[Node, ...]) -> str:
    section = scope(parents)
    if section is None:
        return tr("서버 전역", "server-wide")
    return "<" + " ".join((section.name, *section.args)) + ">"


def _normal(path: str) -> str:
    """The path as the server resolves it: no doubled slash, no ``.``, no trailing slash."""
    return posixpath.normpath(path) if path else path


def _enables(node: Node, option: str) -> bool:
    """Whether an ``Options`` directive turns ``option`` on."""
    wanted = option.lower()
    for argument in node.args:
        name = argument.lstrip("+").lower()
        if argument.startswith("-"):
            continue
        if name == wanted or (name == "all" and wanted != "multiviews"):
            return True
    return False


def _absolute(node: Node) -> bool:
    """Whether an ``Options`` directive replaces the inherited options."""
    return bool(node.args) and not any(arg.startswith(("+", "-")) for arg in node.args)


def _verdict(code: str, status: ItemStatus, summary: str, evidence: list[str]) -> Verdict:
    return Verdict(
        code=code, server=ServerKind.APACHE, status=status, summary=summary, evidence=cut(evidence)
    )


def version(run_binary: bool) -> str | None:
    """The first line ``apache2 -v`` or ``httpd -v`` prints."""
    if not run_binary:
        return None
    for name in ("apache2", "httpd"):
        program = shutil.which(name)
        if program is None:
            continue
        try:
            done = subprocess.run(
                [program, "-v"], capture_output=True, text=True, timeout=5, check=False
            )
        except (OSError, subprocess.SubprocessError):
            continue
        for line in done.stdout.splitlines():
            if line.lower().startswith("server version:"):
                return line.split(":", 1)[1].strip()
    return None


# --- the items ---------------------------------------------------------------------------


def _document_roots(config: Config) -> list[Node]:
    return [node for node in config.find("DocumentRoot") if node.args]


def _options(config: Config) -> list[tuple[Node, tuple[Node, ...]]]:
    return [
        (node, parents)
        for node, parents in config.walk()
        if node.children is None and node.key == "options"
    ]


def _option_line(node: Node, parents: tuple[Node, ...]) -> str:
    return f"{node.text} ({_scope_text(parents)})"


_OPTIONS_OVERRIDE: Final = (("options",), ("options",))
"""The override classes and the directives that let ``.htaccess`` change ``Options``."""


def _overrides(config: Config, classes: tuple[str, ...], directives: tuple[str, ...]) -> list[str]:
    """Lines that let a ``.htaccess`` file use the given directives.

    ``AllowOverride All`` or one of the override ``classes``, and ``AllowOverrideList``
    naming one of the ``directives``.
    """
    found = []
    for node in config.find("AllowOverride"):
        words = [arg.lower() for arg in node.args]
        if any(word == "all" or word.startswith(classes) for word in words):
            found.append(node.text)
    for node in config.find("AllowOverrideList"):
        if any(arg.lower() in directives for arg in node.args):
            found.append(node.text)
    return found


def _with_overrides(
    config: Config,
    verdict: Verdict,
    classes: tuple[str, ...] = _OPTIONS_OVERRIDE[0],
    directives: tuple[str, ...] = _OPTIONS_OVERRIDE[1],
) -> Verdict:
    """A pass needs review where ``.htaccess`` files may change what the item is about."""
    allowed = _overrides(config, classes, directives)
    if verdict.status is not ItemStatus.PASS or not allowed:
        return verdict
    return _verdict(
        verdict.code,
        ItemStatus.REVIEW,
        tr(
            "주 설정에서는 문제가 없으나, 아래 설정이 .htaccess 파일에서 이 항목의 설정을 "
            "바꾸도록 허용합니다. .htaccess 파일은 읽지 않으므로 그 디렉터리의 .htaccess를 "
            "확인하십시오.",
            "Nothing is wrong in the main configuration, but the settings below let "
            ".htaccess files change what this item is about. .htaccess files are not read, "
            "so check the ones in those directories.",
        ),
        allowed,
    )


def _reaches_everything(pattern: str) -> bool | None:
    """Whether a ``ScriptAliasMatch`` pattern takes any path. ``None`` when it cannot be told."""
    try:
        compiled = re.compile(pattern)
    except re.error:
        return None
    return all(compiled.search(path) for path in ("/", "/index.html", "/a9/b7/c5.txt"))


def _cgi_scope(parents: tuple[Node, ...], roots: set[str]) -> str:
    """``wide``, ``limited`` or ``unclear`` for where an ExecCGI setting applies."""
    section = scope(parents)
    if section is None or section.key == "virtualhost":
        return "wide"
    target = section.args[0] if section.args else ""
    if section.key == "directory" and target and target != "~":
        path = _normal(target)
        if glob.has_magic(path):
            # <Directory "/srv/*">: wide when a document root, or a directory above one,
            # matches the pattern.
            above = {root for root in roots} | {
                str(parent) for root in roots for parent in Path(root).parents
            }
            return "wide" if any(fnmatch.fnmatchcase(item, path) for item in above) else "unclear"
        covers_root = any(root == path or root.startswith(path.rstrip("/") + "/") for root in roots)
        return "wide" if path == "/" or covers_root else "limited"
    if section.key == "location" and target and target != "~":
        return "wide" if _normal(target) == "/" else "limited"
    # <Files>, <If>, <DirectoryMatch> and the like: where they apply is not worked out.
    return "unclear"


def _cgi(config: Config) -> Verdict:
    loaded = config.modules()
    if loaded and not loaded & {"cgi_module", "cgid_module"}:
        return _verdict(
            "WEB-05",
            ItemStatus.PASS,
            tr(
                "CGI 모듈(mod_cgi, mod_cgid)을 로드하지 않습니다.",
                "The CGI modules (mod_cgi, mod_cgid) are not loaded.",
            ),
            [],
        )
    roots = {config.resolved(node.args[0]) for node in _document_roots(config)}
    lines: dict[str, list[str]] = {"wide": [], "limited": [], "unclear": []}
    for node, parents in _options(config):
        if _enables(node, "ExecCGI"):
            lines[_cgi_scope(parents, roots)].append(_option_line(node, parents))
    for node in config.find("ScriptAlias"):
        whole = bool(node.args) and _normal(node.args[0]) == "/"
        lines["wide" if whole else "limited"].append(node.text)
    for node in config.find("ScriptAliasMatch"):
        everything = _reaches_everything(node.args[0]) if node.args else None
        reach = "wide" if everything else ("unclear" if everything is None else "limited")
        lines[reach].append(node.text)
    if lines["wide"]:
        return _verdict(
            "WEB-05",
            ItemStatus.FAIL,
            tr(
                "CGI 실행(ExecCGI)이 서버 전체나 웹 서비스 경로 전체에 허용되어 있습니다.",
                "CGI execution (ExecCGI) is allowed for the whole server or the whole web root.",
            ),
            lines["wide"],
        )
    if lines["unclear"]:
        return _verdict(
            "WEB-05",
            ItemStatus.REVIEW,
            tr(
                "CGI 실행을 허용한 구역 가운데 적용 범위를 설정만으로 정할 수 없는 것이 "
                "있습니다. 필요한 디렉터리로 한정되어 있는지 확인하십시오.",
                "Some sections that allow CGI execution have a reach that cannot be told "
                "from the configuration. Confirm that it is limited to the directories "
                "that need it.",
            ),
            lines["unclear"] + lines["limited"],
        )
    if lines["limited"]:
        return _with_overrides(
            config,
            _verdict(
                "WEB-05",
                ItemStatus.PASS,
                tr(
                    "CGI 실행이 아래 디렉터리로 한정되어 있습니다. 쓰지 않는 것은 제거하십시오.",
                    "CGI execution is limited to the directories below. Remove the ones that "
                    "are not used.",
                ),
                lines["limited"],
            ),
        )
    return _with_overrides(
        config,
        _verdict(
            "WEB-05",
            ItemStatus.PASS,
            tr(
                "CGI 실행을 허용한 디렉터리가 없습니다.",
                "No directory allows CGI execution.",
            ),
            [],
        ),
    )


def _parent_access(config: Config) -> Verdict:
    evidence = [node.text for node in config.find("AllowOverride", "AuthType")]
    return _verdict(
        "WEB-06",
        ItemStatus.REVIEW,
        tr(
            "가이드의 조치 사례는 접근을 제한할 디렉터리에 사용자 인증을 두는 것입니다"
            "(AllowOverride AuthConfig와 .htaccess). 제한이 필요한 디렉터리에 인증이나 "
            "접근 통제가 걸려 있는지 확인하십시오.",
            "The guide's example is to put user authentication on the directories to be "
            "restricted (AllowOverride AuthConfig and .htaccess). Confirm that those "
            "directories have authentication or access control.",
        ),
        evidence,
    )


def _number(value: str) -> int | None:
    try:
        return int(value)
    except ValueError:
        return None


def _body_size(config: Config) -> Verdict:
    limits = [
        (node, parents)
        for node, parents in config.walk()
        if node.children is None and node.key == "limitrequestbody" and node.args
    ]
    unlimited = [node for node, _ in limits if _number(node.args[0]) == 0]
    if unlimited:
        return _verdict(
            "WEB-08",
            ItemStatus.FAIL,
            tr(
                "LimitRequestBody가 0이어서 요청 본문 크기를 제한하지 않는 위치가 있습니다.",
                "LimitRequestBody is 0 somewhere, which leaves the request body size unlimited.",
            ),
            [node.text for node in unlimited],
        )

    def at_the_top(parents: tuple[Node, ...]) -> bool:
        """Set outside every section, or in ``<Directory />``."""
        section = scope(parents)
        return section is None or (section.key == "directory" and section.args[:1] == ("/",))

    hosts = [
        node for node, _ in config.walk() if node.children is not None and node.key == "virtualhost"
    ]
    limited_hosts = set()
    general = []
    for node, parents in limits:
        inside = [parent for parent in parents if parent.key == "virtualhost"]
        section = scope(parents)
        if not inside and at_the_top(parents):
            general.append(node)
        elif inside and (section is inside[-1] or at_the_top(parents)):
            limited_hosts.add(id(inside[-1]))
    if hosts and all(id(host) in limited_hosts for host in hosts):
        general += [node for node, _ in limits]
    if not general:
        return _verdict(
            "WEB-08",
            ItemStatus.REVIEW,
            tr(
                "서버 전체에 적용되는 LimitRequestBody 지시어가 없습니다. 2.4.53 이하의 "
                "기본값은 0(제한 없음)이고 2.4.54부터는 1GiB입니다. 배포판에 따라 이전 "
                "버전에도 새 기본값이 들어가 있으므로 버전만으로 판정하지 않습니다. 가이드의 "
                "조치 사례는 5,000,000바이트로 제한하는 것입니다.",
                "No LimitRequestBody directive applies to the whole server. The default is 0 "
                "(unlimited) up to 2.4.53 and 1 GiB from 2.4.54. Some distributions carry "
                "the new default in older versions, so the version alone does not decide "
                "this. The guide's example limits the size to 5,000,000 bytes.",
            ),
            [node.text for node, _ in limits],
        )
    return _with_overrides(
        config,
        _verdict(
            "WEB-08",
            ItemStatus.PASS,
            tr(
                "요청 본문 크기가 제한되어 있습니다. 가이드는 5MB를 권고합니다.",
                "The request body size is limited. The guide recommends 5 MB.",
            ),
            [node.text for node, _ in limits],
        ),
        classes=("all",),
        directives=("limitrequestbody",),
    )


def _is_root(user: str) -> bool:
    """Whether a ``User`` value names root, by name or as ``#0``."""
    return user == "root" or (user.startswith("#") and _number(user[1:]) == 0)


def _account(config: Config, running: list[Process]) -> Verdict:
    users = [node for node in config.find("User") if node.args]
    found = apache_processes(running)
    evidence = [node.text for node in users]
    accounts = sorted({item.user for item in found})
    if found:
        evidence.append(
            tr(
                f"실행 중인 프로세스 {len(found)}개의 계정: {', '.join(accounts)}",
                f"accounts of the {len(found)} running processes: {', '.join(accounts)}",
            )
        )
    configured_root = any(_is_root(node.args[0]) for node in users)
    all_root = bool(found) and all(item.uid == 0 for item in found) and len(found) > 1
    if configured_root or all_root:
        return _verdict(
            "WEB-09",
            ItemStatus.FAIL,
            tr(
                "요청을 처리하는 프로세스가 root 계정으로 실행됩니다.",
                "The processes that serve requests run as root.",
            ),
            evidence,
        )
    unresolved = [node for node in users if "${" in node.args[0]]
    if not users or unresolved:
        if any(item.uid != 0 for item in found):
            return _verdict(
                "WEB-09",
                ItemStatus.PASS,
                tr(
                    "요청을 처리하는 프로세스가 root가 아닌 계정으로 실행 중입니다.",
                    "The processes that serve requests are running as an account other than root.",
                ),
                evidence,
            )
        return _verdict(
            "WEB-09",
            ItemStatus.REVIEW,
            tr(
                "User 지시어의 값을 설정 파일에서 확인하지 못했습니다. 실행 계정을 직접 "
                "확인하십시오.",
                "The value of the User directive could not be read from the configuration. "
                "Check the account the server runs as yourself.",
            ),
            evidence,
        )
    return _verdict(
        "WEB-09",
        ItemStatus.PASS,
        tr(
            "요청을 처리하는 프로세스가 root가 아닌 계정으로 실행됩니다.",
            "The processes that serve requests run as an account other than root.",
        ),
        evidence,
    )


def _proxy_flag(node: Node) -> bool:
    """Whether a ``RewriteRule`` carries the proxy flag (``P`` or ``proxy``)."""
    if len(node.args) < 3:
        return False
    flags = node.args[-1].strip()
    if not (flags.startswith("[") and flags.endswith("]")):
        return False
    return any(flag.strip().lower() in {"p", "proxy"} for flag in flags[1:-1].split(","))


def _proxy(config: Config) -> Verdict:
    forward = [
        node
        for node in config.find("ProxyRequests")
        if node.args[:1] and node.args[0].lower() == "on"
    ]
    if forward:
        return _verdict(
            "WEB-10",
            ItemStatus.FAIL,
            tr(
                "ProxyRequests On으로 정방향 프록시가 켜져 있습니다. 접근 통제가 없으면 "
                "외부에서 이 서버를 거쳐 임의의 주소로 요청을 보낼 수 있습니다.",
                "ProxyRequests On turns the forward proxy on. Without access control, "
                "anyone can send requests to arbitrary addresses through this server.",
            ),
            [node.text for node in forward],
        )
    used = config.find("ProxyPass", "ProxyPassMatch", "ProxyPassReverse")
    used += [node for node in config.find("RewriteRule") if _proxy_flag(node)]
    used += [
        node
        for node in config.find("SetHandler")
        if node.args and node.args[0].lower().startswith("proxy:")
    ]
    if not used:
        return _with_overrides(
            config,
            _verdict(
                "WEB-10",
                ItemStatus.PASS,
                tr("프록시 설정이 없습니다.", "There are no proxy settings."),
                [],
            ),
            classes=("fileinfo",),
            directives=("rewriterule", "sethandler", "proxypass"),
        )
    return _verdict(
        "WEB-10",
        ItemStatus.REVIEW,
        tr(
            "프록시 설정이 있습니다. 각각이 서비스에 필요한 것인지 확인하고, 필요 없는 "
            "것은 제거하십시오.",
            "There are proxy settings. Confirm that each one is needed and remove the ones "
            "that are not.",
        ),
        [node.text for node in used],
    )


def _is_default_root(config: Config, value: str) -> bool:
    """Whether a ``DocumentRoot`` is a path an installation comes with, or a system directory."""
    path = config.resolved(value)
    return path in DEFAULT_ROOTS | SYSTEM_PATHS or path == config.resolved("htdocs")


def _document_root(config: Config) -> Verdict:
    roots = _document_roots(config)
    if not roots:
        return _verdict(
            "WEB-11",
            ItemStatus.REVIEW,
            tr(
                "DocumentRoot 지시어가 없습니다. 이 서버가 파일을 직접 제공한다면 설치 시 "
                "기본 경로가 쓰입니다.",
                "There is no DocumentRoot directive. If this server serves files itself, "
                "the installation default is used.",
            ),
            [],
        )
    shared = [node for node in roots if _is_default_root(config, node.args[0])]
    if shared:
        return _verdict(
            "WEB-11",
            ItemStatus.FAIL,
            tr(
                "설치 시 기본 경로나 시스템 디렉터리를 DocumentRoot로 쓰는 설정이 있습니다.",
                "A setting uses an installation default or a system directory as the DocumentRoot.",
            ),
            [node.text for node in shared],
        )
    return _verdict(
        "WEB-11",
        ItemStatus.PASS,
        tr(
            "DocumentRoot가 기본 경로와 분리되어 있습니다. 아래 경로 가운데 쓰지 않는 "
            "것이 있으면 제거하십시오.",
            "The DocumentRoot is separate from the default paths. Remove any of the paths "
            "below that is no longer used.",
        ),
        [node.text for node in roots],
    )


def _resets_links(node: Node, parents: tuple[Node, ...]) -> bool:
    """Whether an ``Options`` directive takes the default FollowSymLinks away server-wide.

    It has to stand at the top of the configuration or in a ``<Directory />`` that is
    itself at the top: inside a virtual host or a conditional section it may not apply.
    """
    top = not parents or (
        len(parents) == 1 and parents[0].key == "directory" and parents[0].args[:1] == ("/",)
    )
    removes = any(arg.lower() == "-followsymlinks" for arg in node.args)
    return top and (_absolute(node) or removes)


def _symlinks(config: Config) -> Verdict:
    options = _options(config)
    lines = [_option_line(node, parents) for node, parents in options]
    enabling = [
        _option_line(node, parents) for node, parents in options if _enables(node, "FollowSymLinks")
    ]
    if enabling:
        return _verdict(
            "WEB-12",
            ItemStatus.FAIL,
            tr(
                "Options에 FollowSymLinks가 있어 심볼릭 링크를 따라갑니다. "
                "SymLinksIfOwnerMatch는 소유자가 같은 링크만 허용하므로 여기에 넣지 않았습니다.",
                "Options contains FollowSymLinks, so symbolic links are followed. "
                "SymLinksIfOwnerMatch allows only links whose owner matches and is not "
                "counted here.",
            ),
            enabling,
        )
    if not any(_resets_links(node, parents) for node, parents in options):
        return _verdict(
            "WEB-12",
            ItemStatus.FAIL,
            tr(
                "서버 전역이나 최상위의 <Directory />에서 Options를 다시 정하지 않아 기본값 "
                "FollowSymLinks가 적용됩니다.",
                "Options is not set anew server-wide or in a top-level <Directory />, so "
                "the default FollowSymLinks applies.",
            ),
            lines,
        )
    return _with_overrides(
        config,
        _verdict(
            "WEB-12",
            ItemStatus.PASS,
            tr(
                "FollowSymLinks를 켠 Options가 없습니다.",
                "No Options directive turns FollowSymLinks on.",
            ),
            lines,
        ),
    )


def _open_entries(paths: list[Path | str]) -> tuple[list[files.Entry], list[files.Entry]]:
    found = files.entries(paths)
    return found, [item for item in found if item.beyond(0o770)]


def _no_modes() -> str:
    return tr(
        "이 운영체제에서는 파일 권한 비트로 판정하지 않습니다.",
        "File permission bits are not judged on this operating system.",
    )


def _config_files(config: Config) -> Verdict:
    if not files.POSIX:
        return _verdict("WEB-14", ItemStatus.UNKNOWN, _no_modes(), [])
    paths: list[Path | str] = [config.main.parent, *config.files]
    roots = [node for node in _document_roots(config) if "$" not in node.args[0]]
    paths += [config.path(node.args[0]) for node in roots]
    found, open_ = _open_entries(paths)
    seen = {item.path for item in found}
    unseen = [node.text for node in roots if str(config.path(node.args[0])) not in seen]
    if open_:
        return _verdict(
            "WEB-14",
            ItemStatus.FAIL,
            tr(
                "설정 파일이나 웹 서비스 경로에 일반 사용자(other) 권한이 있습니다. "
                "가이드의 조치 사례는 소유자를 웹 서버 계정으로 하고 권한을 750으로 하는 것입니다.",
                "Configuration files or web roots grant permissions to other users. The "
                "guide's example is to make the web server account the owner and set the "
                "mode to 750.",
            ),
            [item.text for item in open_],
        )
    if unseen:
        return _verdict(
            "WEB-14",
            ItemStatus.UNKNOWN,
            tr(
                "설정 파일에는 일반 사용자 권한이 없으나, DocumentRoot 가운데 디렉터리를 "
                "찾지 못해 권한을 확인하지 못한 것이 있습니다. 그 경로의 권한을 직접 "
                "확인하십시오.",
                "The configuration files grant nothing to other users, but some "
                "DocumentRoot directories were not found, so their modes could not be "
                "looked at. Check the modes of those paths yourself.",
            ),
            unseen,
        )
    return _verdict(
        "WEB-14",
        ItemStatus.PASS,
        tr(
            f"설정 파일과 웹 서비스 경로 {len(found)}개에 일반 사용자 권한이 없습니다.",
            f"None of the {len(found)} configuration files and web roots grants "
            "permissions to other users.",
        ),
        [],
    )


def _aliases(config: Config) -> Verdict:
    used = config.find("Alias", "AliasMatch", "ScriptAlias", "ScriptAliasMatch")
    if not used:
        return _verdict(
            "WEB-17",
            ItemStatus.PASS,
            tr("Alias 설정이 없습니다.", "There is no Alias setting."),
            [],
        )
    return _verdict(
        "WEB-17",
        ItemStatus.REVIEW,
        tr(
            "Alias로 연결한 가상 디렉터리가 있습니다. 필요 없는 것은 제거하십시오.",
            "There are virtual directories mapped with Alias. Remove the ones that are not needed.",
        ),
        [node.text for node in used],
    )


def _ssi(config: Config) -> Verdict:
    enabling = [
        _option_line(node, parents)
        for node, parents in _options(config)
        if _enables(node, "Includes") or _enables(node, "IncludesNOEXEC")
    ]
    loaded = config.modules()
    if loaded and "include_module" not in loaded:
        return _verdict(
            "WEB-19",
            ItemStatus.PASS,
            tr(
                "mod_include를 로드하지 않아 SSI가 동작하지 않습니다. Options에 Includes가 "
                "있다면 모듈을 켜기 전에 제거하십시오.",
                "mod_include is not loaded, so SSI does not work. If Options contains "
                "Includes, remove it before the module is ever enabled.",
            ),
            enabling,
        )
    if enabling:
        return _verdict(
            "WEB-19",
            ItemStatus.FAIL,
            tr(
                "Options에 Includes가 있어 SSI가 켜져 있습니다.",
                "Options contains Includes, so SSI is on.",
            ),
            enabling,
        )
    return _with_overrides(
        config,
        _verdict(
            "WEB-19",
            ItemStatus.PASS,
            tr(
                "Options에 Includes를 켠 설정이 없습니다.",
                "No Options directive turns Includes on.",
            ),
            [],
        ),
    )


_UPLOAD = re.compile(r"upload|attach|files?(/|$)|media|data", re.IGNORECASE)


def _uploads(config: Config) -> Verdict:
    likely = [
        node.text
        for node, _ in config.walk()
        if node.children is not None
        and node.key in {"directory", "location", "directorymatch", "locationmatch"}
        and node.args
        and _UPLOAD.search(node.args[0])
    ]
    return _verdict(
        "WEB-24",
        ItemStatus.REVIEW,
        tr(
            "업로드 파일이 저장되는 경로는 설정 파일만으로 알 수 없습니다. 업로드 경로가 "
            "웹 서비스 경로와 분리되어 있는지, 권한이 750 이하인지, 그 경로에서 스크립트가 "
            "실행되지 않는지 확인하십시오.",
            "Where uploaded files are stored cannot be told from the configuration alone. "
            "Confirm that the upload path is separate from the web root, that its mode is "
            "750 or stricter and that scripts do not run from it.",
        ),
        likely,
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
            "있는지 확인하십시오. 배포판 패키지는 버전 번호를 올리지 않고 수정만 반영하기도 "
            "하므로 배포판의 보안 공지도 함께 확인하십시오.",
            "Compare the installed version with the vendor's latest security patches and "
            "confirm that there is a procedure for applying patches regularly. A "
            "distribution package may carry the fixes without a new version number, so "
            "check the distribution's security notices as well.",
        ),
        evidence,
    )


def _log_paths(config: Config) -> tuple[list[Path | str], list[str]]:
    """The log files and their directories, and the log lines whose file is not known.

    A log piped to a program, or one whose path holds a variable without a value, is
    written somewhere the configuration does not say.
    """
    paths: list[Path | str] = []
    unplaced: list[str] = []
    for node in config.find("ErrorLog", "CustomLog", "TransferLog"):
        if not node.args:
            continue
        target = node.args[0]
        if target.startswith(("syslog", "journald")):
            continue
        if target.startswith("|") or "${" in target:
            # Only the program of a piped log is kept: its arguments may hold secrets.
            unplaced.append(piped(node.text))
            continue
        path = config.path(target)
        paths += [path.parent, path]
    if not any(node.args for node in config.find("ErrorLog")):
        # Without the directive the server writes to logs/error_log under ServerRoot.
        default = config.path("logs/error_log")
        if files.entry(default) is None:
            unplaced.append(
                tr(
                    "ErrorLog (지정되지 않음: 서버의 기본 위치에 기록됩니다)",
                    "ErrorLog (not set: written to the server's default location)",
                )
            )
        else:
            paths += [default.parent, default]
    return paths, unplaced


def _logs(config: Config) -> Verdict:
    if not files.POSIX:
        return _verdict("WEB-26", ItemStatus.UNKNOWN, _no_modes(), [])
    paths, unplaced = _log_paths(config)
    found, open_ = _open_entries(paths)
    if open_:
        return _verdict(
            "WEB-26",
            ItemStatus.FAIL,
            tr(
                "로그 디렉터리나 로그 파일에 일반 사용자(other) 권한이 있습니다.",
                "The log directory or log files grant permissions to other users.",
            ),
            [item.text for item in open_],
        )
    if not found or unplaced:
        return _verdict(
            "WEB-26",
            ItemStatus.UNKNOWN,
            tr(
                "설정만으로 위치를 알 수 없는 로그가 있거나(프로그램으로 넘기는 로그, 값이 "
                "없는 변수), 로그 파일을 찾지 못했습니다. 로그 디렉터리와 파일의 권한을 "
                "직접 확인하십시오.",
                "Some logs are written where the configuration does not say (a log piped to "
                "a program, a variable without a value), or no log file was found. Check "
                "the modes of the log directory and files yourself.",
            ),
            unplaced + [item.text for item in found],
        )
    return _verdict(
        "WEB-26",
        ItemStatus.PASS,
        tr(
            "로그 디렉터리와 로그 파일에 일반 사용자 권한이 없습니다.",
            "The log directory and log files grant no permissions to other users.",
        ),
        [item.text for item in found],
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
    main: Path, *, running: list[Process], run_binary: bool = True
) -> tuple[ServerInfo, list[Verdict], list[str]]:
    """Read the configuration that starts at ``main`` and judge each item.

    Returns the server, the verdicts and what could not be read. A pass is held back to
    "could not check" when part of the configuration was not read. Raises
    :class:`ConfigError` when the configuration cannot be read at all.
    """
    config = Config(main)
    installed = version(run_binary)
    info = ServerInfo(
        kind=ServerKind.APACHE, config=str(main), version=installed, files=len(config.files)
    )
    items: list[tuple[str, Callable[[], Verdict]]] = [
        ("WEB-05", lambda: _cgi(config)),
        ("WEB-06", lambda: _parent_access(config)),
        ("WEB-08", lambda: _body_size(config)),
        ("WEB-09", lambda: _account(config, running)),
        ("WEB-10", lambda: _proxy(config)),
        ("WEB-11", lambda: _document_root(config)),
        ("WEB-12", lambda: _symlinks(config)),
        ("WEB-14", lambda: _config_files(config)),
        ("WEB-17", lambda: _aliases(config)),
        ("WEB-19", lambda: _ssi(config)),
        ("WEB-24", lambda: _uploads(config)),
        ("WEB-25", lambda: _patch(installed)),
        ("WEB-26", lambda: _logs(config)),
    ]
    verdicts = [hold_back(_guarded(code, judge), config.gaps) for code, judge in items]
    return info, verdicts, config.gaps

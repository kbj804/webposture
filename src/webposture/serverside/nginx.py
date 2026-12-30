"""Nginx: read ``nginx.conf`` with its includes and judge the guide items from it."""

from __future__ import annotations

import glob
import posixpath
import re
import shutil
import subprocess
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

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
from webposture.serverside.processes import Process, nginx_workers

MAX_FILES = 5000
MAX_DEPTH = 10
MAX_BYTES = 2_000_000

DEFAULT_CONFIGS = (
    "/etc/nginx/nginx.conf",
    "/usr/local/nginx/conf/nginx.conf",
    "/usr/local/etc/nginx/nginx.conf",
    "/opt/nginx/conf/nginx.conf",
)

_LONG_BRACKET = re.compile(r"\[(=*)\[")

DEFAULT_ROOTS = frozenset(
    {
        "html",
        "/usr/share/nginx/html",
        "/usr/share/nginx/www",
        "/usr/local/nginx/html",
        "/var/www/html",
        "/var/www",
    }
)
"""Document roots an installation comes with."""

SYSTEM_PATHS = frozenset(
    {"/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/opt", "/proc", "/root"}
    | {"/sbin", "/srv", "/sys", "/tmp", "/usr", "/var"}
)


class ConfigError(Exception):
    """The configuration could not be read or is not well formed."""


@dataclass(frozen=True)
class Directive:
    name: str
    args: tuple[str, ...]
    block: tuple[Directive, ...] | None
    file: str
    line: int

    @property
    def where(self) -> str:
        return f"{self.file}:{self.line}"

    @property
    def text(self) -> str:
        """The directive as one line, for the evidence."""
        body = " ".join((self.name, *self.args))
        return f"{self.where} {body}"


class _Scanner:
    """Splits the text of one file into directives."""

    def __init__(self, text: str, file: str) -> None:
        self.text = text
        self.file = file
        self.position = 0
        self.line = 1

    def _error(self, message: str) -> ConfigError:
        return ConfigError(f"{self.file}:{self.line}: {message}")

    def _skip_space(self) -> None:
        text = self.text
        while self.position < len(text):
            char = text[self.position]
            if char == "\n":
                self.line += 1
                self.position += 1
            elif char.isspace():
                self.position += 1
            elif char == "#":
                end = text.find("\n", self.position)
                self.position = len(text) if end < 0 else end
            else:
                return

    def _word(self) -> str:
        text = self.text
        char = text[self.position]
        if char in "\"'":
            quote = char
            self.position += 1
            parts = []
            while self.position < len(text):
                char = text[self.position]
                if char == "\\" and self.position + 1 < len(text):
                    parts.append(text[self.position + 1])
                    self.position += 2
                    continue
                if char == quote:
                    self.position += 1
                    return "".join(parts)
                if char == "\n":
                    self.line += 1
                parts.append(char)
                self.position += 1
            raise self._error("unterminated quoted string")
        start = self.position
        while self.position < len(text):
            char = text[self.position]
            if char == "\\" and self.position + 1 < len(text):
                self.position += 2
                continue
            if char.isspace() or char in ";{":
                break
            # "${name}" inside a word is a variable, not the start of a block.
            if char == "$" and text[self.position + 1 : self.position + 2] == "{":
                end = text.find("}", self.position)
                if end < 0:
                    raise self._error("unterminated ${")
                self.position = end + 1
                continue
            self.position += 1
        return text[start : self.position]

    def _raw_block(self) -> None:
        """Skip the body of a ``*_by_lua_block``, which is Lua and not directives.

        Braces inside Lua strings, long strings and comments do not count.
        """
        depth = 1
        text = self.text
        while self.position < len(text):
            char = text[self.position]
            comment = text.startswith("--", self.position)
            opening = _LONG_BRACKET.match(text, self.position + (2 if comment else 0))
            if opening:
                # A long string or long comment ends at the bracket of the same level.
                closing = "]" + "=" * len(opening.group(1)) + "]"
                end = text.find(closing, opening.end())
                if end < 0:
                    break
                self.line += text.count("\n", self.position, end)
                self.position = end + len(closing)
                continue
            if comment:
                end = text.find("\n", self.position)
                self.position = len(text) if end < 0 else end
                continue
            self.position += 1
            if char == "\n":
                self.line += 1
            elif char in "\"'":
                while self.position < len(text) and text[self.position] != char:
                    if text[self.position] == "\\":
                        self.position += 1
                    elif text[self.position] == "\n":
                        self.line += 1
                    self.position += 1
                self.position += 1
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return
        raise self._error("unterminated block")

    def directives(self, nested: bool = False) -> list[Directive]:
        found: list[Directive] = []
        while True:
            self._skip_space()
            if self.position >= len(self.text):
                if nested:
                    raise self._error("missing }")
                return found
            if self.text[self.position] == "}":
                if not nested:
                    raise self._error("unexpected }")
                self.position += 1
                return found
            line = self.line
            words: list[str] = []
            block: tuple[Directive, ...] | None
            while True:
                self._skip_space()
                if self.position >= len(self.text):
                    raise self._error("directive is not ended by ; or {")
                char = self.text[self.position]
                if char == ";":
                    self.position += 1
                    block = None
                    break
                if char == "{":
                    self.position += 1
                    if words and words[0].endswith("_by_lua_block"):
                        self._raw_block()
                        block = ()
                    else:
                        block = tuple(self.directives(nested=True))
                    break
                if char == "}":
                    raise self._error("unexpected }")
                words.append(self._word())
            if not words:
                if block is None:
                    continue  # A stray semicolon.
                raise self._error("block without a name")
            found.append(Directive(words[0], tuple(words[1:]), block, self.file, line))


def _read(path: Path) -> str:
    try:
        confine.check(path)
        if path.stat().st_size > MAX_BYTES:
            raise ConfigError(f"{path}: file is too large to be a configuration file")
        return path.read_text("utf-8", errors="replace")
    except OSError as exc:
        raise ConfigError(f"{path}: {exc.strerror or exc}") from exc


DATA_BLOCKS = frozenset({"map", "geo", "types", "split_clients", "charset_map"})
"""Blocks whose lines are table entries, not directives."""


class Config:
    """The directives of ``nginx.conf`` with every ``include`` put in its place."""

    def __init__(self, main: Path) -> None:
        self.main = main
        self.prefix = main.parent
        self.files: list[str] = []
        self.gaps: list[str] = []
        """What could not be read although the configuration refers to it."""

        self._loading: list[str] = []
        self._loads = 0
        self.directives = self._load(main, 0)

    def _load(self, path: Path, depth: int) -> tuple[Directive, ...]:
        if depth > MAX_DEPTH:
            raise ConfigError(f"{path}: includes are nested too deeply")
        self._loads += 1
        if self._loads > MAX_FILES:
            raise ConfigError(f"{path}: too many configuration files")
        name = str(path)
        if name not in self.files:
            self.files.append(name)
        self._loading.append(name)
        try:
            parsed = _Scanner(_read(path), name).directives()
            return self._expand(parsed, depth)
        finally:
            self._loading.pop()

    def _included(self, pattern: Path) -> list[Path]:
        """The files an include pattern names. A directory that cannot be listed is a gap."""
        closed = files.closed_directories(str(pattern))
        for directory in closed:
            self.gaps.append(
                tr(
                    f"include {pattern}: {directory} 디렉터리를 읽을 권한이 없습니다",
                    f"include {pattern}: no permission to read the directory {directory}",
                )
            )
        if closed and not glob.has_magic(str(pattern.parent)):
            return []
        names = sorted(glob.glob(str(pattern)))
        if any(not confine.inside(name) for name in names):
            self.gaps.append(f"include {pattern}: {confine.refusal()}")
            names = [name for name in names if confine.inside(name)]
        return [Path(name) for name in names]

    def _expand(
        self, parsed: list[Directive] | tuple[Directive, ...], depth: int
    ) -> tuple[Directive, ...]:
        result: list[Directive] = []
        for directive in parsed:
            if directive.name == "include" and directive.args and directive.block is None:
                pattern = Path(directive.args[0])
                if not pattern.is_absolute():
                    pattern = self.prefix / pattern
                for target in self._included(pattern):
                    # A file may be included in several places; only a loop is skipped.
                    if target.is_file() and str(target) not in self._loading:
                        result.extend(self._load(target, depth + 1))
                continue
            if directive.block is not None:
                directive = Directive(
                    directive.name,
                    directive.args,
                    self._expand(directive.block, depth),
                    directive.file,
                    directive.line,
                )
            result.append(directive)
        return tuple(result)

    def walk(self) -> Iterator[tuple[Directive, tuple[Directive, ...]]]:
        """Every directive with the blocks it sits in, outermost first."""

        def visit(
            items: tuple[Directive, ...], parents: tuple[Directive, ...]
        ) -> Iterator[tuple[Directive, tuple[Directive, ...]]]:
            for item in items:
                yield item, parents
                if item.block and item.name not in DATA_BLOCKS:
                    yield from visit(item.block, (*parents, item))

        return visit(self.directives, ())

    def find(self, *names: str) -> list[Directive]:
        return [directive for directive, _ in self.walk() if directive.name in names]

    def servers(self) -> list[tuple[Directive, tuple[Directive, ...]]]:
        return [
            (directive, parents)
            for directive, parents in self.walk()
            if directive.name == "server"
            and directive.block is not None
            and parents
            and parents[-1].name == "http"
        ]


def _own(block: Directive, name: str) -> Directive | None:
    """The last directive of that name written directly in the block."""
    found = None
    for directive in block.block or ():
        if directive.name == name:
            found = directive
    return found


def _server_label(server: Directive) -> str:
    name = _own(server, "server_name")
    label = " ".join(name.args) if name and name.args else tr("server_name 없음", "no server_name")
    return f"{server.where} server ({label})"


_SIZE = re.compile(r"^(\d+)([kKmMgG]?)$")


def parse_size(value: str) -> int | None:
    """``1m`` as bytes, or ``None`` when the value is not a size."""
    match = _SIZE.match(value)
    if not match:
        return None
    factor = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[match.group(2).lower()]
    return int(match.group(1)) * factor


def _verdict(code: str, status: ItemStatus, summary: str, evidence: list[str]) -> Verdict:
    return Verdict(
        code=code, server=ServerKind.NGINX, status=status, summary=summary, evidence=cut(evidence)
    )


def version(run_binary: bool) -> str | None:
    """What ``nginx -v`` prints, when the program is on the path."""
    if not run_binary:
        return None
    program = shutil.which("nginx")
    if program is None:
        return None
    try:
        done = subprocess.run(
            [program, "-v"], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    text = (done.stderr or done.stdout).strip()
    return text.removeprefix("nginx version: ") or None


# --- the items ---------------------------------------------------------------------------


def _cgi(config: Config) -> Verdict:
    used = config.find("fastcgi_pass", "scgi_pass", "uwsgi_pass")
    if not used:
        return _verdict(
            "WEB-05",
            ItemStatus.PASS,
            tr(
                "CGI 계열 연동(fastcgi_pass, scgi_pass, uwsgi_pass)을 쓰는 설정이 없습니다.",
                "No setting uses a CGI-style gateway (fastcgi_pass, scgi_pass, uwsgi_pass).",
            ),
            [],
        )
    return _verdict(
        "WEB-05",
        ItemStatus.REVIEW,
        tr(
            "CGI 계열 연동을 쓰는 위치가 있습니다. 스크립트가 실행되는 경로가 필요한 "
            "디렉터리로 한정되어 있는지 확인하십시오.",
            "Some locations use a CGI-style gateway. Confirm that scripts can run only in "
            "the directories that need it.",
        ),
        [directive.text for directive in used],
    )


def _parent_access(config: Config) -> Verdict:
    slips = []
    for directive, parents in config.walk():
        if directive.name != "alias" or not directive.args or not parents:
            continue
        location = parents[-1]
        if location.name != "location" or not location.args:
            continue
        modifier = location.args[0] if len(location.args) > 1 else ""
        if modifier in {"~", "~*", "="}:
            continue
        path = location.args[-1]
        if not path.endswith("/") and directive.args[0].endswith("/"):
            slips.append(f"{location.where} location {path} -> alias {directive.args[0]}")
    if slips:
        return _verdict(
            "WEB-06",
            ItemStatus.FAIL,
            tr(
                "location 경로는 /로 끝나지 않는데 alias는 /로 끝나는 설정이 있습니다. "
                "이 경우 `/경로../` 요청으로 alias 디렉터리의 상위 디렉터리를 읽을 수 있습니다.",
                "A location path does not end with a slash while its alias does. A request "
                "for `/path../` then reads the parent of the alias directory.",
            ),
            slips,
        )
    restricted = config.find("auth_basic", "auth_request", "deny")
    return _verdict(
        "WEB-06",
        ItemStatus.REVIEW,
        tr(
            "상위 디렉터리를 읽게 하는 alias 설정은 없습니다. 가이드의 조치 사례는 접근을 "
            "제한할 디렉터리에 인증을 두는 것이므로, 제한이 필요한 디렉터리에 접근 통제가 "
            "걸려 있는지 확인하십시오.",
            "No alias setting lets a request read a parent directory. The guide's example is "
            "to put authentication on the directories to be restricted, so confirm that "
            "those directories have access control.",
        ),
        [directive.text for directive in restricted],
    )


def _body_size(config: Config) -> Verdict:
    limits = config.find("client_max_body_size")
    unlimited = [d for d in limits if d.args and parse_size(d.args[0]) == 0]
    if unlimited:
        return _verdict(
            "WEB-08",
            ItemStatus.FAIL,
            tr(
                "client_max_body_size가 0이어서 요청 본문 크기를 검사하지 않는 위치가 있습니다.",
                "client_max_body_size is 0 somewhere, which turns off the check of the "
                "request body size.",
            ),
            [directive.text for directive in unlimited],
        )
    if not limits:
        return _verdict(
            "WEB-08",
            ItemStatus.PASS,
            tr(
                "client_max_body_size 지시어가 없어 기본값 1m(1MB)이 적용됩니다.",
                "There is no client_max_body_size directive, so the default of 1m (1 MB) applies.",
            ),
            [],
        )
    return _verdict(
        "WEB-08",
        ItemStatus.PASS,
        tr(
            "요청 본문 크기가 제한되어 있습니다. 가이드는 5MB를 권고합니다.",
            "The request body size is limited. The guide recommends 5 MB.",
        ),
        [directive.text for directive in limits],
    )


def _account(config: Config, running: list[Process]) -> Verdict:
    users = [d for d in config.directives if d.name == "user"]
    workers = nginx_workers(running)
    evidence = [directive.text for directive in users]
    evidence += [
        tr(
            f"실행 중인 worker 프로세스 {worker.pid}: 계정 {worker.user}",
            f"running worker process {worker.pid}: account {worker.user}",
        )
        for worker in workers
    ]
    as_root = any(d.args and d.args[0] in {"root", "0"} for d in users)
    if as_root or any(worker.uid == 0 for worker in workers):
        return _verdict(
            "WEB-09",
            ItemStatus.FAIL,
            tr(
                "worker 프로세스가 root 계정으로 실행됩니다.",
                "The worker processes run as root.",
            ),
            evidence,
        )
    if not users and not workers:
        return _verdict(
            "WEB-09",
            ItemStatus.PASS,
            tr(
                "user 지시어가 없습니다. master가 root로 시작하면 worker는 기본 계정 "
                "nobody로 실행됩니다. master를 일반 계정으로 시작했다면 그 계정으로 실행됩니다.",
                "There is no user directive. When the master starts as root, the workers "
                "run as the default account nobody. When the master is started by an "
                "ordinary account, they run as that account.",
            ),
            evidence,
        )
    return _verdict(
        "WEB-09",
        ItemStatus.PASS,
        tr(
            "worker 프로세스가 root가 아닌 계정으로 실행됩니다.",
            "The worker processes run as an account other than root.",
        ),
        evidence,
    )


def _proxy(config: Config) -> Verdict:
    used = config.find("proxy_pass")
    if not used:
        return _verdict(
            "WEB-10",
            ItemStatus.PASS,
            tr("proxy_pass 설정이 없습니다.", "There is no proxy_pass setting."),
            [],
        )
    return _verdict(
        "WEB-10",
        ItemStatus.REVIEW,
        tr(
            "proxy_pass 설정이 있습니다. 각각이 서비스에 필요한 것인지 확인하고, 필요 없는 "
            "것은 제거하십시오. 요청의 Host 값으로 대상이 정해지는 설정은 외부에서 임의의 "
            "주소로 요청을 보내는 데 쓰일 수 있습니다.",
            "There are proxy_pass settings. Confirm that each one is needed and remove the "
            "ones that are not. A target taken from the Host of the request can be used "
            "to send requests to arbitrary addresses.",
        ),
        [directive.text for directive in used],
    )


def _roots(config: Config) -> list[Directive]:
    return [d for d in config.find("root") if d.args]


def _is_default_root(config: Config, value: str) -> bool:
    """Whether a ``root`` is a path an installation comes with, or a system directory.

    Besides the well-known paths, the ``html`` directory beside the configuration
    directory counts (``/opt/nginx/conf/nginx.conf`` and ``/opt/nginx/html``), and so does
    any ``.../nginx/html``, which is what a build with another prefix has.
    """
    path = _normal(value)
    if path in DEFAULT_ROOTS | SYSTEM_PATHS or path.endswith("/nginx/html"):
        return True
    beside = {_normal(str(base / "html")) for base in (config.prefix, config.prefix.parent)}
    return path in beside


def _checkable(value: str) -> bool:
    """Whether a ``root`` names one directory that can be looked at on disk."""
    return value.startswith("/") and "$" not in value


def _normal(path: str) -> str:
    """The path as the server resolves it: no doubled slash, no ``.``, no trailing slash."""
    return posixpath.normpath(path) if path else path


def _flag(directive: Directive) -> str:
    """The first argument in lower case. Nginx reads ``on`` and ``off`` in any case."""
    return directive.args[0].lower() if directive.args else ""


_HANDLERS = frozenset(
    {"root", "alias", "return", "proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass"}
    | {"grpc_pass", "content_by_lua_block", "stub_status"}
)
"""Directives that decide what a location answers with, without the inherited root."""


def _rootless_servers(config: Config) -> list[str]:
    """Servers that can serve files although no ``root`` applies to them.

    A server is left out when a ``root`` applies to it, when it answers everything with
    ``return``, or when ``location /`` and every other location hand the request to
    something else. A request that no location takes is served from the default root.
    """
    found = []
    for server, parents in config.servers():
        if any(_own(block, "root") for block in (*parents, server)):
            continue
        if _own(server, "return") is not None:
            continue
        locations = [d for d in server.block or () if d.name == "location"]
        bare = [
            location
            for location in locations
            if not any(d.name in _HANDLERS for d in location.block or ())
        ]
        catch_all = any(location.args == ("/",) for location in locations)
        if not catch_all or bare:
            found.append(_server_label(server))
    return found


def _document_root(config: Config) -> Verdict:
    roots = _roots(config)
    shared = [d for d in roots if _is_default_root(config, d.args[0])]
    if shared:
        return _verdict(
            "WEB-11",
            ItemStatus.FAIL,
            tr(
                "설치 시 기본 경로나 시스템 디렉터리를 웹 서비스 경로로 쓰는 설정이 있습니다.",
                "A setting uses an installation default or a system directory as the web root.",
            ),
            [directive.text for directive in shared],
        )
    rootless = _rootless_servers(config)
    if not rootless and not roots:
        return _verdict(
            "WEB-11",
            ItemStatus.PASS,
            tr(
                "파일을 직접 제공하는 server가 없습니다. 모든 server가 요청을 다른 곳으로 "
                "넘기거나 return으로 응답합니다.",
                "No server serves files itself. Every server hands requests on or answers "
                "with return.",
            ),
            [],
        )
    if rootless:
        return _verdict(
            "WEB-11",
            ItemStatus.REVIEW,
            tr(
                "root 지시어가 적용되지 않는 server가 있습니다. 그 server가 정적 파일을 "
                "제공한다면 설치 시 기본 경로 html이 쓰입니다.",
                "No root directive applies to some servers. If such a server serves static "
                "files, it uses the installation default path html.",
            ),
            rootless,
        )
    return _verdict(
        "WEB-11",
        ItemStatus.PASS,
        tr(
            "웹 서비스 경로가 기본 경로와 분리되어 있습니다. 아래 경로 가운데 쓰지 않는 "
            "것이 있으면 제거하십시오.",
            "The web roots are separate from the default paths. Remove any of the paths "
            "below that is no longer used.",
        ),
        [directive.text for directive in roots],
    )


def _symlinks(config: Config) -> Verdict:
    servers = config.servers()
    if not servers:
        return _verdict(
            "WEB-12",
            ItemStatus.UNKNOWN,
            tr("http 블록 안에 server 블록이 없습니다.", "There is no server block in http."),
            [],
        )
    allowed = []
    for server, parents in servers:
        value = "off"
        for block in (*parents, server):
            own = _own(block, "disable_symlinks")
            if own is not None and own.args:
                value = _flag(own)
        if value == "off":
            allowed.append(_server_label(server))
    allowed += [
        directive.text
        for directive, parents in config.walk()
        if directive.name == "disable_symlinks"
        and _flag(directive) == "off"
        and parents
        and parents[-1].name in {"location", "if"}
    ]
    if allowed:
        return _verdict(
            "WEB-12",
            ItemStatus.FAIL,
            tr(
                "disable_symlinks가 켜져 있지 않아 심볼릭 링크를 따라가는 server가 있습니다"
                "(기본값 off).",
                "Some servers follow symbolic links because disable_symlinks is not on "
                "(the default is off).",
            ),
            allowed,
        )
    return _verdict(
        "WEB-12",
        ItemStatus.PASS,
        tr(
            "모든 server에 disable_symlinks가 on 또는 if_not_owner로 적용됩니다.",
            "disable_symlinks is on or if_not_owner for every server.",
        ),
        [directive.text for directive in config.find("disable_symlinks")],
    )


def _open_entries(paths: list[Path | str]) -> tuple[list[files.Entry], list[files.Entry]]:
    found = files.entries(paths)
    return found, [item for item in found if item.beyond(0o770)]


def _config_files(config: Config) -> Verdict:
    if not files.POSIX:
        return _verdict(
            "WEB-14",
            ItemStatus.UNKNOWN,
            tr(
                "이 운영체제에서는 파일 권한 비트로 판정하지 않습니다.",
                "File permission bits are not judged on this operating system.",
            ),
            [],
        )
    paths: list[Path | str] = [config.prefix, *config.files]
    roots = _roots(config)
    paths += [d.args[0] for d in roots if _checkable(d.args[0])]
    found, open_ = _open_entries(paths)
    seen = {item.path for item in found}
    unseen = [d.text for d in roots if not _checkable(d.args[0]) or d.args[0] not in seen]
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
                "설정 파일에는 일반 사용자 권한이 없으나, 권한을 확인하지 못한 웹 서비스 "
                "경로가 있습니다(상대 경로, 변수가 들어 있는 경로, 없는 디렉터리). 그 경로의 "
                "권한을 직접 확인하십시오.",
                "The configuration files grant nothing to other users, but the mode of some "
                "web roots could not be looked at (a relative path, a path with a variable, "
                "a directory that does not exist). Check the modes of those paths yourself.",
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
    used = config.find("alias")
    if not used:
        return _verdict(
            "WEB-17",
            ItemStatus.PASS,
            tr("alias 설정이 없습니다.", "There is no alias setting."),
            [],
        )
    return _verdict(
        "WEB-17",
        ItemStatus.REVIEW,
        tr(
            "alias로 연결한 가상 디렉터리가 있습니다. 필요 없는 것은 제거하십시오.",
            "There are virtual directories mapped with alias. Remove the ones that are not needed.",
        ),
        [directive.text for directive in used],
    )


def _ssi(config: Config) -> Verdict:
    on = [d for d in config.find("ssi") if _flag(d) == "on"]
    if on:
        return _verdict(
            "WEB-19",
            ItemStatus.FAIL,
            tr("SSI가 켜져 있습니다(ssi on).", "SSI is on (ssi on)."),
            [directive.text for directive in on],
        )
    return _verdict(
        "WEB-19",
        ItemStatus.PASS,
        tr("SSI를 켠 설정이 없습니다(기본값 off).", "No setting turns SSI on (default off)."),
        [],
    )


_UPLOAD = re.compile(r"upload|attach|files?/|media|data", re.IGNORECASE)


def _uploads(config: Config) -> Verdict:
    likely = [d.text for d in config.find("location") if d.args and _UPLOAD.search(d.args[-1])]
    likely += [d.text for d in config.find("client_body_temp_path")]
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
    """The log files with their directories, and the logs whose place is not known."""
    paths: list[Path | str] = []
    unplaced: list[str] = []
    for name in ("access_log", "error_log"):
        directives = [d for d in config.find(name) if d.args]
        if not directives:
            unplaced.append(
                tr(
                    f"{name} 지시어가 없어 설치 경로의 기본 로그 파일이 쓰입니다",
                    f"there is no {name} directive, so the default file under the "
                    "installation path is used",
                )
            )
        for directive in directives:
            target = directive.args[0]
            if target in {"off", "stderr"} or target.startswith(("syslog:", "memory:", "|")):
                continue
            if "$" in target or not Path(target).is_absolute():
                unplaced.append(directive.text)
                continue
            paths += [Path(target).parent, target]
    return paths, unplaced


def _logs(config: Config) -> Verdict:
    if not files.POSIX:
        return _verdict(
            "WEB-26",
            ItemStatus.UNKNOWN,
            tr(
                "이 운영체제에서는 파일 권한 비트로 판정하지 않습니다.",
                "File permission bits are not judged on this operating system.",
            ),
            [],
        )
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
    if unplaced or not found:
        return _verdict(
            "WEB-26",
            ItemStatus.UNKNOWN,
            tr(
                "경로를 알 수 없거나 찾지 못한 로그가 있어 판정하지 못했습니다. 그 로그의 "
                "디렉터리와 파일 권한을 직접 확인하십시오.",
                "Some logs have a place that is not known or was not found, so the item was "
                "not judged. Check the modes of their directory and files yourself.",
            ),
            [*unplaced, *(item.text for item in found)],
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
        kind=ServerKind.NGINX, config=str(main), version=installed, files=len(config.files)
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

"""Exposure probe: a short, fixed list of requests beyond the first page.

The probe only runs when the scan is asked for it (``webposture scan --exposure``). The
first-page checks send three requests to ``/``; this probe asks for paths the owner did
not link to and uses two methods a visitor does not send, which a firewall or an intrusion
detection system may report. That is why it is a choice and not the default.

What it sends, all of it to the verified host and none of it with a request body:

1. One ``GET`` for a path that cannot exist, to learn how the site answers a page that is
   not there. When the answer redirects within the host, the target is requested once.
   The start of the answer is also read as the site's error page.
2. One ``GET`` for each path in :data:`PATHS`: six directories, four repository and
   environment files, seven default pages of server software and the client module of a
   development server, fourteen administrator paths.
3. For an administrator path that redirects within the host, the redirect target, once.
4. Two ``OPTIONS`` requests, for ``/`` and for the path that cannot exist, and one
   ``TRACE`` request for ``/``. They ask which methods the server offers. None of the
   three changes anything on the server.

Rules the probe keeps, on top of those of :mod:`webposture.probes.http`:

- The list is fixed and public. No word list, no guessing of file names, no crawling.
- At most :data:`MAX_REQUESTS` requests, out of the budget the whole scan shares.
- It stops when the server answers 429 or stays silent :data:`MAX_SILENT` times in a row.
  What it did not reach is reported as not checked, never as safe.
- It never logs in, never submits a form, and sends nothing but ``GET``, ``OPTIONS`` and
  ``TRACE``. It never sends ``PUT``, ``DELETE`` or any other method that writes.
- No request carries a cookie. A cookie the site sets is dropped after each answer.
- It reads the start of a response body (:data:`FILE_BYTES` for a file, :data:`PAGE_BYTES`
  for a page) and compares it in memory with the fixed marks below. An error answer is read
  only for the path that cannot exist and for the development-server path, where the refusal
  page is itself the mark. What it keeps is which
  mark matched. The bytes themselves are never stored, printed or put in a report, so an
  exposed ``.env`` or a stack trace does not travel any further through this tool.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx
from pydantic import BaseModel, Field

from webposture.i18n import tr
from webposture.models import Observation, RequestRecord
from webposture.ownership.guard import VerifiedTarget
from webposture.probes.http import Fetched, _RequestFailedError, _Session, same_host_path
from webposture.probes.limits import RequestBudget, RequestBudgetExceededError
from webposture.probes.tls_cert import trusted_context

MAX_REQUESTS = 52
"""Upper bound on the requests of this probe. The paths and methods below need at most 51."""

MAX_SILENT = 3
"""Unanswered requests in a row after which the probe stops."""

FILE_BYTES = 512
PAGE_BYTES = 65536
TRACE_BYTES = 2048

ROOT_PATH = "/"
TRACE_HEADER = "x-webposture-trace"
"""The header a ``TRACE`` request carries. A server that echoes the request returns it."""

WRITING_METHODS = ("PUT", "DELETE", "PATCH", "MKCOL", "COPY", "MOVE", "PROPPATCH", "LOCK")
"""Methods that change what is stored on a server. The probe never sends them; a check
only mentions them when the server lists them in an ``Allow`` header."""

KNOWN_METHODS = frozenset(
    {
        "GET",
        "HEAD",
        "POST",
        "OPTIONS",
        "TRACE",
        "CONNECT",
        "UNLOCK",
        "PROPFIND",
        "REPORT",
        "SEARCH",
        *WRITING_METHODS,
    }
)
"""The method names kept from an ``Allow`` header. The header is text from the scanned
server, so anything that is not one of these names is dropped, not recorded."""

LISTING = "listing"
FILES = "files"
DEFAULTS = "defaults"
ADMIN = "admin"
GROUPS = (LISTING, FILES, DEFAULTS, ADMIN)

Mark = Callable[[bytes], bool]


def _pattern(expression: bytes, *, ignore_case: bool = True) -> Mark:
    compiled = re.compile(expression, re.IGNORECASE if ignore_case else 0)
    return lambda body: compiled.search(body) is not None


_ENV_LINE = re.compile(rb"(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_.]*[ \t]*=")


def _env_file(body: bytes) -> bool:
    """True when the first line that is not blank or a comment reads ``NAME=...``."""
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(b"#"):
            continue
        return _ENV_LINE.match(stripped) is not None
    return False


def _vite_client(body: bytes) -> bool:
    """True when the body is the client module of a Vite development server."""
    return b"vite-error-overlay" in body and b"[vite] connect" in body


MARKS: dict[str, Mark] = {
    # Apache mod_autoindex, nginx autoindex and lighttpd all title the page "Index of /path".
    "index-of": _pattern(rb"<title>\s*Index of /"),
    # Tomcat's default servlet ("Directory Listing For [/path/]") and Python's http.server
    # ("Directory listing for /path/").
    "directory-listing-for": _pattern(rb"<title>\s*Directory listing for"),
    # IIS directory browsing links to the parent with this text.
    "to-parent-directory": _pattern(rb"\[To Parent Directory\]"),
    # Caddy's file_server browse titles the page with the directory name alone. Its column
    # headers link to this sort order, which is Caddy's own name for it.
    "caddy-browse": _pattern(rb"\?sort=namedirfirst&(?:amp;)?order="),
    "git-head": _pattern(rb"\A(?:ref: refs/|[0-9a-f]{40}\s*\Z)"),
    "sqlite-header": lambda body: body.startswith(b"SQLite format 3\x00"),
    "env-assignment": _env_file,
    "ds-store-header": lambda body: body.startswith(b"\x00\x00\x00\x01Bud1"),
    "apache-server-status": _pattern(rb"Apache Server Status for"),
    "apache-server-info": _pattern(rb"Apache Server Information"),
    "phpinfo": _pattern(rb"<title>[^<]{0,80}phpinfo\(\)"),
    "apache-manual": _pattern(
        rb"<title>[^<]{0,80}Apache HTTP Server Version [0-9.]+\s+Documentation"
    ),
    "tomcat-examples": _pattern(rb"<title>\s*Apache Tomcat Examples"),
    "tomcat-docs": _pattern(rb"<title>\s*Apache Tomcat[^<]{0,60}Documentation"),
    # The client module a Vite development server serves at /@vite/client. The name of its
    # error overlay element and its console line are in every release from 2.9 to 8.3 that
    # was read (the files are 19 to 43 kB, so both fall inside the part that is read). A
    # production build has no such module.
    "vite-dev-client": _vite_client,
    # A Vite development server refuses a host name that is not in server.allowedHosts with
    # this text (403). The server is still there: a request sent to its IP address is not
    # held to that list. "preview.allowedHosts" is the preview server and is not matched.
    "vite-blocked-host": _pattern(
        rb"Blocked request\. This host \([^)\r\n]{1,300}\) is not allowed\."
        rb"[\s\S]{0,400}?server\.allowedHosts",
        ignore_case=False,
    ),
}
"""The fixed marks a response body is compared with. A name from here is all a report keeps."""

ERROR_PAGE_MARKS: dict[str, Mark] = {
    # nginx and the servers built on it (OpenResty, Tengine) close every built-in error page
    # with a rule and the product name: "<hr><center>nginx/1.24.0</center>".
    "nginx-error-page": _pattern(
        rb"<center><h1>\d{3} [^<]{1,80}</h1></center>\s*<hr><center>[^<]{1,80}</center>"
    ),
    # Apache httpd writes every built-in error document on this skeleton.
    "apache-error-document": _pattern(
        rb"<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2\.0//EN\">\s*<html><head>\s*"
        rb"<title>\d{3} [^<]{1,80}</title>\s*</head><body>\s*<h1>"
    ),
    # Tomcat's ErrorReportValve: "HTTP Status 404 - Not Found" in the title and the heading.
    "tomcat-error-report": _pattern(rb"<h1>HTTP Status \d{3} [^<]{0,300}</h1>"),
    # IIS: the static pages under custerr ("404 - File or directory not found.") and the
    # detailed error page.
    "iis-error-page": _pattern(
        rb"<title>IIS [0-9.]+ Detailed Error|<title>\d{3} - [^<]{1,120}</title>"
        rb"[\s\S]{0,4000}?<h1>Server Error</h1>"
    ),
    # Python's http.server, which is meant for development.
    "python-http-server": _pattern(rb"<h1>Error response</h1>\s*<p>Error code: \d{3}</p>"),
}
"""Marks of the error pages that server software builds when the site has none of its own."""

ERROR_LEAK_MARKS: dict[str, Mark] = {
    # A product name with its version, as in "nginx/1.24.0" or "Apache Tomcat/10.1.30".
    # The names are matched as the products write them, and not inside an address: a link to
    # "/docs/php/8.3/" or "/downloads/nginx/1.24/" on a site's own page is not a version line.
    "server-version": _pattern(
        rb"(?<![\w/.-])(?:nginx|openresty|Tengine|Apache(?: Tomcat)?|Microsoft-IIS|lighttpd|"
        rb"PHP|OpenSSL|mod_\w+|JBoss(?:Web)?|WildFly|Jetty)/v?\d+\.\d+(?![\w.]*/)|"
        rb"Jetty://\s*\d+\.\d+|ASP\.NET Version:\s*\d+\.\d+",
        ignore_case=False,
    ),
    # Java, Python, PHP and .NET each print a stack trace or an error line in a fixed form.
    # PHP's is "<b>Warning</b>: message in <b>file</b> on line <b>12</b>"; a bold "Notice:"
    # alone is ordinary page text.
    "stack-trace": _pattern(
        rb"\bat [\w$.<>]+\([\w$]+\.(?:java|kt|scala|groovy):\d+\)|"
        rb"Traceback \(most recent call last\)|"
        rb"<b>(?:Fatal error|Parse error|Warning|Notice|Deprecated)</b>:\s[^\n]{0,600}?"
        rb" in <b>[^<\n]{1,300}</b> on line <b>\d+</b>|"
        rb"\[[A-Za-z.]*Exception: |\bStack Trace:\s",
        ignore_case=False,
    ),
    # A path of the server's own file system.
    "file-path": _pattern(
        rb"/var/www/|/usr/share/nginx/|/usr/local/(?:apache2?|tomcat\d*|nginx)/|"
        rb"/home/[\w.-]+/(?:public_html|www|htdocs)\b|"
        rb"\b[A-Za-z]:\\(?:inetpub|wwwroot|xampp|Program Files)\\"
    ),
    # Django with DEBUG = True answers a missing page with its list of URL patterns.
    "debug-page": _pattern(rb"you have <code>DEBUG = True</code>"),
}
"""Marks of information an error page should not show. Only the name of a mark is kept."""

_METHOD_TOKEN = re.compile(r"[A-Za-z][A-Za-z-]{1,19}")
_MAX_ALLOW_CHARS = 1024

_PASSWORD_FIELD = re.compile(rb"<input\b[^>]{0,400}?\btype\s*=\s*[\"']?password", re.IGNORECASE)
_TITLE = re.compile(rb"<title[^>]*>(.{0,300}?)</title>", re.IGNORECASE | re.DOTALL)
_AUTH_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,19}")
_FINGERPRINT_BYTES = 2048


@dataclass(frozen=True)
class ProbePath:
    group: str
    path: str
    marks: tuple[str, ...] = ()
    body_bytes: int = PAGE_BYTES
    error_body: bool = False
    """Also read the start of a 4xx or 5xx answer, for a mark that sits on an error page."""


_LISTING_MARKS = ("index-of", "directory-listing-for", "to-parent-directory", "caddy-browse")

PATHS: tuple[ProbePath, ...] = (
    ProbePath(LISTING, "/images/", _LISTING_MARKS),
    ProbePath(LISTING, "/css/", _LISTING_MARKS),
    ProbePath(LISTING, "/js/", _LISTING_MARKS),
    ProbePath(LISTING, "/assets/", _LISTING_MARKS),
    ProbePath(LISTING, "/upload/", _LISTING_MARKS),
    ProbePath(LISTING, "/uploads/", _LISTING_MARKS),
    # HEAD names a branch and nothing else. config, which can hold credentials, is not asked for.
    ProbePath(FILES, "/.git/HEAD", ("git-head",), FILE_BYTES),
    ProbePath(FILES, "/.svn/wc.db", ("sqlite-header",), FILE_BYTES),
    ProbePath(FILES, "/.env", ("env-assignment",), FILE_BYTES),
    ProbePath(FILES, "/.DS_Store", ("ds-store-header",), FILE_BYTES),
    ProbePath(DEFAULTS, "/server-status", ("apache-server-status",)),
    ProbePath(DEFAULTS, "/server-info", ("apache-server-info",)),
    ProbePath(DEFAULTS, "/phpinfo.php", ("phpinfo",)),
    ProbePath(DEFAULTS, "/info.php", ("phpinfo",)),
    # Debian and Ubuntu serve the Apache manual as a listing of its language directories.
    ProbePath(DEFAULTS, "/manual/", ("apache-manual", "index-of")),
    ProbePath(DEFAULTS, "/examples/", ("tomcat-examples",)),
    ProbePath(DEFAULTS, "/docs/", ("tomcat-docs",)),
    # The client module of a Vite development server. A development server reachable from
    # outside is an attack target in itself (CVE-2026-140097 was exploited against them), and
    # its version cannot be told from outside, so being there is what is reported.
    ProbePath(DEFAULTS, "/@vite/client", ("vite-dev-client", "vite-blocked-host"), error_body=True),
    ProbePath(ADMIN, "/admin/"),
    ProbePath(ADMIN, "/administrator/"),
    ProbePath(ADMIN, "/manager/"),
    ProbePath(ADMIN, "/master/"),
    ProbePath(ADMIN, "/adm/"),
    ProbePath(ADMIN, "/wp-login.php"),
    ProbePath(ADMIN, "/phpmyadmin/"),
    ProbePath(ADMIN, "/adminer.php"),
    ProbePath(ADMIN, "/adminer/"),
    ProbePath(ADMIN, "/manager/html"),
    # Movable Type: its admin script (mt.cgi) and its install wizard (mt-wizard.cgi),
    # which was under active exploitation (CVE-2026-125615), at the two common roots.
    ProbePath(ADMIN, "/cgi-bin/mt/mt.cgi"),
    ProbePath(ADMIN, "/cgi-bin/mt/mt-wizard.cgi"),
    ProbePath(ADMIN, "/mt/mt.cgi"),
    ProbePath(ADMIN, "/mt/mt-wizard.cgi"),
)
"""Every path the probe asks for, in order. Changing this list changes what a scan sends,
so the documentation lists the same paths (``docs/checks/exposure.md``) and a test compares
the two."""


def paths_of(group: str) -> tuple[str, ...]:
    return tuple(item.path for item in PATHS if item.group == group)


class PathObservation(BaseModel):
    """What one path answered. Facts only; the verdict is made in the checks."""

    group: str
    path: str
    sent: bool = False
    """False when the probe stopped before it reached this path."""

    status: int | None = None
    error: str | None = None
    body_read: bool = False
    """True when the start of a body was read and compared with the marks: a 2xx body, or
    an error body for a path that asks for it."""

    mark: str | None = None
    """Name of the mark in :data:`MARKS` that the body matched."""

    redirect: str | None = None
    """Where a 3xx answer pointed, without its query string."""

    external: bool = False
    """True when the redirect leaves the verified host. It is not followed."""

    final_path: str | None = None
    final_status: int | None = None
    """Set when a redirect within the host was followed once (administrator paths only)."""

    auth_scheme: str | None = None
    """Scheme of a 401 challenge, such as ``Basic``."""

    password_field: bool = False
    """True when the page that answered has a password input in the part that was read."""

    same_as_missing: bool = False
    """True when the answer is the one the site gives for a page that does not exist."""


class ErrorPageObservation(BaseModel):
    """The answer to the path that cannot exist, read as the site's error page."""

    status: int | None = None
    """Status of the answer that was read: the first one, or the one a redirect within
    the host led to."""

    body_read: bool = False
    """True when the start of the body was read and compared with the marks."""

    default_page: str | None = None
    """Name of the mark in :data:`ERROR_PAGE_MARKS` that the body matched."""

    leaks: list[str] = Field(default_factory=list)
    """Names of the marks in :data:`ERROR_LEAK_MARKS` that the body matched."""


class OptionsAnswer(BaseModel):
    """What one ``OPTIONS`` request answered."""

    path: str
    sent: bool = False
    status: int | None = None
    error: str | None = None
    dav: bool = False
    """True when the answer carries a ``DAV`` header or ``MS-Author-Via: DAV``."""

    allow: list[str] = Field(default_factory=list)
    """Method names from the ``Allow`` and ``Public`` headers, in upper case."""


class TraceAnswer(BaseModel):
    """What the ``TRACE`` request answered."""

    sent: bool = False
    status: int | None = None
    error: str | None = None
    body_read: bool = False
    echoed: bool = False
    """True when the server sent the request back, which is what ``TRACE`` is for."""


class MethodsObservation(BaseModel):
    """Answers to the method requests. Facts only; the verdict is made in the checks."""

    options: list[OptionsAnswer] = Field(default_factory=list)
    trace: TraceAnswer = Field(default_factory=TraceAnswer)


class ExposureObservation(BaseModel):
    """Everything the exposure probe saw."""

    host: str
    scheme: str | None = None
    """``https`` or ``http``: the scheme that answered and was used for every path."""

    missing_status: int | None = None
    """How the site answered the path that cannot exist."""

    error: str | None = None
    """Why nothing could be asked, when neither scheme answered."""

    stopped: str | None = None
    """Why the probe stopped before the end of its list."""

    paths: list[PathObservation] = Field(default_factory=list)
    error_page: ErrorPageObservation | None = None
    """Set once the path that cannot exist has answered."""

    methods: MethodsObservation | None = None
    """Set once the path that cannot exist has answered. Requests the probe did not get
    to are in it with ``sent`` false."""

    requests: list[RequestRecord] = Field(default_factory=list)

    def of(self, group: str) -> list[PathObservation]:
        return [item for item in self.paths if item.group == group]

    @classmethod
    def from_observation(cls, observation: Observation) -> ExposureObservation:
        return cls.model_validate(observation.data)


@dataclass(frozen=True)
class _Answer:
    """One response reduced to what the comparison with the missing page needs."""

    status: int
    location: str | None = None
    fingerprint: str | None = None
    auth_scheme: str | None = None
    password_field: bool = False
    body_read: bool = False
    next_path: str | None = None
    external: bool = False


def _strip_query(location: str) -> str:
    return location.split("?", 1)[0].split("#", 1)[0]


def _without_path(text: bytes, raw_path: str) -> bytes:
    """``text`` without the requested path, so a page that echoes it compares equal.

    Only the path as a path is removed (``/admin`` with or without its closing slash), not
    the bare word: "adm" must not be cut out of "Administration".
    """
    name = raw_path.split("?", 1)[0].strip("/").encode("ascii", "replace")
    if not name:
        return text
    return re.sub(b"/" + re.escape(name) + b"/?", b"", text)


def fingerprint(body: bytes | None, raw_path: str) -> str | None:
    """A digest of the page title, or of the start of the body when there is no title."""
    if body is None:
        return None
    title = _TITLE.search(body)
    text = title.group(1) if title else body[:_FINGERPRINT_BYTES]
    text = b" ".join(_without_path(text, raw_path).lower().split())
    return hashlib.sha256(text).hexdigest()


def same_answer(answer: _Answer, missing: _Answer | None, raw_path: str, missing_path: str) -> bool:
    """True when ``answer`` is what the site also says for a page that does not exist."""
    if missing is None or answer.status != missing.status:
        return False
    if 200 <= answer.status < 300:
        return answer.fingerprint is not None and answer.fingerprint == missing.fingerprint
    if 300 <= answer.status < 400:
        if answer.location is None or missing.location is None:
            return False
        ours = _without_path(answer.location.encode("ascii", "replace"), raw_path)
        theirs = _without_path(missing.location.encode("ascii", "replace"), missing_path)
        return ours == theirs
    return True


def read_error_page(status: int, body: bytes | None) -> ErrorPageObservation:
    """Compare the body of an error answer with the marks. Other answers are not read."""
    page = ErrorPageObservation(status=status)
    if body is None or status < 400:
        return page
    page.body_read = True
    page.default_page = next((name for name, mark in ERROR_PAGE_MARKS.items() if mark(body)), None)
    page.leaks = [name for name, mark in ERROR_LEAK_MARKS.items() if mark(body)]
    return page


def listed_methods(*values: str | None) -> list[str]:
    """Known method names from ``Allow``-style header values, in upper case, without repeats.

    A token that is not a method name in ``KNOWN_METHODS`` is left out, so nothing a server
    makes up reaches the report.
    """
    names: list[str] = []
    for value in values:
        for token in _METHOD_TOKEN.findall((value or "")[:_MAX_ALLOW_CHARS]):
            name = token.upper()
            if name in KNOWN_METHODS and name not in names:
                names.append(name)
    return names


def announces_dav(dav: str | None, author_via: str | None) -> bool:
    """True when a ``DAV`` header is present or ``MS-Author-Via`` names DAV among its values."""
    if (dav or "").strip():
        return True
    return "DAV" in {token.strip().upper() for token in (author_via or "").split(",")}


class _StopProbe(Exception):
    """The probe must not send anything more."""


@dataclass
class _Run:
    session: _Session
    observed: ExposureObservation
    host: str
    scheme: str = "https"
    silent: int = 0
    missing_path: str = ""
    missing: _Answer | None = None
    start_used: int = field(default=0)

    def __post_init__(self) -> None:
        self.start_used = self.session.budget.used

    # --- sending ---------------------------------------------------------------------

    def _fetch(
        self,
        raw_path: str,
        body_limit: int,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        error_body: bool = False,
    ) -> Fetched:
        if self.observed.stopped is not None:
            raise _StopProbe
        if self.session.budget.used - self.start_used >= MAX_REQUESTS:
            self.observed.stopped = tr(
                f"노출 점검의 요청 상한({MAX_REQUESTS}회)에 도달했습니다",
                f"the exposure checks reached their limit of {MAX_REQUESTS} requests",
            )
            raise _StopProbe
        try:
            try:
                fetched = self.session.fetch(
                    self.scheme,
                    raw_path,
                    headers={"accept-encoding": "identity", **(headers or {})},
                    body_limit=body_limit,
                    method=method,
                    error_body=error_body,
                )
            finally:
                # Every request stands alone. A cookie the site set is not kept, so no later
                # request, the TRACE request least of all, carries one.
                self.session.client.cookies.clear()
        except _RequestFailedError:
            self.silent += 1
            if self.silent >= MAX_SILENT:
                self.observed.stopped = tr(
                    f"서버가 연속 {MAX_SILENT}회 응답하지 않았습니다",
                    f"the server did not answer {MAX_SILENT} times in a row",
                )
            raise
        self.silent = 0
        if fetched.exchange.status == 429:
            self.observed.stopped = tr(
                "서버가 요청이 너무 많다고 응답했습니다(429)",
                "the server answered that there were too many requests (429)",
            )
        return fetched

    def _answer(self, fetched: Fetched, raw_path: str) -> _Answer:
        response = fetched.response
        status = fetched.exchange.status
        location = response.headers.get("location")
        next_path: str | None = None
        external = False
        if 300 <= status < 400 and location:
            next_path = same_host_path(self.host, raw_path, location, scheme=self.scheme)
            external = next_path is None
        scheme_match = _AUTH_SCHEME.match(response.headers.get("www-authenticate", "").strip())
        body = fetched.body
        return _Answer(
            status=status,
            location=_strip_query(location) if location else None,
            fingerprint=fingerprint(body, raw_path),
            auth_scheme=scheme_match.group(0) if status == 401 and scheme_match else None,
            password_field=body is not None and _PASSWORD_FIELD.search(body) is not None,
            body_read=body is not None,
            next_path=next_path,
            external=external,
        )

    def _follow(self, raw_path: str, first: _Answer) -> tuple[_Answer, str | None]:
        """``first``, or the answer one redirect further when it stays on the host."""
        final, final_path, _ = self._follow_fetched(first)
        return final, final_path

    def _follow_fetched(
        self, first: _Answer, *, error_body: bool = False
    ) -> tuple[_Answer, str | None, Fetched | None]:
        """Like :meth:`_follow`, and also the response the redirect led to."""
        if first.next_path is None:
            return first, None, None
        try:
            fetched = self._fetch(first.next_path, PAGE_BYTES, error_body=error_body)
        except (_RequestFailedError, _StopProbe):
            return first, None, None
        return self._answer(fetched, first.next_path), _strip_query(first.next_path), fetched

    # --- the list --------------------------------------------------------------------

    def go(self) -> None:
        self.observed.paths = [PathObservation(group=item.group, path=item.path) for item in PATHS]
        if not self._learn_missing():
            return
        try:
            for spec, record in zip(PATHS, self.observed.paths, strict=True):
                if spec.group == ADMIN:
                    self._admin(spec, record)
                else:
                    self._marked(spec, record)
            self._methods()
        except _StopProbe:
            return

    def _learn_missing(self) -> bool:
        """Ask for a path that cannot exist. Also settles which scheme answers."""
        self.missing_path = f"/webposture-{secrets.token_hex(8)}/"
        failure: str | None = None
        for scheme in ("https", "http"):
            self.scheme = scheme
            try:
                fetched = self._fetch(self.missing_path, PAGE_BYTES, error_body=True)
            except _StopProbe:
                break
            except _RequestFailedError as exc:
                failure = failure or exc.message
                continue
            first = self._answer(fetched, self.missing_path)
            location = fetched.response.headers.get("location", "")
            if scheme == "http" and first.external and location.lower().startswith("https://"):
                # The site sends plain HTTP on to HTTPS, and HTTPS did not answer. Asking
                # over HTTP would only collect the same redirect for every path.
                break
            self.session.pin()
            self.missing, _, followed = self._follow_fetched(first, error_body=True)
            self.observed.scheme = scheme
            self.observed.missing_status = first.status
            last = followed or fetched
            self.observed.error_page = read_error_page(last.exchange.status, last.body)
            self.observed.methods = MethodsObservation(
                options=[OptionsAnswer(path=ROOT_PATH), OptionsAnswer(path=self.missing_path)]
            )
            return self.observed.stopped is None
        if self.observed.stopped is None:
            self.observed.error = failure or tr("응답이 없습니다", "no response")
        return False

    def _marked(self, spec: ProbePath, record: PathObservation) -> None:
        """A path judged by a mark in its body: listings, files, default pages."""
        try:
            fetched = self._fetch(spec.path, spec.body_bytes, error_body=spec.error_body)
        except _RequestFailedError as exc:
            record.sent = True
            record.error = exc.message
            return
        record.sent = True
        record.status = fetched.exchange.status
        location = fetched.response.headers.get("location")
        record.redirect = _strip_query(location) if location else None
        if fetched.body is None:
            return
        record.body_read = True
        record.mark = next((name for name in spec.marks if MARKS[name](fetched.body)), None)

    def _methods(self) -> None:
        """Ask which methods the server offers: two ``OPTIONS`` requests and one ``TRACE``.

        ``OPTIONS`` goes to ``/`` and to the path that cannot exist, because Apache with
        WebDAV enabled leaves the ``DAV`` header out for a directory that has an index page
        and sends it for a path that does not exist.
        """
        methods = self.observed.methods
        if methods is None:
            return
        for answer in methods.options:
            try:
                fetched = self._fetch(answer.path, 0, method="OPTIONS")
            except _RequestFailedError as exc:
                answer.sent = True
                answer.error = exc.message
                continue
            response = fetched.response
            answer.sent = True
            answer.status = fetched.exchange.status
            answer.dav = announces_dav(
                response.headers.get("dav"), response.headers.get("ms-author-via")
            )
            answer.allow = listed_methods(
                response.headers.get("allow"), response.headers.get("public")
            )
        trace = methods.trace
        token = secrets.token_hex(8)
        try:
            fetched = self._fetch(
                ROOT_PATH, TRACE_BYTES, method="TRACE", headers={TRACE_HEADER: token}
            )
        except _RequestFailedError as exc:
            trace.sent = True
            trace.error = exc.message
            return
        trace.sent = True
        trace.status = fetched.exchange.status
        trace.body_read = fetched.body is not None
        kind = fetched.response.headers.get("content-type", "").strip().lower()
        if 200 <= trace.status < 300:
            trace.echoed = kind.startswith("message/http") or (
                fetched.body is not None and token.encode("ascii") in fetched.body
            )

    def _admin(self, spec: ProbePath, record: PathObservation) -> None:
        """An administrator path: does something answer there that the missing page does not?"""
        try:
            fetched = self._fetch(spec.path, PAGE_BYTES)
        except _RequestFailedError as exc:
            record.sent = True
            record.error = exc.message
            return
        record.sent = True
        first = self._answer(fetched, spec.path)
        record.status = first.status
        record.redirect = first.location if 300 <= first.status < 400 else None
        record.external = first.external
        final, final_path = self._follow(spec.path, first)
        if final_path is not None:
            record.final_path = final_path
            record.final_status = final.status
        record.auth_scheme = final.auth_scheme
        record.password_field = final.password_field
        record.body_read = final.body_read
        record.same_as_missing = same_answer(
            final, self.missing, final_path or spec.path, self.missing_path
        )


@dataclass
class ExposureProbe:
    name = "exposure"

    budget: RequestBudget = field(default_factory=RequestBudget)
    connect_timeout: float = 5.0
    read_timeout: float = 10.0
    transport: httpx.BaseTransport | None = None
    """Only for tests. Production code never sets it."""

    def run(self, target: VerifiedTarget) -> Observation:
        observed = ExposureObservation(host=target.host)
        timeout = httpx.Timeout(self.read_timeout, connect=self.connect_timeout)
        error: str | None = None
        with httpx.Client(
            transport=self.transport,
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            verify=trusted_context(),
        ) as client:
            session = _Session(
                client=client, target=target, budget=self.budget, requests=observed.requests
            )
            try:
                _Run(session=session, observed=observed, host=target.host).go()
            except RequestBudgetExceededError as exc:
                error = str(exc)
                observed.stopped = error
        return Observation(probe=self.name, data=observed.model_dump(mode="json"), error=error)

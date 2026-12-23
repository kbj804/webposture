"""Exposure probe: a short, fixed list of paths that should not answer from outside.

The probe only runs when the scan is asked for it (``webposture scan --exposure``). The
first-page checks send three requests to ``/``; this probe asks for paths the owner did
not link to, which a firewall or an intrusion detection system may report. That is why it
is a choice and not the default.

What it sends, all of it read-only ``GET`` requests to the verified host:

1. One path that cannot exist, to learn how the site answers a page that is not there.
2. The paths in :data:`PATHS`, once each: six directories, four repository and
   environment files, seven default pages of server software, eight administrator paths.
3. For an administrator path that redirects within the host, the redirect target, once.

Rules the probe keeps, on top of those of :mod:`webposture.probes.http`:

- The list is fixed and public. No word list, no guessing of file names, no crawling.
- At most :data:`MAX_REQUESTS` requests, out of the budget the whole scan shares.
- It stops when the server answers 429 or stays silent :data:`MAX_SILENT` times in a row.
  Paths it did not reach are reported as not checked, never as safe.
- It never logs in, never submits a form, and sends nothing but ``GET``.
- It reads the start of a successful response body (:data:`FILE_BYTES` for a file,
  :data:`PAGE_BYTES` for a page) and compares it in memory with the fixed marks below.
  What it keeps is which mark matched. The bytes themselves are never stored, printed
  or put in a report, so an exposed ``.env`` does not travel any further through this tool.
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

MAX_REQUESTS = 40
"""Upper bound on the requests of this probe. The paths below need at most 35."""

MAX_SILENT = 3
"""Unanswered requests in a row after which the probe stops."""

FILE_BYTES = 512
PAGE_BYTES = 65536

LISTING = "listing"
FILES = "files"
DEFAULTS = "defaults"
ADMIN = "admin"
GROUPS = (LISTING, FILES, DEFAULTS, ADMIN)

Mark = Callable[[bytes], bool]


def _pattern(expression: bytes) -> Mark:
    compiled = re.compile(expression, re.IGNORECASE)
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
}
"""The fixed marks a response body is compared with. A name from here is all a report keeps."""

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
    ProbePath(ADMIN, "/admin/"),
    ProbePath(ADMIN, "/administrator/"),
    ProbePath(ADMIN, "/manager/"),
    ProbePath(ADMIN, "/master/"),
    ProbePath(ADMIN, "/adm/"),
    ProbePath(ADMIN, "/wp-login.php"),
    ProbePath(ADMIN, "/phpmyadmin/"),
    ProbePath(ADMIN, "/manager/html"),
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
    """True when the start of a 2xx body was read and compared with the marks."""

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

    def _fetch(self, raw_path: str, body_limit: int) -> Fetched:
        if self.observed.stopped is not None:
            raise _StopProbe
        if self.session.budget.used - self.start_used >= MAX_REQUESTS:
            self.observed.stopped = tr(
                f"노출 점검의 요청 상한({MAX_REQUESTS}회)에 도달했습니다",
                f"the exposure checks reached their limit of {MAX_REQUESTS} requests",
            )
            raise _StopProbe
        try:
            fetched = self.session.fetch(
                self.scheme,
                raw_path,
                headers={"accept-encoding": "identity"},
                body_limit=body_limit,
            )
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
        if first.next_path is None:
            return first, None
        try:
            fetched = self._fetch(first.next_path, PAGE_BYTES)
        except (_RequestFailedError, _StopProbe):
            return first, None
        return self._answer(fetched, first.next_path), _strip_query(first.next_path)

    # --- the list --------------------------------------------------------------------

    def go(self) -> None:
        self.observed.paths = [PathObservation(group=item.group, path=item.path) for item in PATHS]
        if not self._learn_missing():
            return
        for spec, record in zip(PATHS, self.observed.paths, strict=True):
            try:
                if spec.group == ADMIN:
                    self._admin(spec, record)
                else:
                    self._marked(spec, record)
            except _StopProbe:
                return

    def _learn_missing(self) -> bool:
        """Ask for a path that cannot exist. Also settles which scheme answers."""
        self.missing_path = f"/webposture-{secrets.token_hex(8)}/"
        failure: str | None = None
        for scheme in ("https", "http"):
            self.scheme = scheme
            try:
                fetched = self._fetch(self.missing_path, PAGE_BYTES)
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
            self.missing, _ = self._follow(self.missing_path, first)
            self.observed.scheme = scheme
            self.observed.missing_status = first.status
            return self.observed.stopped is None
        if self.observed.stopped is None:
            self.observed.error = failure or tr("응답이 없습니다", "no response")
        return False

    def _marked(self, spec: ProbePath, record: PathObservation) -> None:
        """A path judged by a mark in its body: listings, files, default pages."""
        try:
            fetched = self._fetch(spec.path, spec.body_bytes)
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

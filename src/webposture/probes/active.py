"""Active probe: a few benign, non-destructive requests that look for input-handling flaws.

The probe only runs when the scan is asked for it (``webposture scan --active``). Like the
exposure probe it sends requests the owner did not ask a visitor to send, so it is a
choice and not the default, and it runs only against a host whose ownership was verified.

The KISA guide's web-application items for injection and the like expect an authorised
assessor to send crafted input and judge the result. This probe does the safe, mechanical
part of that: it puts a harmless marker into an input the site itself exposes and looks for
the one sign that the input was not handled safely. It confirms nothing. Every result is an
indicator for the assessor to follow up, never a finished verdict of a working attack.

What it does, and the rules it keeps, on top of those of :mod:`webposture.probes.http`:

- It tests the query parameters the verified home page exposes, and, to reach inputs that
  live on inner pages, the parameters a few same-host pages the home page links to expose
  (at most :data:`MAX_PAGES`, and only until :data:`MAX_PARAMETERS` inputs are in hand). No
  parameter is guessed, no word list is used, and every page read is linked from the home
  page and on the verified host.
- Every request is a ``GET`` with no body and no cookie. It never logs in, never submits a
  form, never sends a method that writes, and never sends a request to any host but the
  verified one. Input that a page sends by ``POST`` is therefore not tested. So that a
  clean result is not read as covering it, the probe counts the forms submitted by ``POST``
  on the pages it read, and notes whether a page carries Livewire components, whose update
  requests are sent by ``POST`` as well. Both come from pages already read; no request is
  sent for them.
- The markers are inert. The SQL marker is a single quote; the reflection marker is a
  random token in angle brackets; the path marker is a short ``../`` sequence; the
  server-request and evaluation markers name a reserved example host and a harmless sum.
  None of them carries a destructive statement, a command, a script that runs, or a request
  that could reach an internal address.
- It reads the start of each answer (:data:`BODY_BYTES`) and compares it in memory with the
  fixed signs below. What it keeps is which sign matched and the name of the parameter, not
  the bytes. A reflected value, a database error and a file's contents never travel any
  further through this tool.
- At most :data:`MAX_REQUESTS` requests, out of the budget the whole scan shares. It stops
  when the server answers 429 or stays silent :data:`MAX_SILENT` times in a row. What it did
  not reach is reported as not checked, never as safe.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlsplit

import httpx
from pydantic import BaseModel, Field

from webposture.i18n import tr
from webposture.models import Observation, RequestRecord
from webposture.ownership.guard import VerifiedTarget
from webposture.probes.http import Fetched, _RequestFailedError, _Session, same_host_path
from webposture.probes.limits import RequestBudget, RequestBudgetExceededError
from webposture.probes.tls_cert import trusted_context

MAX_REQUESTS = 40
"""Upper bound on the requests of this probe, out of the shared budget."""

MAX_SILENT = 3
"""Unanswered requests in a row after which the probe stops."""

MAX_PARAMETERS = 12
"""The most input points the probe will test, to keep the request count bounded."""

MAX_PAGES = 4
"""The most same-host pages, linked from the home page, that are read to find more inputs.
Read only while fewer than :data:`MAX_PARAMETERS` inputs have been found."""

HOME_BYTES = 262144
"""How much of the home page is read to find the parameters the site exposes."""

BODY_BYTES = 65536
"""How much of each answer is read to look for a sign."""

ROOT_PATH = "/"

# --- results -----------------------------------------------------------------------------

INDICATOR = "indicator"
"""A sign of unsafe handling was seen. The assessor confirms whether it is exploitable."""

CLEAR = "clear"
"""The marker was handled safely in every parameter tested (within this limited check)."""

INCONCLUSIVE = "inconclusive"
"""The marker was sent but the answer settles nothing. The assessor has to test by hand."""

NO_INPUTS = "no_inputs"
"""The home page exposes no query parameter to test, so nothing was sent for this item."""


class ParameterResult(BaseModel):
    """What one parameter's marker produced, named so the assessor can find the spot."""

    parameter: str
    path: str
    sign: str
    """Which fixed sign matched: a short label, never the answer's bytes."""


class ItemResult(BaseModel):
    """The outcome of one guide item over every parameter that was tested."""

    verdict: str = NO_INPUTS
    hits: list[ParameterResult] = Field(default_factory=list)


class ActiveObservation(BaseModel):
    """What the active probe saw. Only labels and parameter names, never a payload or a
    reflected value."""

    host: str = ""
    ran: bool = False
    reason: str | None = None
    """Why nothing ran, when the probe could not start (home page unreadable, budget gone)."""

    parameters_found: int = 0
    parameters_tested: int = 0
    pages_read: int = 0
    """Same-host pages, beyond the home page, read to find more inputs."""
    post_forms_seen: int = 0
    """Forms submitted by POST on the pages read. Their inputs are not tested."""
    livewire_seen: bool = False
    """A page read carries Livewire components. Their update requests are not tested."""
    stopped_early: bool = False
    code_injection: ItemResult = Field(default_factory=ItemResult)
    sql_injection: ItemResult = Field(default_factory=ItemResult)
    cross_site_scripting: ItemResult = Field(default_factory=ItemResult)
    server_side_request: ItemResult = Field(default_factory=ItemResult)
    file_download: ItemResult = Field(default_factory=ItemResult)
    requests: list[RequestRecord] = Field(default_factory=list)

    @classmethod
    def from_observation(cls, observation: Observation) -> ActiveObservation:
        return cls.model_validate(observation.data)


# --- the signs each item looks for -------------------------------------------------------

# A database error in the answer is the sign of SQL injection the assessor follows up. These
# are fragments of the error pages common database drivers print; matching one means the
# single quote reached a query, not that data was read.
_SQL_ERROR_SIGNS = (
    "you have an error in your sql syntax",
    "warning: mysqli",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "pg_query",
    "psqlexception",
    "ora-00933",
    "ora-01756",
    "sqlite3.operationalerror",
    "odbc sql server driver",
    "sqlstate",
)

# A path-traversal marker is working when the answer starts like a file outside the web
# root. Only these harmless, universally present leading bytes are matched; the file's
# contents are never read past the sign or stored.
_TRAVERSAL_SIGNS = (
    "root:x:0:0:",  # the first line of a POSIX passwd file
    "[fonts]",  # the top of a Windows win.ini
    "; for 16-bit app support",
)


def _marker() -> str:
    """A short random token with no meaning, used to spot input that comes back unchanged."""
    return "wp" + secrets.token_hex(6)


# --- reading the home page ---------------------------------------------------------------

_HREF = re.compile(rb"""(?:href|action|src)\s*=\s*["']([^"'>\s]+)""", re.IGNORECASE)
_INPUT_NAME = re.compile(
    rb"""<(?:input|select|textarea)\b[^>]*?\bname\s*=\s*["']([^"'>\s]+)""", re.IGNORECASE
)


def _text_parameters(name: bytes) -> str | None:
    """A parameter name from the page, kept only when it is plain and short."""
    try:
        decoded = name.decode("ascii")
    except UnicodeDecodeError:
        return None
    if decoded and len(decoded) <= 64 and re.fullmatch(r"[A-Za-z0-9_.\-\[\]]+", decoded):
        return decoded
    return None


# --- input the probe sees but does not test -----------------------------------------------

_FORM_TAG = re.compile(rb"<form\b[^>]*>", re.IGNORECASE)
_POST_METHOD = re.compile(rb"""\smethod\s*=\s*["']?\s*post\b""", re.IGNORECASE)

# Attributes Livewire writes on the root element of every component it renders
# (``HandleComponents`` in the Livewire source, checked at version 4.4.14).
_LIVEWIRE_SIGNS = (b"wire:snapshot=", b"wire:id=")


def count_post_forms(body: bytes) -> int:
    """How many forms in ``body`` are submitted by POST.

    The probe sends GET only, so the inputs of these forms are never tested. The count is
    reported with the verdicts so that a clean result is not read as covering them.
    """
    return sum(1 for tag in _FORM_TAG.findall(body) if _POST_METHOD.search(tag))


def shows_livewire(body: bytes) -> bool:
    """Whether ``body`` carries a Livewire component.

    A Livewire component talks to the server through its own update requests, sent by POST,
    which the probe does not send. The installed version is not written in the page (the
    script address carries a build hash), so this is only a lead to check the version on the
    server.
    """
    return any(sign in body for sign in _LIVEWIRE_SIGNS)


@dataclass(frozen=True)
class InputPoint:
    """One query parameter on one path of the site, the only thing the probe will test."""

    path: str
    parameter: str


# Files, not pages: links to these are not followed when looking for inner-page inputs.
_ASSET = re.compile(
    r"\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|web[pm]|avif|woff2?|ttf|eot|otf|pdf|zip|t?gz|"
    r"rar|7z|mp[34]|m4[av]|mov|wav|ogg|json|xml|rss|atom|txt|csv|map)$",
    re.IGNORECASE,
)


def _gather(host: str, body: bytes, points: list[InputPoint], seen: set[tuple[str, str]]) -> None:
    """Add the query parameters ``body`` exposes to ``points`` (deduped, capped).

    Only links and form fields that stay on the verified host are read. A link with a query
    string gives its own parameters; a form field gives a parameter on the page itself.
    """

    def add(path: str, parameter: str) -> None:
        key = (path, parameter)
        if key not in seen and len(points) < MAX_PARAMETERS:
            seen.add(key)
            points.append(InputPoint(path, parameter))

    for raw in _HREF.findall(body):
        try:
            link = raw.decode("ascii")
        except UnicodeDecodeError:
            continue
        # Resolve against the host root and keep only links that stay on the verified host,
        # scheme and port. This turns a relative link into an absolute path, rejects a link
        # that leaves the host (including a protocol-relative "//other/" or a userinfo
        # "user@other/" that would otherwise corrupt the authority), and always yields a path
        # that starts with "/". Never trust the raw link path as the request target.
        resolved = same_host_path(host, ROOT_PATH, link)
        if resolved is None:
            continue
        parts = urlsplit(resolved)
        if not parts.query:
            continue
        path = parts.path or ROOT_PATH
        for name, _ in parse_qsl(parts.query, keep_blank_values=True):
            parameter = _text_parameters(name.encode("ascii", "ignore"))
            if parameter:
                add(path, parameter)
    for raw in _INPUT_NAME.findall(body):
        parameter = _text_parameters(raw)
        if parameter:
            add(ROOT_PATH, parameter)


def find_inputs(host: str, body: bytes) -> list[InputPoint]:
    """The query parameters a page exposes, as ``(path, parameter)`` pairs, bounded and in
    the order found, so the check is repeatable."""
    points: list[InputPoint] = []
    seen: set[tuple[str, str]] = set()
    _gather(host, body, points, seen)
    return points


def page_links(host: str, body: bytes) -> list[str]:
    """Paths of same-host pages the body links to, to read for more inputs.

    Each is resolved against the host root and kept only if it stays on the verified host,
    so a link that leaves the host is dropped. The home path and links that name a static
    file are left out, the list is deduped and in the order found, and it is capped at
    :data:`MAX_PAGES`.
    """
    paths: list[str] = []
    seen: set[str] = set()
    for raw in _HREF.findall(body):
        try:
            link = raw.decode("ascii")
        except UnicodeDecodeError:
            continue
        resolved = same_host_path(host, ROOT_PATH, link)
        if resolved is None:
            continue
        path = urlsplit(resolved).path or ROOT_PATH
        if path == ROOT_PATH or path in seen or _ASSET.search(path):
            continue
        seen.add(path)
        paths.append(path)
        if len(paths) >= MAX_PAGES:
            break
    return paths


def _note_untested(body: bytes, observed: ActiveObservation) -> None:
    """Record, from a page already read, the input the probe will not test."""
    observed.post_forms_seen += count_post_forms(body)
    if shows_livewire(body):
        observed.livewire_seen = True


def _with_value(path: str, parameter: str, value: str) -> str:
    """``path`` with ``parameter`` set to ``value`` and the other query values kept."""
    parts = urlsplit(path)
    pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != parameter]
    pairs.append((parameter, value))
    query = urlencode(pairs)
    local = parts.path or ROOT_PATH
    if not local.startswith("/"):
        # Never let a request path lack a leading slash; it would corrupt the authority when
        # the session builds "scheme://host" + path. find_inputs already keeps only host-local
        # paths, so this is a guard, not the primary defence.
        local = f"/{local}"
    return f"{local}?{query}"


# --- the probe ---------------------------------------------------------------------------


@dataclass
class ActiveProbe:
    name = "active"

    budget: RequestBudget = field(default_factory=RequestBudget)
    connect_timeout: float = 5.0
    read_timeout: float = 10.0
    transport: httpx.BaseTransport | None = None
    """Only for tests. Production code never sets it."""

    def run(self, target: VerifiedTarget) -> Observation:
        observed = ActiveObservation(host=target.host)
        error: str | None = None
        timeout = httpx.Timeout(self.read_timeout, connect=self.connect_timeout)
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
                _Run(session).go(observed)
            except RequestBudgetExceededError as exc:
                error = str(exc)
                observed.stopped_early = True
                observed.reason = error
        return Observation(probe=self.name, data=observed.model_dump(mode="json"), error=error)


class _Stop(Exception):
    """The server asked the probe to stop (429), or went silent too many times."""


@dataclass
class _Run:
    session: _Session
    silent: int = 0
    start_used: int = 0

    def go(self, observed: ActiveObservation) -> None:
        self.start_used = self.session.budget.used
        body = self._home()
        if body is None:
            observed.reason = tr(
                "홈 페이지를 읽지 못해 시험할 입력을 찾지 못했습니다.",
                "The home page could not be read, so no input to test was found.",
            )
            return
        observed.ran = True
        host = self.session.target.host
        points: list[InputPoint] = []
        seen: set[tuple[str, str]] = set()
        _gather(host, body, points, seen)
        _note_untested(body, observed)
        tested: set[str] = set()
        try:
            self._crawl(body, points, seen, observed)
            for point in points:
                tested.add(point.parameter)
                self._sql(point, observed.sql_injection)
                self._xss(point, observed.cross_site_scripting)
                self._traversal(point, observed.file_download)
                self._fetch_like(point, observed.server_side_request)
                self._evaluate(point, observed.code_injection)
        except _Stop:
            observed.stopped_early = True
        observed.parameters_found = len(points)
        observed.parameters_tested = len(tested)

    def _crawl(
        self,
        home_body: bytes,
        points: list[InputPoint],
        seen: set[tuple[str, str]],
        observed: ActiveObservation,
    ) -> None:
        """Read a few same-host pages the home page links to, until enough inputs are found."""
        host = self.session.target.host
        if len(points) >= MAX_PARAMETERS:
            return
        for path in page_links(host, home_body):
            if len(points) >= MAX_PARAMETERS:
                break
            page = self._page(path)
            observed.pages_read += 1
            if page is not None and page.body:
                _gather(host, page.body, points, seen)
                _note_untested(page.body, observed)

    def _page(self, path: str) -> Fetched | None:
        """One GET of a linked page to look for inputs, under the cap and the shared budget."""
        if self.session.budget.used - self.start_used >= MAX_REQUESTS:
            raise _Stop
        try:
            fetched = self.session.fetch("https", path, body_limit=HOME_BYTES)
        except _RequestFailedError:
            self.silent += 1
            if self.silent >= MAX_SILENT:
                raise _Stop from None
            return None
        self.silent = 0
        if fetched.response.status_code == 429:
            raise _Stop
        return fetched

    def _home(self) -> bytes | None:
        try:
            fetched = self.session.fetch("https", ROOT_PATH, body_limit=HOME_BYTES)
        except _RequestFailedError:
            return None
        return fetched.body or b""

    def _send(self, path: str) -> Fetched | None:
        """One GET, within the probe's own request cap and the shared budget."""
        if self.session.budget.used - self.start_used >= MAX_REQUESTS:
            raise _Stop
        try:
            fetched = self.session.fetch("https", path, body_limit=BODY_BYTES, error_body=True)
        except _RequestFailedError:
            self.silent += 1
            if self.silent >= MAX_SILENT:
                raise _Stop from None
            return None
        self.silent = 0
        if fetched.response.status_code == 429:
            raise _Stop
        return fetched

    def _record(self, item: ItemResult, point: InputPoint, sign: str) -> None:
        item.verdict = INDICATOR
        item.hits.append(ParameterResult(parameter=point.parameter, path=point.path, sign=sign))

    def _clear(self, item: ItemResult) -> None:
        """A parameter was tested and showed no sign. Keep an indicator already seen."""
        if item.verdict == NO_INPUTS:
            item.verdict = CLEAR

    def _lower_body(self, fetched: Fetched | None) -> str | None:
        if fetched is None or fetched.body is None:
            return None
        return fetched.body.decode("latin-1", "ignore").lower()

    def _sql(self, point: InputPoint, item: ItemResult) -> None:
        # A single quote only. A parameter put into a query unquoted makes the driver print
        # a syntax error; that error is the sign. No boolean, union or timing payload.
        fetched = self._send(_with_value(point.path, point.parameter, "'"))
        text = self._lower_body(fetched)
        if text is None:
            return
        for sign in _SQL_ERROR_SIGNS:
            if sign in text:
                self._record(item, point, "db-error")
                return
        self._clear(item)

    def _xss(self, point: InputPoint, item: ItemResult) -> None:
        # An inert token between angle brackets. If it comes back with the brackets intact,
        # the value is written into the page without encoding, which is the reflected-XSS
        # sign. The token runs nothing; it only shows whether output is encoded.
        token = _marker()
        marker = f"<{token}>"
        fetched = self._send(_with_value(point.path, point.parameter, marker))
        if fetched is None or fetched.body is None:
            return
        if marker.encode("latin-1") in fetched.body:
            self._record(item, point, "reflected-unencoded")
        else:
            self._clear(item)

    def _traversal(self, point: InputPoint, item: ItemResult) -> None:
        # A short relative traversal. The sign is the harmless first line of a file outside
        # the web root; the file's contents past that line are never read or stored.
        fetched = self._send(_with_value(point.path, point.parameter, "../../../../etc/passwd"))
        text = self._lower_body(fetched)
        if text is None:
            return
        for sign in _TRAVERSAL_SIGNS:
            if sign in text:
                self._record(item, point, "file-outside-root")
                return
        self._clear(item)

    def _fetch_like(self, point: InputPoint, item: ItemResult) -> None:
        # A parameter that fetches a URL is the shape SSRF needs. The probe only names a
        # reserved example host that resolves nowhere and reaches no internal address, so it
        # cannot pivot. It can only tell that the parameter looks URL-shaped, which is a lead
        # for the assessor, never a confirmed server-side request.
        parts = urlsplit(point.parameter)
        looks_url = point.parameter.lower() in {
            "url",
            "uri",
            "link",
            "dest",
            "redirect",
            "next",
            "target",
            "callback",
            "feed",
            "image",
            "img",
        }
        if not looks_url and not parts.scheme:
            self._clear(item)
            return
        self._send(_with_value(point.path, point.parameter, "https://ssrf-canary.example/"))
        self._record(item, point, "url-shaped-parameter")

    def _evaluate(self, point: InputPoint, item: ItemResult) -> None:
        # A harmless sum the server would only compute if it evaluated the value as code or a
        # template. Finding the computed result reflected is a lead; the probe runs no
        # command and executes nothing on the server.
        marker = _marker()
        probe = f"{marker}${{{73}*{79}}}"  # the result is 5767 when evaluated
        fetched = self._send(_with_value(point.path, point.parameter, probe))
        if fetched is None or fetched.body is None:
            return
        if f"{marker}5767".encode() in fetched.body:
            self._record(item, point, "value-evaluated")
        else:
            self._clear(item)

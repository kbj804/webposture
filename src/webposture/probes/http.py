"""HTTP probe: response headers, cookies and redirects of the first page.

What it sends, all of it read-only ``GET`` requests to the verified host:

1. ``http://host/`` once, without following the redirect (is HTTPS enforced?).
2. ``https://host/``, following at most three redirects that stay on the same host.
3. The final HTTPS URL once more with an ``Origin`` header (how does CORS answer?).

Rules the probe keeps:

- It connects to ``target.addresses`` only. Those are the addresses the ownership gate
  checked, so a DNS change after the gate cannot steer the scan somewhere else. The host
  name still travels in the ``Host`` header and in the TLS SNI, and the certificate is
  verified against the host name.
- It connects directly. Proxy settings in the environment are ignored, so what it sees is
  the server and not a proxy's view of it.
- It never follows a redirect to another host. That host has not passed the gate.
- It does not read response bodies. (The exposure probe, which only runs when it is
  asked for, reads a bounded prefix through :meth:`_Session.fetch`; see
  :mod:`webposture.probes.exposure`.)
- It drops cookie values and keeps only the headers the checks need, so a report can be
  shared without leaking a session.
"""

from __future__ import annotations

import ssl
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field

import httpx
from pydantic import BaseModel, Field

from webposture import USER_AGENT
from webposture.i18n import tr
from webposture.models import Observation, RequestRecord
from webposture.ownership.guard import VerifiedTarget
from webposture.probes.limits import RequestBudget, RequestBudgetExceededError
from webposture.probes.tls_cert import trusted_context

MAX_REDIRECTS = 3
MAX_ADDRESSES = 3
MAX_HEADER_VALUE = 8000

CORS_TEST_ORIGIN = "https://webposture-cors-probe.invalid"
"""``.invalid`` is reserved (RFC 2606), so this origin can never be a real site."""

PRODUCT_HEADERS: tuple[str, ...] = (
    "server",
    "x-powered-by",
    "powered-by",
    "product",
    "x-server-powered-by",
    "x-powered-by-plesk",
    "x-powered-cms",
    "x-cf-powered-by",
    "x-generator",
    "x-generated-by",
    "x-framework",
    "x-cms",
    "x-content-encoded-by",
    "x-turbo-charged-by",
    "liferay-portal",
)
"""Headers that name the software behind a site. A version in the value is a leak."""

VERSION_HEADERS: tuple[str, ...] = (
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-php-version",
    "x-joomla-version",
    "x-umbraco-version",
    "x-owa-version",
    "x-cocoon-version",
    "x-woodpecker-version",
    "oraclecommercecloud-version",
    "x-jitsi-release",
    "x-mod-pagespeed",
    "x-page-speed",
)
"""Headers whose whole value is a version. Being present is the leak.

Both lists are the entries of the OWASP Secure Headers Project's list of headers to
remove (``ci/headers_remove.json``, as of 2026-11-23) that name a product or carry its
version. Tracing and cache headers on that list say nothing about versions and are left out.
"""

DEPRECATED_HEADERS: tuple[str, ...] = (
    "x-xss-protection",
    "expect-ct",
    "public-key-pins",
    "public-key-pins-report-only",
    "feature-policy",
)
"""Headers that are deprecated or have been replaced. The report mentions them in a note;
no check judges them."""

KEPT_HEADERS = frozenset(
    {
        "strict-transport-security",
        "content-security-policy",
        "content-security-policy-report-only",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "permissions-policy",
        "cross-origin-opener-policy",
        "cross-origin-opener-policy-report-only",
        "location",
        "content-type",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "set-cookie",
        *PRODUCT_HEADERS,
        *VERSION_HEADERS,
        *DEPRECATED_HEADERS,
    }
)

# Response headers that give away a CDN or hosting edge. Only the name matters.
_CDN_HEADERS = {
    "cf-ray": "Cloudflare",
    "x-amz-cf-id": "Amazon CloudFront",
    "x-akamai-transformed": "Akamai",
    "x-vercel-id": "Vercel",
    "x-nf-request-id": "Netlify",
    "x-fastly-request-id": "Fastly",
    "x-azure-ref": "Azure Front Door",
}
_CDN_SERVERS = {
    "cloudflare": "Cloudflare",
    "akamaighost": "Akamai",
    "cloudfront": "Amazon CloudFront",
    "vercel": "Vercel",
    "netlify": "Netlify",
}


def redacted() -> str:
    """What stands in for a cookie value."""
    return tr("(값 생략)", "(value omitted)")


def nameless_cookie() -> str:
    """What stands in for the name of a cookie sent without one."""
    return tr("(이름 없음)", "(no name)")


class HttpExchange(BaseModel):
    """One request and the part of its response that the checks use."""

    url: str
    """Logical URL (with the host name, without the query string)."""

    address: str
    status: int
    headers: list[tuple[str, str]] = Field(default_factory=list)
    """Kept headers only. Names are lower-case, cookie values are removed."""

    def values(self, name: str) -> list[str]:
        wanted = name.lower()
        return [value for key, value in self.headers if key == wanted]

    def first(self, name: str) -> str | None:
        values = self.values(name)
        return values[0] if values else None


class HttpObservation(BaseModel):
    """Everything the HTTP probe saw."""

    host: str
    plain: HttpExchange | None = None
    plain_error: str | None = None
    plain_refused: bool = False
    """True when every address refused the connection on port 80."""

    secure: list[HttpExchange] = Field(default_factory=list)
    """HTTPS responses in order. The last one is the page the checks look at."""

    secure_error: str | None = None
    external_redirect: str | None = None
    """Set when the HTTPS chain pointed away from this host. Not followed."""

    cors: HttpExchange | None = None
    cors_error: str | None = None
    cors_origin: str = CORS_TEST_ORIGIN
    cdn: str | None = None
    requests: list[RequestRecord] = Field(default_factory=list)

    @property
    def page(self) -> HttpExchange | None:
        return self.secure[-1] if self.secure else None

    @classmethod
    def from_observation(cls, observation: Observation) -> HttpObservation:
        return cls.model_validate(observation.data)


class _RequestFailedError(Exception):
    def __init__(self, message: str, *, refused: bool = False) -> None:
        super().__init__(message)
        self.message = message
        self.refused = refused


def _causes(exc: BaseException) -> Iterator[BaseException]:
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = current.__cause__ or current.__context__


def describe_error(exc: BaseException) -> tuple[str, bool]:
    """Turn a transport error into a short reason. Second value: was it refused?"""
    chain = list(_causes(exc))
    if any(isinstance(item, ConnectionRefusedError) for item in chain):
        return tr("연결을 거부했습니다", "the connection was refused"), True
    for item in chain:
        if isinstance(item, ssl.SSLCertVerificationError):
            return tr(
                f"인증서를 검증하지 못했습니다 ({item.verify_message})",
                f"the certificate could not be verified ({item.verify_message})",
            ), False
    if isinstance(exc, httpx.ConnectTimeout):
        return tr("연결 시간이 초과되었습니다", "the connection timed out"), False
    if isinstance(exc, httpx.TimeoutException):
        return tr("응답 시간이 초과되었습니다", "the response timed out"), False
    if any(isinstance(item, ssl.SSLError) for item in chain):
        return tr("TLS 연결에 실패했습니다", "the TLS connection failed"), False
    if isinstance(exc, httpx.ConnectError):
        return tr("연결하지 못했습니다", "could not connect"), False
    return tr(
        f"요청에 실패했습니다 ({type(exc).__name__})",
        f"the request failed ({type(exc).__name__})",
    ), False


def _display_url(scheme: str, host: str, raw_path: str) -> str:
    return f"{scheme}://{host}{raw_path.split('?', 1)[0]}"


def _kept_headers(response: httpx.Response) -> list[tuple[str, str]]:
    kept: list[tuple[str, str]] = []
    for name, value in response.headers.multi_items():
        key = name.lower()
        if key not in KEPT_HEADERS:
            continue
        if key == "set-cookie":
            value = redact_cookie(value)
        elif key == "location":
            value = value.split("?", 1)[0].split("#", 1)[0]
        kept.append((key, value[:MAX_HEADER_VALUE]))
    return kept


_COOKIE_ATTRIBUTES = frozenset(
    {"secure", "httponly", "samesite", "path", "domain", "expires", "max-age", "partitioned"}
)


def redact_cookie(header: str) -> str:
    """``sid=abc123; Secure`` becomes ``sid=(값 생략); Secure``.

    Only the cookie name and the standard attributes are kept. A cookie sent without a
    name is all value, so nothing of it is kept, and anything after a comma in an attribute
    is dropped because it may be a second cookie folded into the same header line.
    """
    pair, _, rest = header.partition(";")
    name, separator, _ = pair.partition("=")
    shown = name.strip() if separator else ""
    parts = [f"{shown or nameless_cookie()}={redacted()}"]
    for attribute in rest.split(";"):
        key, has_value, value = attribute.strip().partition("=")
        lowered = key.strip().lower()
        if lowered not in _COOKIE_ATTRIBUTES:
            continue
        if not has_value:
            parts.append(key.strip().split(",", 1)[0].strip())
            continue
        # An Expires date has one comma of its own ("Wed, 21 Oct 2026 ...").
        keep = 2 if lowered == "expires" else 1
        parts.append(f"{key.strip()}={','.join(value.split(',')[:keep]).strip()}")
    return "; ".join(parts)


def detect_cdn(response: httpx.Response) -> str | None:
    for header, name in _CDN_HEADERS.items():
        if header in response.headers:
            return name
    server = response.headers.get("server", "").lower()
    for marker, name in _CDN_SERVERS.items():
        if server.startswith(marker):
            return name
    return None


def read_prefix(response: httpx.Response, limit: int) -> bytes | None:
    """At most ``limit`` bytes from the start of the body, or ``None`` when it cannot be read.

    The bytes are taken off the wire as they come. A gzip body is inflated with a cap, so
    a small response cannot unfold into a large one. Any other content coding is left
    unread.
    """
    coding = response.headers.get("content-encoding", "").strip().lower()
    if coding not in ("", "identity", "gzip", "x-gzip"):
        return None
    if response.is_stream_consumed:
        # A body that was handed over whole, not streamed. The probes always stream, so this
        # is a response built in memory; there is nothing left on the wire to take.
        try:
            return response.content[:limit]
        except httpx.ResponseNotRead:
            return None
    inflate = zlib.decompressobj(16 + zlib.MAX_WBITS) if "gzip" in coding else None
    data = b""
    try:
        for chunk in response.iter_raw():
            if inflate is not None:
                chunk = inflate.decompress(chunk, limit - len(data))
            data += chunk
            if len(data) >= limit:
                break
    except (httpx.HTTPError, zlib.error):
        return None
    return data[:limit]


@dataclass(frozen=True)
class Fetched:
    """One answered request."""

    exchange: HttpExchange
    response: httpx.Response
    body: bytes | None = None
    """The first bytes of the body, when they were asked for and could be read. They stay
    in memory for the caller to match against; nothing stores them."""


@dataclass
class _Session:
    client: httpx.Client
    target: VerifiedTarget
    budget: RequestBudget
    requests: list[RequestRecord]
    """Every connection is recorded here, answered or not."""

    last_secure_path: str = "/"
    _preferred: str | None = None
    _pinned: bool = False

    def pin(self) -> None:
        """From now on use only the address that answered last, one connection per request."""
        self._pinned = self._preferred is not None

    def get(
        self, scheme: str, raw_path: str, *, headers: dict[str, str] | None = None
    ) -> tuple[HttpExchange, httpx.Response]:
        fetched = self.fetch(scheme, raw_path, headers=headers)
        return fetched.exchange, fetched.response

    def fetch(
        self,
        scheme: str,
        raw_path: str,
        *,
        headers: dict[str, str] | None = None,
        body_limit: int = 0,
        method: str = "GET",
        error_body: bool = False,
    ) -> Fetched:
        """Send one request, a GET unless ``method`` says otherwise.

        ``body_limit`` above zero also reads that many bytes of a 2xx body. With
        ``error_body`` the start of a 4xx or 5xx body is read as well, which is how the
        exposure probe looks at an error page.
        """
        addresses = list(self.target.addresses[:MAX_ADDRESSES])
        if self._preferred in addresses:
            addresses.remove(self._preferred)
            addresses.insert(0, self._preferred)
        if self._pinned:
            addresses = addresses[:1]

        display = _display_url(scheme, self.target.host, raw_path)
        failure: _RequestFailedError | None = None
        refused = 0
        for address in addresses:
            self.budget.spend()
            try:
                response, body = self._send(
                    scheme, address, raw_path, headers or {}, body_limit, method, error_body
                )
            except httpx.HTTPError as exc:
                message, was_refused = describe_error(exc)
                refused += int(was_refused)
                failure = _RequestFailedError(message)
                self.requests.append(
                    RequestRecord(method=method, url=display, address=address, error=message)
                )
                continue
            self._preferred = address
            if scheme == "https":
                self.last_secure_path = raw_path
            self.requests.append(
                RequestRecord(
                    method=method, url=display, address=address, status=response.status_code
                )
            )
            exchange = HttpExchange(
                url=display,
                address=address,
                status=response.status_code,
                headers=_kept_headers(response),
            )
            return Fetched(exchange, response, body)

        if failure is None:  # VerifiedTarget always carries an address, so this is a bug guard
            raise _RequestFailedError(
                tr("접속할 주소가 없습니다", "there is no address to connect to")
            )
        failure.refused = refused == len(addresses)
        raise failure

    def _send(
        self,
        scheme: str,
        address: str,
        raw_path: str,
        headers: dict[str, str],
        body_limit: int,
        method: str = "GET",
        error_body: bool = False,
    ) -> tuple[httpx.Response, bytes | None]:
        # The URL carries the verified address; the host name goes in Host and SNI.
        literal = f"[{address}]" if ":" in address else address
        request = self.client.build_request(
            method,
            f"{scheme}://{literal}{raw_path}",
            headers={
                "host": self.target.host,
                "user-agent": USER_AGENT,
                "accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                **headers,
            },
            extensions={"sni_hostname": self.target.host} if scheme == "https" else {},
        )
        response = self.client.send(request, stream=True)
        # Headers are all the first-page checks need, so their body is never read. Only a
        # caller that names a limit gets the start of a successful body, and the start of
        # an error body only when it asks for that too.
        body: bytes | None = None
        status = response.status_code
        wanted = 200 <= status < 300 or (error_body and 400 <= status < 600)
        try:
            if body_limit > 0 and wanted:
                body = read_prefix(response, body_limit)
        finally:
            response.close()
        return response, body


@dataclass
class HttpProbe:
    name = "http"

    budget: RequestBudget = field(default_factory=RequestBudget)
    connect_timeout: float = 5.0
    read_timeout: float = 10.0
    transport: httpx.BaseTransport | None = None
    """Only for tests. Production code never sets it."""

    def run(self, target: VerifiedTarget) -> Observation:
        observed = HttpObservation(host=target.host)
        timeout = httpx.Timeout(self.read_timeout, connect=self.connect_timeout)
        error: str | None = None
        with httpx.Client(
            transport=self.transport,
            timeout=timeout,
            follow_redirects=False,
            # Straight to the verified address: no proxy from the environment, and the
            # same Mozilla root list as the certificate probe.
            trust_env=False,
            verify=trusted_context(),
        ) as client:
            session = _Session(
                client=client, target=target, budget=self.budget, requests=observed.requests
            )
            try:
                self._plain(session, observed)
                self._secure(session, observed)
                self._cors(session, observed)
            except RequestBudgetExceededError as exc:
                error = str(exc)
        return Observation(probe=self.name, data=observed.model_dump(mode="json"), error=error)

    def _plain(self, session: _Session, observed: HttpObservation) -> None:
        try:
            observed.plain, _ = session.get("http", "/")
        except _RequestFailedError as exc:
            observed.plain_error = exc.message
            observed.plain_refused = exc.refused

    def _secure(self, session: _Session, observed: HttpObservation) -> None:
        raw_path = "/"
        for _ in range(MAX_REDIRECTS + 1):
            try:
                exchange, response = session.get("https", raw_path)
            except _RequestFailedError as exc:
                if not observed.secure:
                    observed.secure_error = exc.message
                return
            observed.secure.append(exchange)
            observed.cdn = observed.cdn or detect_cdn(response)

            location = response.headers.get("location")
            if not (300 <= response.status_code < 400 and location):
                return
            next_path = same_host_path(session.target.host, raw_path, location)
            if next_path is None:
                observed.external_redirect = exchange.first("location")
                return
            raw_path = next_path

    def _cors(self, session: _Session, observed: HttpObservation) -> None:
        if observed.page is None:
            observed.cors_error = tr(
                "HTTPS로 접속하지 못해 확인하지 않았습니다",
                "could not connect over HTTPS, so this was not checked",
            )
            return
        try:
            observed.cors, _ = session.get(
                "https", session.last_secure_path, headers={"origin": CORS_TEST_ORIGIN}
            )
        except _RequestFailedError as exc:
            observed.cors_error = exc.message


def same_host_path(host: str, raw_path: str, location: str, *, scheme: str = "https") -> str | None:
    """Path to request next, or ``None`` when the redirect leaves ``scheme://host``."""
    try:
        resolved = httpx.URL(f"{scheme}://{host}{raw_path}").join(location)
    except httpx.InvalidURL:
        return None
    if resolved.scheme != scheme or resolved.host.rstrip(".").lower() != host:
        return None
    if resolved.port not in (None, 443 if scheme == "https" else 80):
        return None
    return resolved.raw_path.decode("ascii")

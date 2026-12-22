"""The HTTP probe, driven by an in-memory transport. No sockets are opened here."""

from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest
from conftest import PUBLIC_ADDRESS, verified_target

from webposture import USER_AGENT
from webposture.ownership.store import DomainStore
from webposture.probes import run_probe
from webposture.probes.http import (
    CORS_TEST_ORIGIN,
    MAX_REDIRECTS,
    HttpObservation,
    HttpProbe,
    nameless_cookie,
    redact_cookie,
    redacted,
    same_host_path,
)
from webposture.probes.limits import RequestBudget

Handler = Callable[[httpx.Request], httpx.Response]


class Recorder:
    """Mock transport handler that remembers every request it answered."""

    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)


def probe_with(handler: Handler) -> tuple[HttpProbe, Recorder]:
    recorder = Recorder(handler)
    budget = RequestBudget(sleep=lambda _seconds: None)
    return HttpProbe(budget=budget, transport=httpx.MockTransport(recorder)), recorder


def run(store: DomainStore, handler: Handler, **target: object) -> tuple[HttpObservation, Recorder]:
    probe, recorder = probe_with(handler)
    observation = run_probe(probe, verified_target(store, **target))  # type: ignore[arg-type]
    return HttpObservation.from_observation(observation), recorder


def simple_site(request: httpx.Request) -> httpx.Response:
    if request.url.scheme == "http":
        return httpx.Response(301, headers={"location": "https://example.com/"})
    return httpx.Response(
        200,
        headers=[
            ("strict-transport-security", "max-age=31536000"),
            ("set-cookie", "sessionid=s3cr3t-value; Secure; HttpOnly; SameSite=Lax"),
            ("set-cookie", "theme=dark"),
            ("x-request-id", "abc-123"),
            ("server", "nginx"),
        ],
        text="<html>body that is never read</html>",
    )


def test_requests_go_to_the_verified_address_with_the_host_name(store: DomainStore) -> None:
    observed, recorder = run(store, simple_site)

    assert [str(request.url) for request in recorder.requests] == [
        f"http://{PUBLIC_ADDRESS}/",
        f"https://{PUBLIC_ADDRESS}/",
        f"https://{PUBLIC_ADDRESS}/",
    ]
    for request in recorder.requests:
        assert request.method == "GET"
        assert request.headers["host"] == "example.com"
        assert request.headers["user-agent"] == USER_AGENT
    # TLS must present the host name, and the certificate is checked against it.
    assert recorder.requests[0].extensions.get("sni_hostname") is None
    assert recorder.requests[1].extensions["sni_hostname"] == "example.com"

    assert observed.plain is not None
    assert observed.plain.status == 301
    assert observed.page is not None
    assert observed.page.url == "https://example.com/"
    assert observed.page.address == PUBLIC_ADDRESS


def test_only_the_cors_request_carries_an_origin(store: DomainStore) -> None:
    observed, recorder = run(store, simple_site)
    origins = [request.headers.get("origin") for request in recorder.requests]
    assert origins == [None, None, CORS_TEST_ORIGIN]
    assert observed.cors is not None
    assert CORS_TEST_ORIGIN.endswith(".invalid")


def test_cookie_values_and_unneeded_headers_are_not_kept(store: DomainStore) -> None:
    observed, _ = run(store, simple_site)
    assert observed.page is not None
    assert observed.page.values("set-cookie") == [
        f"sessionid={redacted()}; Secure; HttpOnly; SameSite=Lax",
        f"theme={redacted()}",
    ]
    assert observed.page.first("x-request-id") is None
    assert "s3cr3t-value" not in observed.model_dump_json()


def test_same_host_redirects_are_followed(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "http":
            return httpx.Response(301, headers={"location": "https://example.com/"})
        if request.url.path == "/":
            return httpx.Response(302, headers={"location": "/ko/?session=abc"})
        return httpx.Response(200, headers={"x-content-type-options": "nosniff"})

    observed, recorder = run(store, handler)
    assert [exchange.status for exchange in observed.secure] == [302, 200]
    assert observed.page is not None
    assert observed.page.url == "https://example.com/ko/"
    assert observed.external_redirect is None
    # The query string is sent on, but it is not kept in what the report shows.
    assert recorder.requests[2].url.query == b"session=abc"
    assert observed.secure[0].first("location") == "/ko/"
    # The CORS request goes to the page that finally answered.
    assert recorder.requests[-1].url.path == "/ko/"


@pytest.mark.parametrize(
    "location",
    [
        "https://www.example.com/",
        "https://example.org/",
        "//evil.example.net/",
        "http://example.com/",
        "https://example.com:8443/",
    ],
)
def test_redirects_that_leave_the_host_are_not_followed(store: DomainStore, location: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "http":
            return httpx.Response(301, headers={"location": "https://example.com/"})
        return httpx.Response(301, headers={"location": location})

    observed, recorder = run(store, handler)
    assert len(observed.secure) == 1
    assert observed.external_redirect is not None
    assert {request.url.host for request in recorder.requests} == {PUBLIC_ADDRESS}
    assert {request.headers["host"] for request in recorder.requests} == {"example.com"}


def test_redirect_loops_stop(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": request.url.path + "a"})

    observed, recorder = run(store, handler)
    assert len(observed.secure) == MAX_REDIRECTS + 1
    # 1 plain + the chain + 1 CORS request.
    assert len(recorder.requests) == MAX_REDIRECTS + 3


def test_the_next_address_is_tried_when_one_does_not_connect(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == PUBLIC_ADDRESS:
            raise httpx.ConnectError("no route", request=request)
        return httpx.Response(200)

    observed, recorder = run(store, handler, addresses=[PUBLIC_ADDRESS, "2606:4700:4700::1111"])
    assert observed.page is not None
    assert observed.page.address == "2606:4700:4700::1111"
    assert recorder.requests[1].url.host == "2606:4700:4700::1111"
    failed = [record for record in observed.requests if record.error]
    assert [record.address for record in failed] == [PUBLIC_ADDRESS]
    # Once an address answered it is used first, so the failing one is not retried.
    assert len(recorder.requests) == 4


def test_refused_port_80_is_reported_as_refused(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "http":
            error = httpx.ConnectError("refused", request=request)
            error.__cause__ = ConnectionRefusedError(111, "Connection refused")
            raise error
        return httpx.Response(200)

    observed, _ = run(store, handler)
    assert observed.plain is None
    assert observed.plain_refused is True
    assert observed.page is not None


def test_a_timeout_is_not_reported_as_refused(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("slow", request=request)

    observed, recorder = run(store, handler)
    assert observed.plain is None and observed.plain_refused is False
    assert observed.plain_error == "연결 시간이 초과되었습니다"
    assert observed.secure == [] and observed.secure_error == "연결 시간이 초과되었습니다"
    assert observed.cors is None and observed.cors_error
    # No CORS request is sent when HTTPS never answered.
    assert len(recorder.requests) == 2


def test_the_request_budget_stops_the_probe(store: DomainStore) -> None:
    recorder = Recorder(simple_site)
    budget = RequestBudget(max_requests=2, sleep=lambda _seconds: None)
    probe = HttpProbe(budget=budget, transport=httpx.MockTransport(recorder))
    observation = run_probe(probe, verified_target(store))
    assert len(recorder.requests) == 2
    assert observation.error is not None and "2회" in observation.error


def test_cdn_is_detected_from_response_headers(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"cf-ray": "8a1b2c3d4e5f-ICN", "server": "cloudflare"})

    observed, _ = run(store, handler)
    assert observed.cdn == "Cloudflare"
    assert "8a1b2c3d4e5f" not in observed.model_dump_json()


def test_redact_cookie() -> None:
    assert redact_cookie("sid=abc; Path=/; Secure") == f"sid={redacted()}; Path=/; Secure"
    assert redact_cookie("a=b=c") == f"a={redacted()}"


def test_redact_cookie_keeps_nothing_that_could_be_a_value() -> None:
    # A cookie without a name is all value.
    assert redact_cookie("SECRET; Secure") == f"{nameless_cookie()}={redacted()}; Secure"
    # Two cookies folded into one header line: the second one's value must not survive.
    folded = redact_cookie("a=1; Path=/, b=SECRET; HttpOnly")
    assert "SECRET" not in folded
    assert folded == f"a={redacted()}; Path=/; HttpOnly"
    # The date in Expires keeps its own comma. Unknown attributes are dropped.
    assert (
        redact_cookie("a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT, b=SECRET; X-Thing=SECRET")
        == f"a={redacted()}; Expires=Wed, 21 Oct 2026 07:28:00 GMT"
    )
    assert redact_cookie("sid=1; SameSite=Lax; secure") == f"sid={redacted()}; SameSite=Lax; secure"


@pytest.mark.parametrize(
    ("location", "expected"),
    [
        ("/login", "/login"),
        ("next?x=1", "/a/next?x=1"),
        ("https://example.com/b", "/b"),
        ("https://EXAMPLE.com./b", "/b"),
        ("https://example.com:443/b", "/b"),
        ("https://sub.example.com/", None),
        ("https://example.com.evil.net/", None),
        ("https://example.com@evil.net/", None),
        ("http://example.com/", None),
        ("ftp://example.com/", None),
    ],
)
def test_same_host_path(location: str, expected: str | None) -> None:
    assert same_host_path("example.com", "/a/", location) == expected

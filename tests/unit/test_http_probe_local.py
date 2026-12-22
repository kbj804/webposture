"""The HTTP probe against real sockets: local servers on loopback, TLS included.

The probe is handed a public address by the gate, as in production. A test transport
then carries each connection to a local server instead, so the real HTTP and TLS code
paths run (SNI, certificate verification against the host name, header parsing) while
nothing leaves the machine. An address without a route fails the test.
"""

from __future__ import annotations

import ssl
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx
import pytest
import trustme
from conftest import PUBLIC_ADDRESS, verified_target

from webposture.ownership.store import DomainStore
from webposture.probes import run_probe
from webposture.probes.http import CORS_TEST_ORIGIN, HttpObservation, HttpProbe
from webposture.probes.limits import RequestBudget
from webposture.scan import evaluate_http


class Site(BaseHTTPRequestHandler):
    """Plain HTTP redirects to HTTPS. HTTPS answers with a known set of headers."""

    seen_hosts: list[str]
    is_tls: bool

    def do_GET(self) -> None:
        self.seen_hosts.append(self.headers.get("Host", ""))
        if not self.is_tls:
            self.send_response(301)
            self.send_header("Location", f"https://example.com{self.path}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"<html>hello</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Server", "nginx/1.24.0")
        self.send_header("Set-Cookie", "sessionid=top-secret; Path=/; Secure; HttpOnly")
        self.send_header("Set-Cookie", "lang=ko; Path=/; SameSite=Lax")
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


class LocalServers:
    def __init__(self, certificate_host: str) -> None:
        self.ca = trustme.CA()
        self.sni: list[str | None] = []
        self.hosts: list[str] = []
        self._servers: list[HTTPServer] = []

        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ca.issue_cert(certificate_host).configure_cert(server_context)
        server_context.sni_callback = self._record_sni
        self.http_port = self._start(None)
        self.https_port = self._start(server_context)

    def _record_sni(self, _socket: ssl.SSLObject, name: str | None, _ctx: ssl.SSLContext) -> None:
        self.sni.append(name)

    def _start(self, context: ssl.SSLContext | None) -> int:
        handler = type(
            "Handler", (Site,), {"seen_hosts": self.hosts, "is_tls": context is not None}
        )
        server = HTTPServer(("127.0.0.1", 0), handler)
        if context is not None:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self._servers.append(server)
        return int(server.server_address[1])

    def close(self) -> None:
        for server in self._servers:
            server.shutdown()
            server.server_close()

    def transport(self, routes: dict[tuple[str, int], int] | None = None) -> httpx.BaseTransport:
        client_context = ssl.create_default_context()
        self.ca.configure_trust(client_context)
        table = routes or {
            (PUBLIC_ADDRESS, 80): self.http_port,
            (PUBLIC_ADDRESS, 443): self.https_port,
        }
        return _Loopback(table, client_context)


class _Loopback(httpx.BaseTransport):
    """Carry a connection for ``(address, port)`` to ``127.0.0.1:<local port>``."""

    def __init__(self, routes: dict[tuple[str, int], int], context: ssl.SSLContext) -> None:
        self.routes = routes
        self.inner = httpx.HTTPTransport(verify=context)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        port = request.url.port or (443 if request.url.scheme == "https" else 80)
        local_port = self.routes[(request.url.host, port)]
        request.url = request.url.copy_with(host="127.0.0.1", port=local_port)
        return self.inner.handle_request(request)

    def close(self) -> None:
        self.inner.close()


@pytest.fixture
def servers() -> Iterator[LocalServers]:
    local = LocalServers("example.com")
    yield local
    local.close()


def observe(store: DomainStore, transport: httpx.BaseTransport) -> HttpObservation:
    probe = HttpProbe(budget=RequestBudget(min_interval=0), transport=transport)
    return HttpObservation.from_observation(run_probe(probe, verified_target(store)))


def test_probe_over_real_http_and_tls(store: DomainStore, servers: LocalServers) -> None:
    observed = observe(store, servers.transport())

    # The connection went to the routed address, yet TLS and HTTP used the host name.
    assert servers.sni == ["example.com", "example.com"]
    assert servers.hosts == ["example.com", "example.com", "example.com"]

    assert observed.plain is not None
    assert observed.plain.status == 301
    assert observed.plain.first("location") == "https://example.com/"
    assert observed.page is not None and observed.page.status == 200
    assert len(observed.page.values("set-cookie")) == 2
    assert "top-secret" not in observed.model_dump_json()
    assert observed.cors is not None
    assert observed.cors.first("access-control-allow-origin") == CORS_TEST_ORIGIN

    verdicts = {finding.id: finding.status.value for finding in evaluate_http(observed)}
    assert verdicts == {
        "TLS-01": "pass",
        "TLS-07": "pass",
        "HDR-01": "fail",
        "HDR-02": "pass",
        "HDR-03": "fail",
        "HDR-04": "fail",
        "HDR-05": "fail",
        "HDR-06": "fail",
        "HDR-07": "fail",
        "HDR-08": "fail",
        "CKY-01": "fail",
        "CKY-02": "pass",
        "CKY-03": "fail",
    }


def test_certificate_for_another_name_is_rejected(store: DomainStore) -> None:
    servers = LocalServers("other.example")
    try:
        observed = observe(store, servers.transport())
    finally:
        servers.close()
    assert observed.secure == []
    assert observed.secure_error is not None
    assert "인증서를 검증하지 못했습니다" in observed.secure_error
    # The plain HTTP answer is still there, so the scan can report what it saw.
    assert observed.plain is not None


def test_closed_port_80_counts_as_refused(store: DomainStore, servers: LocalServers) -> None:
    closed = HTTPServer(("127.0.0.1", 0), Site)
    closed_port = int(closed.server_address[1])
    closed.server_close()

    routes = {(PUBLIC_ADDRESS, 80): closed_port, (PUBLIC_ADDRESS, 443): servers.https_port}
    observed = observe(store, servers.transport(routes))
    assert observed.plain is None
    assert observed.plain_refused is True
    assert observed.page is not None

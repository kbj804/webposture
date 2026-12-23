"""A whole scan over real sockets: every probe, one local site, nothing mocked but routing.

The gate hands the probes a public address, as in production. ``socket.create_connection``
is replaced for the test so that a connection to that address lands on a local HTTP server
(port 80) or a local HTTPS server (port 443). Everything above the socket is the real
thing: httpx with SNI and certificate verification, the hand-built ClientHellos, the
certificate handshake, the checks, the score and the report.
"""

from __future__ import annotations

import socket
import ssl
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from conftest import PUBLIC_ADDRESS, verified_target
from tls_servers import Authority, server_context

import webposture.probes.http
from webposture.models import Status
from webposture.ownership.store import DomainStore
from webposture.probes.http import HttpProbe
from webposture.probes.limits import RequestBudget
from webposture.probes.tls_cert import TlsCertProbe
from webposture.probes.tls_hello import TlsHelloProbe
from webposture.report.render import render_json, render_markdown
from webposture.scan import ProbeSet, run_scan


class Site(BaseHTTPRequestHandler):
    is_tls = False

    def do_GET(self) -> None:
        if not self.is_tls:
            self.send_response(301)
            self.send_header("Location", f"https://example.com{self.path}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
        self.send_header("Set-Cookie", "sessionid=secret; Secure; HttpOnly; SameSite=Lax")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args: object) -> None:
        pass


class TlsSite(Site):
    is_tls = True


@pytest.fixture
def local_site(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Authority]:
    authority = Authority.create()
    plain = HTTPServer(("127.0.0.1", 0), Site)
    secure = HTTPServer(("127.0.0.1", 0), TlsSite)
    context = server_context(authority.issue(tmp_path, days_after=60))
    secure.socket = context.wrap_socket(secure.socket, server_side=True)
    for server in (plain, secure):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    routes = {80: plain.server_address[1], 443: secure.server_address[1]}

    real_create_connection = socket.create_connection

    def routed(address: tuple[str, int], *args: Any, **kwargs: Any) -> socket.socket:
        host, port = address
        if host != PUBLIC_ADDRESS:
            raise AssertionError(f"the scan tried to reach {host}, not the verified address")
        return real_create_connection(("127.0.0.1", routes[port]), *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", routed)
    monkeypatch.setattr(webposture.probes.http, "trusted_context", authority.client_context)
    yield authority
    for server in (plain, secure):
        server.shutdown()
        server.server_close()


def test_full_scan_over_loopback(store: DomainStore, local_site: Authority) -> None:
    budget = RequestBudget(min_interval=0)
    probes = ProbeSet(
        http=HttpProbe(budget=budget),
        tls_hello=TlsHelloProbe(budget=budget),
        tls_cert=TlsCertProbe(budget=budget, context_factory=local_site.client_context),
    )
    report = run_scan(verified_target(store), probes=probes)
    status = {finding.id: finding.status for finding in report.findings}

    assert len(report.findings) == 22
    assert status["TLS-09"] is Status.PASS
    for check_id in ("TLS-01", "TLS-02", "TLS-03", "TLS-04", "TLS-05", "TLS-06", "TLS-07"):
        assert status[check_id] is Status.PASS, (check_id, report.findings)
    for check_id in ("HDR-01", "HDR-02", "HDR-03", "HDR-04", "HDR-06", "HDR-07", "HDR-08"):
        assert status[check_id] is Status.PASS, check_id
    # The throwaway CA that signed the local certificate has a P-256 key: a real finding.
    assert status["TLS-08"] is Status.FAIL
    # Python's http.server announces itself as "BaseHTTP/0.6 Python/3.x": a real finding.
    assert status["HDR-05"] is Status.FAIL
    for check_id in ("CKY-01", "CKY-02", "CKY-03"):
        assert status[check_id] is Status.PASS, check_id

    # Whether this OpenSSL serves a hybrid group by default depends on its version, but
    # the probe must reach a definite verdict either way, and with it a score.
    assert status["PQC-01"] in {Status.PASS, Status.FAIL}
    assert report.pqc_score is not None
    if ssl.OPENSSL_VERSION_INFO >= (3, 5):
        assert status["PQC-01"] is Status.PASS
        assert status["PQC-02"] is Status.PASS
        assert (report.pqc_score, report.pqc_grade) == (100, "A")
    else:
        assert report.pqc_score == 50

    assert report.certificate_lifetime_days == 61
    assert {record.address for record in report.requests} == {PUBLIC_ADDRESS}
    assert budget.used == len(report.requests) <= 30
    assert "secret" not in render_json(report)
    text = render_markdown(report)
    assert "| 취약 | 2 (상 1, 하 1) |" in text
    assert "BaseHTTP/" in text
    assert f"| {len(report.requests)} | TLS `example.com:443 핸드셰이크 (인증서 검증)`" in text

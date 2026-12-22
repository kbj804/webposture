"""Builds ``docs/sample-report.md`` from a fixed, in-memory response.

The sample is what a reader sees first, so a test keeps it in step with the code.
Refresh it with ``WEBPOSTURE_UPDATE_SAMPLE=1 uv run pytest tests/unit/test_sample_report.py``.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import httpx
from conftest import PUBLIC_ADDRESS, StaticProbe, good_cert, good_hello, verified_target

from webposture.models import RequestRecord
from webposture.ownership.store import DomainStore
from webposture.probes.http import HttpProbe
from webposture.probes.limits import RequestBudget
from webposture.report.render import render_markdown
from webposture.scan import ProbeSet, run_scan

SAMPLE_PATH = Path(__file__).resolve().parents[2] / "docs" / "sample-report.md"

NOTICE = (
    "> 테스트용 모의 응답으로 생성한 예시입니다. 실제 사이트의 점검 결과가 아닙니다. "
    "`tests/unit/sample.py`로 생성합니다.\n\n"
)


def _site(request: httpx.Request) -> httpx.Response:
    if request.url.scheme == "http":
        return httpx.Response(301, headers={"location": "https://www.example.com/"})
    return httpx.Response(
        200,
        headers=[
            ("server", "nginx/1.24.0"),
            ("strict-transport-security", "max-age=86400"),
            ("x-content-type-options", "nosniff"),
            ("content-security-policy", "default-src 'self' 'unsafe-inline'"),
            ("set-cookie", "sessionid=0123456789abcdef; Path=/; Secure; HttpOnly"),
            ("set-cookie", "lang=ko; Path=/; SameSite=Lax"),
        ],
    )


def build_sample(store: DomainStore) -> str:
    """A server with tidy TLS but no hybrid key exchange, and a few header gaps."""
    host = "www.example.com"
    hello = good_hello(
        host=host,
        groups={
            "x25519": True,
            "secp256r1": True,
            "secp384r1": True,
            "X25519MLKEM768": False,
            "SecP256r1MLKEM768": False,
            "SecP384r1MLKEM1024": False,
        },
        preferred_group=None,
        rsa_key_exchange=["TLS_RSA_WITH_AES_128_GCM_SHA256"],
        requests=[
            RequestRecord(
                method="TLS",
                url=f"{host}:443 ClientHello ({label})",
                address=PUBLIC_ADDRESS,
                result=result,
            )
            for label, result in [
                ("TLS 1.3", "HelloRetryRequest (TLS 1.3, TLS_AES_256_GCM_SHA384, x25519)"),
                ("TLS 1.2", "ServerHello (TLS 1.2, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)"),
                ("TLS 1.1", "alert protocol_version"),
                ("TLS 1.0", "alert protocol_version"),
                ("약한 스위트만, TLS 1.2", "alert handshake_failure"),
                ("RSA 키 교환 스위트만", "ServerHello (TLS 1.2, TLS_RSA_WITH_AES_128_GCM_SHA256)"),
                ("그룹 x25519만", "HelloRetryRequest (TLS 1.3, TLS_AES_256_GCM_SHA384, x25519)"),
                ("그룹 X25519MLKEM768만", "alert handshake_failure"),
            ]
        ],
    )
    cert = good_cert(
        host=host,
        subject=host,
        names=[host],
        key_type="RSA",
        key_bits=2048,
        curve=None,
        signature_algorithm="sha256WithRSAEncryption",
        requests=[
            RequestRecord(
                method="TLS",
                url=f"{host}:443 핸드셰이크 (인증서 검증)",
                address=PUBLIC_ADDRESS,
                result="성공 (TLSv1.3)",
            )
        ],
    )
    probes = ProbeSet(
        http=HttpProbe(budget=RequestBudget(min_interval=0), transport=httpx.MockTransport(_site)),
        tls_hello=StaticProbe("tls_hello", hello),
        tls_cert=StaticProbe("tls_cert", cert),
    )
    report = run_scan(
        verified_target(store, host), probes=probes, now=datetime(2027, 1, 4, 1, 45, tzinfo=UTC)
    )
    return NOTICE + render_markdown(report)

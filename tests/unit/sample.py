"""Builds ``docs/sample-report.md`` from a fixed, in-memory response.

The sample is what a reader sees first, so a test keeps it in step with the code.
Refresh it with ``NAECHECK_UPDATE_SAMPLE=1 uv run pytest tests/unit/test_sample_report.py``.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import httpx
from conftest import verified_target

from naecheck.ownership.store import DomainStore
from naecheck.probes.http import HttpProbe
from naecheck.probes.limits import RequestBudget
from naecheck.report.render import render_markdown
from naecheck.scan import run_scan

SAMPLE_PATH = Path(__file__).resolve().parents[2] / "docs" / "sample-report.md"

NOTICE = (
    "> 테스트용 가짜 응답으로 만든 예시예요. 실제 사이트를 점검한 결과가 아니에요. "
    "`tests/unit/sample.py`가 만들어요.\n\n"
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
    probe = HttpProbe(budget=RequestBudget(min_interval=0), transport=httpx.MockTransport(_site))
    report = run_scan(
        verified_target(store, "www.example.com"),
        http_probe=probe,
        now=datetime(2027, 1, 4, 1, 45, tzinfo=UTC),
    )
    return NOTICE + render_markdown(report)

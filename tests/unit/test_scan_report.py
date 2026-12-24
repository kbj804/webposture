"""Scan orchestration, the Markdown and JSON reports, and the ``scan`` command."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import NOW, StaticProbe, good_cert, good_dns, good_hello, verified_target
from typer.testing import CliRunner

import webposture.cli
import webposture.scan
from webposture import USER_AGENT, __version__
from webposture.audit import audit_path
from webposture.checks import load_checks
from webposture.cli import app
from webposture.exit_codes import ExitCode
from webposture.models import SCHEMA_VERSION, Report, Status
from webposture.ownership.guard import VerifiedTarget
from webposture.ownership.store import DomainStore
from webposture.probes.http import HttpProbe
from webposture.probes.limits import RequestBudget
from webposture.probes.tls_cert import CertObservation
from webposture.probes.tls_hello import TlsHelloObservation
from webposture.report.render import cell, render_json, render_markdown, report_time
from webposture.scan import ProbeSet, ScanFailedError, run_scan

runner = CliRunner()


def weak_site(request: httpx.Request) -> httpx.Response:
    """Serves over plain HTTP, leaks its version and sets a loose session cookie."""
    if request.url.scheme == "http":
        return httpx.Response(200)
    return httpx.Response(
        200,
        headers=[
            ("server", "nginx/1.18.0"),
            ("x-content-type-options", "nosniff"),
            ("set-cookie", "sessionid=never-shown-anywhere; Path=/"),
        ],
    )


def good_site(request: httpx.Request) -> httpx.Response:
    if request.url.scheme == "http":
        return httpx.Response(301, headers={"location": "https://example.com/"})
    return httpx.Response(
        200,
        headers=[
            ("strict-transport-security", "max-age=31536000"),
            ("content-security-policy", "default-src 'self'; frame-ancestors 'none'"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
            ("permissions-policy", "camera=(), microphone=(), geolocation=()"),
            ("cross-origin-opener-policy", "same-origin"),
            ("set-cookie", "sessionid=x; Secure; HttpOnly; SameSite=Lax"),
        ],
    )


def unreachable(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectTimeout("slow", request=request)


def probe(handler: Any) -> HttpProbe:
    return HttpProbe(
        budget=RequestBudget(sleep=lambda _s: None), transport=httpx.MockTransport(handler)
    )


def probe_set(
    handler: Any,
    hello: TlsHelloObservation | None = None,
    cert: CertObservation | None = None,
) -> ProbeSet:
    """A real HTTP probe on an in-memory transport, and prepared TLS observations."""
    return ProbeSet(
        http=probe(handler),
        tls_hello=StaticProbe("tls_hello", hello or good_hello()),
        tls_cert=StaticProbe("tls_cert", cert or good_cert()),
        dns=StaticProbe("dns", good_dns()),
    )


NO_TLS = good_hello(
    error="연결 시간이 초과되었습니다",
    versions={},
    weak_suites=None,
    rsa_key_exchange=None,
    groups={},
    preferred_group=None,
    requests=[],
)
NO_CERT = good_cert(address=None, verified=None, key_type=None, error="연결 시간이 초과되었습니다")
NO_HYBRID = good_hello(
    groups={
        "x25519": True,
        "secp256r1": True,
        "secp384r1": False,
        "X25519MLKEM768": False,
        "SecP256r1MLKEM768": False,
        "SecP384r1MLKEM1024": False,
    },
    preferred_group=None,
)


def scan(
    store: DomainStore,
    handler: Any,
    host: str = "example.com",
    *,
    hello: TlsHelloObservation | None = None,
    cert: CertObservation | None = None,
) -> Report:
    scanned_at = datetime(2027, 1, 4, 1, 45, tzinfo=UTC)
    probes = probe_set(handler, hello, cert)
    return run_scan(verified_target(store, host), probes=probes, now=scanned_at)


# --- run_scan -------------------------------------------------------------------------


def test_scan_names_each_probe_before_it_starts(store: DomainStore) -> None:
    started: list[str] = []
    run_scan(verified_target(store), probes=probe_set(good_site), on_probe=started.append)
    assert started == ["http", "tls_hello", "tls_cert", "dns"]


def test_scan_builds_a_report(store: DomainStore) -> None:
    report = scan(store, weak_site)
    assert report.schema_version == SCHEMA_VERSION
    assert report.tool_version == __version__
    assert (report.host, report.domain) == ("example.com", "example.com")
    assert report.ownership_checked_at == NOW
    assert [finding.id for finding in report.findings] == list(load_checks())[:25]
    assert len(report.findings) == 25
    # The exposure checks were not asked for, and the report says so.
    assert [item.id for item in report.skipped] == list(load_checks())[25:]
    assert len(report.skipped) == 14
    assert (report.pqc_score, report.pqc_grade) == (100, "A")
    assert report.pqc_breakdown["hybrid_supported"] == 40
    assert report.tls_groups["X25519MLKEM768"] is True
    assert [record.method for record in report.requests] == ["GET", "GET", "GET", "TLS"]


def test_scan_fails_when_nothing_answers(store: DomainStore) -> None:
    with pytest.raises(ScanFailedError, match=r"example\.com") as failure:
        scan(store, unreachable, hello=NO_TLS, cert=NO_CERT)
    assert "프록시" in str(failure.value)


def test_scan_reports_tls_alone_when_http_does_not_answer(store: DomainStore) -> None:
    report = scan(store, unreachable)
    by_id = {finding.id: finding.status for finding in report.findings}
    assert by_id["TLS-02"] is Status.PASS and by_id["PQC-01"] is Status.PASS
    assert by_id["TLS-01"] is Status.UNKNOWN and by_id["HDR-01"] is Status.UNKNOWN
    assert report.pqc_score == 100


def test_no_score_and_a_note_when_tls_is_unknown(store: DomainStore) -> None:
    report = scan(store, weak_site, hello=NO_TLS, cert=NO_CERT)
    assert report.pqc_score is None and report.pqc_grade is None
    assert any("점수를 계산하지 않았습니다" in note for note in report.notes)
    text = render_markdown(report)
    assert "- 양자내성 준비도: 계산하지 못했습니다" in text
    assert "점수를 계산하지 않았습니다." in text
    assert "지원하는 하이브리드 그룹: 확인하지 못했습니다" in text


def test_scan_notes_a_failed_control(store: DomainStore) -> None:
    report = scan(store, weak_site, hello=good_hello(control_failed=True))
    assert any("접속 제한" in note for note in report.notes)


def test_scan_only_takes_a_verified_target() -> None:
    with pytest.raises(TypeError):
        run_scan("example.com", probes=probe_set(good_site))  # type: ignore[arg-type]


def test_scan_notes_a_redirect_to_another_host_and_a_cdn(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            301, headers={"location": "https://www.example.com/", "cf-ray": "1-ICN"}
        )

    report = scan(store, handler)
    assert any("www.example.com" in note for note in report.notes)
    assert any("Cloudflare" in note for note in report.notes)
    assert report.cdn == "Cloudflare"


def test_report_says_where_to_fix_tls_when_a_cdn_is_in_front(store: DomainStore) -> None:
    """Seen on the first real scan: the site sat behind a CDN, and the nginx examples
    for TLS findings would have sent its owner to the wrong place."""

    def behind_cdn(request: httpx.Request) -> httpx.Response:
        response = weak_site(request)
        response.headers["cf-ray"] = "1-ICN"
        return response

    text = render_markdown(scan(store, behind_cdn))
    assert "응답이 CDN(Cloudflare)을 거쳐 전달됩니다." in text
    assert "CDN 설정에서 조치해야 합니다" in text
    # Without a CDN the paragraph is not there.
    assert "CDN의 설정 화면" not in render_markdown(scan(store, weak_site))


def test_report_lists_every_group_that_was_asked_about(store: DomainStore) -> None:
    hello = good_hello()
    hello.groups.update({"MLKEM768": True, "X25519Kyber768Draft00": True, "MLKEM1024": None})
    report = scan(store, good_site, hello=hello)
    text = render_markdown(report)
    table = text.split("### 키 교환 그룹")[1].split("### 전환 일정")[0]
    assert "| `X25519MLKEM768` | 4588 | 하이브리드, RFC 10024 (IANA 권장) | 지원 |" in table
    assert "| `SecP256r1MLKEM768` | 4587 | 하이브리드, RFC 10024 | 미지원 |" in table
    assert "| `MLKEM768` | 513 | ML-KEM 단독, IETF 초안 | 지원 |" in table
    assert "| `MLKEM1024` | 514 | ML-KEM 단독, IETF 초안 | 확인 불가 |" in table
    assert "| `curveSM2MLKEM768` | 4590 | 하이브리드, 개인 초안 | 미지원 |" in table
    assert "| `X25519Kyber768Draft00` | 25497 | 폐기된 초안 | 지원 |" in table
    assert "| `x25519` | 29 | 기존 방식 | 지원 |" in table
    assert len([line for line in table.splitlines() if line.startswith("| `")]) == 15

    # Extra groups are reported and explained, and they move neither verdict nor score.
    status = {finding.id: finding for finding in report.findings}
    assert status["PQC-01"].status is Status.PASS
    assert "ML-KEM 그룹(MLKEM768)도 허용합니다" in status["PQC-01"].summary
    assert "폐기된 초안 그룹(X25519Kyber768Draft00)을 아직 허용합니다" in status["PQC-01"].summary
    assert report.pqc_score == 100
    assert any("폐기된 초안 키 교환 그룹(X25519Kyber768Draft00)" in n for n in report.notes)
    assert not any("폐기된 초안" in note for note in scan(store, good_site).notes)


def test_ml_kem_alone_is_not_hybrid_support(store: DomainStore) -> None:
    """Browsers offer the RFC 10024 hybrids, so ML-KEM on its own does not pass PQC-01."""
    hello = good_hello(
        groups={
            "x25519": True,
            "secp256r1": False,
            "secp384r1": False,
            "X25519MLKEM768": False,
            "SecP256r1MLKEM768": False,
            "SecP384r1MLKEM1024": False,
            "MLKEM768": True,
        },
        preferred_group=None,
    )
    report = scan(store, good_site, hello=hello)
    finding = next(f for f in report.findings if f.id == "PQC-01")
    assert finding.status is Status.FAIL
    assert "하이브리드 그룹을 하나도 지원하지 않습니다" in finding.summary
    assert "ML-KEM 그룹(MLKEM768)도 허용합니다" in finding.summary
    assert report.pqc_breakdown["hybrid_supported"] == 0


def test_groups_are_unknown_when_only_the_handshake_saw_tls13(store: DomainStore) -> None:
    """The hello test missed TLS 1.3, so it never asked about groups. The table must not
    print a "no" that PQC-01 itself does not claim."""
    hello = good_hello(
        versions={"TLS 1.3": False, "TLS 1.2": True, "TLS 1.1": False, "TLS 1.0": False},
        retry_works=False,
        groups=dict.fromkeys(["X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768"], False),
        preferred_group=None,
    )
    report = scan(store, good_site, hello=hello, cert=good_cert(negotiated_version="TLSv1.3"))
    finding = next(f for f in report.findings if f.id == "PQC-01")
    assert finding.status is Status.UNKNOWN
    assert set(report.tls_groups.values()) == {None}
    assert finding.observed["groups"] == report.tls_groups
    table = render_markdown(report).split("### 키 교환 그룹")[1].split("### 전환 일정")[0]
    assert "미지원" not in table and "| `X25519MLKEM768` | 4588 |" in table


def test_scan_notes_headers_that_browsers_no_longer_use(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        response = good_site(request)
        if request.url.scheme == "https":
            response.headers["x-xss-protection"] = "1; mode=block"
            response.headers["expect-ct"] = "max-age=86400"
        return response

    report = scan(store, handler)
    note = next(note for note in report.notes if "대체된 응답 헤더" in note)
    assert "X-XSS-Protection, Expect-CT." in note
    assert "X-XSS-Protection의 역할은 Content-Security-Policy가 대신합니다." in note
    assert "Expect-CT는 삭제해도 됩니다." in note
    assert "Feature-Policy" not in note
    # A note, not a verdict.
    assert {finding.status for finding in report.findings} == {Status.PASS}
    assert not any("대체된 응답 헤더" in note for note in scan(store, good_site).notes)


# --- Markdown -------------------------------------------------------------------------


def test_markdown_report_for_a_weak_site(store: DomainStore) -> None:
    text = render_markdown(scan(store, weak_site))

    assert text.startswith("# example.com 보안 점검 결과\n")
    assert "- 점검 일시: 2027-01-04 10:45 (KST)" in text
    assert "- 소유 인증: DNS TXT 확인됨 (2027-01-04 10:30 KST)" in text
    assert "| 취약 | 11 (상 1, 중 5, 하 5) |" in text
    assert "| 양호 | 14 |" in text
    assert "| 미점검 | 14 |" in text
    assert "| TLS-09 | TLS 활성화 | 양호 | 상 |" in text
    assert "| EXP-04 | 관리자 페이지 노출 | 요청한 경우에만 실행하는 점검입니다." in text
    assert "- 양자내성 준비도: 100점 (A 등급)" in text
    assert "**100점, A 등급**입니다." in text
    assert "| 하이브리드 키 교환 지원 (PQC-01) | 40 | 40 |" in text
    assert "| 합계 | 100 | 100 |" in text
    assert "- 지원하는 하이브리드 그룹: X25519MLKEM768" in text
    assert "- 지원하는 기존 그룹: x25519, secp256r1" in text
    assert "서버가 선택한 그룹: `X25519MLKEM768`" in text
    assert "- 인증서 서명 알고리즘: `ecdsa-with-SHA256`" in text
    assert "- 인증서 유효기간: 90일" in text
    assert "### 전환 일정" in text and "| NIST IR 8547 최종본 | 2026-10 |" in text
    assert "| PQC-01 | 하이브리드 키 교환 | 양호 | 상 |" in text
    assert (
        "| TLS-05 | 인증서 유효성 | 양호 | 상 | 체인과 호스트 이름이 맞습니다. 만료일 2027-03-25"
        in text
    )
    # The most severe failure leads the list of things to fix.
    first_fix = text.split("### 우선 조치 항목")[1].split("## 항목별 결과")[0]
    assert first_fix.strip().startswith("1. [TLS-01] HTTPS 강제 (중요도 상)")
    assert first_fix.count("\n1. ") + first_fix.count("\n2. ") + first_fix.count("\n3. ") == 3
    assert "4. [" not in first_fix
    assert "| HDR-05 | 서버 정보 노출 | 취약 | 하 |" in text
    assert "`server: nginx/1.18.0`" in text
    assert "| TLS-07 | HSTS | 취약 | 중 |" in text and "SN (관련)" in text
    assert (
        "| 4 | TLS `example.com:443 ClientHello (TLS 1.3)` | `93.184.216.34` "
        "| HelloRetryRequest (TLS 1.3, TLS_AES_256_GCM_SHA384, X25519MLKEM768) |"
    ) in text
    assert "### [TLS-01] HTTPS 강제" in text
    assert "return 301 https://$host$request_uri;" in text
    # Each fix shows the three servers in the same order, each in its own code block.
    redirect_fix = text.split("### [TLS-01] HTTPS 강제")[1].split("\n### ")[0]
    assert redirect_fix.index("```nginx") < redirect_fix.index("```apache")
    assert redirect_fix.index("```apache") < redirect_fix.index("```caddyfile")
    assert "Redirect permanent / https://example.com/" in redirect_fix
    assert text.count("```") % 2 == 0
    assert "| 확인 |" in text and "| 원문 |" in text and "| 보도 |" in text
    assert f"User-Agent `{USER_AGENT}`" in text
    assert "| 1 | GET `http://example.com/` | `93.184.216.34` | 200 |" in text
    assert "SN 데이터 평문 전송" in text and "2.10.3 공개서버 보안" in text
    assert "인증 심사를 대체하지 않" in text
    assert "never-shown-anywhere" not in text
    assert "\n\n\n" not in text


def test_markdown_report_for_a_good_site(store: DomainStore) -> None:
    report = scan(store, good_site)
    assert {finding.status for finding in report.findings} == {Status.PASS}
    text = render_markdown(report)
    assert "| 취약 | 0 |" in text
    assert "취약으로 판정한 항목이 없습니다." in text
    assert "취약으로 판정한 항목이 없어 조치할 항목이 없습니다." in text
    assert "```nginx" not in text and "```apache" not in text


def test_markdown_shows_the_verified_domain_for_a_subdomain(store: DomainStore) -> None:
    text = render_markdown(scan(store, good_site, host="www.example.com"))
    assert "- 점검 대상: `www.example.com` (인증한 도메인 `example.com`)" in text


def test_hostile_header_values_cannot_break_the_report(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers=[
                ("server", "x/1.0 | injected | cell `code` <img src=x onerror=alert(1)>"),
                ("set-cookie", "a|b`c=1"),
                ("referrer-policy", "bogus](http://evil.example) | x"),
            ],
        )

    text = render_markdown(scan(store, handler))
    table = text.split("## 항목별 결과")[1].split("## 양자내성 준비도")[0]
    rows = [line for line in table.splitlines() if line.startswith("| ") and "-0" in line[:9]]
    rows = [row for row in rows if not row.startswith(("| EXP-", "| DNS-04"))]
    assert len(rows) == 25
    for row in rows:
        # Seven columns: every pipe that came from the server must be escaped.
        assert row.replace("\\|", "").count("|") == 8, row
    # Markup from the server only ever appears inside a code span.
    for line in text.splitlines():
        if "<img" in line or "evil.example" in line:
            before = line[: max(line.find("<img"), line.find("evil.example"))]
            assert before.count("`") % 2 == 1, line


def test_cell_and_kst_helpers() -> None:
    assert cell("a|b\nc   d") == "a\\|b c d"
    assert report_time(datetime(2026, 12, 31, 15, 30, tzinfo=UTC)) == "2027-01-01 00:30"


# --- JSON -----------------------------------------------------------------------------


def test_json_report_round_trips(store: DomainStore) -> None:
    report = scan(store, weak_site)
    data = json.loads(render_json(report))
    assert data["schema_version"] == SCHEMA_VERSION
    banner = next(item for item in data["findings"] if item["id"] == "HDR-05")
    assert banner["status"] == "fail"
    assert banner["severity"] == "low"
    assert banner["kisa_web"] == ["WEB-16", "IL"]
    assert banner["isms_p"] == ["2.10.3"]
    assert banner["remediation"] == "server_banner"
    assert banner["observed"] == {"server": ["nginx/1.18.0"]}
    assert Report.model_validate(data) == report
    assert "never-shown-anywhere" not in render_json(report)


# --- CLI ------------------------------------------------------------------------------


@pytest.fixture
def verified_cli(
    store: DomainStore, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> list[httpx.Request]:
    """Make ``webposture scan example.com`` run against ``weak_site`` with in-memory DNS."""
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return weak_site(request)

    def fake_require_verified(host: str, *, store: DomainStore) -> VerifiedTarget:
        return verified_target(store, host)

    monkeypatch.setattr(webposture.cli, "require_verified", fake_require_verified)
    monkeypatch.setattr(webposture.scan, "default_probes", lambda: probe_set(handler))
    monkeypatch.chdir(tmp_path)
    return sent


def test_cli_scan_writes_report_md(verified_cli: list[httpx.Request], tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", "example.com"])
    assert result.exit_code == ExitCode.OK, result.output
    assert "example.com 점검을 마쳤습니다. 취약 11개 (상 1, 중 5, 하 5), 양호 14개" in result.output
    assert "양자내성 준비도: 100점 (A 등급)." in result.output
    assert "리포트: report.md" in result.output
    text = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert text.startswith("# example.com 보안 점검 결과")
    assert len(verified_cli) == 3


def test_cli_scan_json_to_stdout(verified_cli: list[httpx.Request], tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", "example.com", "--format", "json", "-o", "-"])
    assert result.exit_code == ExitCode.OK
    data = json.loads(result.stdout)
    assert data["host"] == "example.com"
    assert len(data["findings"]) == 25
    assert data["pqc_score"] == 100
    assert not (tmp_path / "report.json").exists()


def test_cli_scan_json_default_file_and_custom_path(
    verified_cli: list[httpx.Request], tmp_path: Path
) -> None:
    assert runner.invoke(app, ["scan", "example.com", "--format", "json"]).exit_code == 0
    assert json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))["findings"]
    assert runner.invoke(app, ["scan", "example.com", "--output", "out.md"]).exit_code == 0
    assert (tmp_path / "out.md").exists()


def test_cli_scan_writes_the_audit_log(verified_cli: list[httpx.Request]) -> None:
    runner.invoke(app, ["scan", "example.com"])
    lines = [json.loads(line) for line in audit_path().read_text(encoding="utf-8").splitlines()]
    assert [line["event"] for line in lines] == ["scan", "scan_done"]
    assert lines[0]["host"] == "example.com"
    assert lines[0]["addresses"] == ["93.184.216.34"]
    assert lines[1]["requests"] == 4
    assert audit_path().stat().st_mode & 0o077 == 0


def test_cli_scan_does_not_run_when_the_audit_log_cannot_be_written(
    verified_cli: list[httpx.Request],
) -> None:
    audit_path().mkdir(parents=True)  # a directory where the log file should be
    result = runner.invoke(app, ["scan", "example.com"])
    assert result.exit_code == ExitCode.SCAN_FAILED
    assert "점검하지 않았습니다" in result.output
    assert verified_cli == []


def run_cli_with(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    hello: TlsHelloObservation,
    cert: CertObservation | None,
    *args: str,
) -> Any:
    monkeypatch.setattr(
        webposture.cli, "require_verified", lambda host, *, store: verified_target(store, host)
    )
    monkeypatch.setattr(
        webposture.scan, "default_probes", lambda: probe_set(good_site, hello, cert)
    )
    monkeypatch.chdir(tmp_path)
    return runner.invoke(app, ["scan", "example.com", *args])


def test_cli_fail_under_passes_when_the_grade_is_high_enough(
    home: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    result = run_cli_with(monkeypatch, tmp_path, good_hello(), None, "--fail-under", "A")
    assert result.exit_code == ExitCode.OK, result.output


def test_cli_fail_under_fails_below_the_threshold_but_still_writes_the_report(
    home: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    result = run_cli_with(monkeypatch, tmp_path, NO_HYBRID, None, "--fail-under", "b")
    assert result.exit_code == ExitCode.BELOW_THRESHOLD
    assert "C 등급(50점)" in result.output
    assert (tmp_path / "report.md").exists()
    # The same server passes a threshold of C.
    assert run_cli_with(monkeypatch, tmp_path, NO_HYBRID, None, "--fail-under", "C").exit_code == 0


def test_cli_fail_under_cannot_pass_without_a_score(
    home: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    result = run_cli_with(monkeypatch, tmp_path, NO_TLS, NO_CERT, "--fail-under", "D")
    assert result.exit_code == ExitCode.SCAN_FAILED
    assert "판단할 수 없습니다" in result.output
    # Without the option the same scan is an ordinary, finished scan.
    assert run_cli_with(monkeypatch, tmp_path, NO_TLS, NO_CERT).exit_code == ExitCode.OK


def test_cli_scan_reports_an_unreachable_host(
    store: DomainStore, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        webposture.cli, "require_verified", lambda host, *, store: verified_target(store, host)
    )
    monkeypatch.setattr(
        webposture.scan, "default_probes", lambda: probe_set(unreachable, NO_TLS, NO_CERT)
    )
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["scan", "example.com"])
    assert result.exit_code == ExitCode.SCAN_FAILED
    assert "접속하지 못했습니다" in result.output
    assert not (tmp_path / "report.md").exists()


def test_cli_scan_of_an_unverified_domain_sends_nothing(
    home: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def explode() -> ProbeSet:
        raise AssertionError("an unverified domain must never reach a probe")

    monkeypatch.setattr(webposture.scan, "default_probes", explode)
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["scan", "example.com"])
    assert result.exit_code == ExitCode.NOT_VERIFIED
    assert not audit_path().exists()
    assert list(tmp_path.iterdir()) == [] or not (tmp_path / "report.md").exists()


def test_explain_shows_the_remediation() -> None:
    result = runner.invoke(app, ["explain", "TLS-07"])
    assert result.exit_code == 0
    assert "조치 방법:" in result.output
    assert "add_header Strict-Transport-Security" in result.output
    assert "Apache 예시:" in result.output
    assert "Header always set Strict-Transport-Security" in result.output
    assert "Caddy 예시:" in result.output
    assert "KISA 항목(관련): SN" in result.output


def test_explain_for_an_application_fix_has_no_server_example() -> None:
    result = runner.invoke(app, ["explain", "CKY-01"])
    assert result.exit_code == 0
    assert "조치 방법:" in result.output
    assert "예시:" not in result.output


def test_the_skill_s_flow_from_json_to_a_fix(verified_cli: list[httpx.Request]) -> None:
    """Walk the steps ``skills/webposture/SKILL.md`` tells an agent to take after verification."""
    scanned = runner.invoke(app, ["scan", "example.com", "--format", "json", "-o", "-"])
    assert scanned.exit_code == ExitCode.OK
    data = json.loads(scanned.stdout)
    assert data["pqc_score"] is not None and data["pqc_grade"] in {"A", "B", "C", "D"}

    order = {"high": 0, "medium": 1, "low": 2}
    failed = [finding for finding in data["findings"] if finding["status"] == "fail"]
    failed.sort(key=lambda finding: order[finding["severity"]])
    assert len(failed) >= 3
    for finding in failed[:3]:
        assert finding["summary"]
        explained = runner.invoke(app, ["explain", finding["id"]])
        assert explained.exit_code == ExitCode.OK
        assert "조치 방법:" in explained.output


def test_json_report_escapes_characters_a_terminal_would_act_on() -> None:
    from webposture.checks import MAX_OBSERVED, make_finding
    from webposture.models import Status
    from webposture.report.render import _escape_unprintable

    raw = "nginx\x9b2J\x7f\u202e" + "A" * 9000
    finding = make_finding("HDR-05", Status.FAIL, "요약", {"server": raw, "list": [raw]})
    assert len(finding.observed["server"]) == MAX_OBSERVED
    assert len(finding.observed["list"][0]) == MAX_OBSERVED

    text = _escape_unprintable(finding.model_dump_json())
    assert "\x9b" not in text and "\x7f" not in text and "\u202e" not in text
    # Still the same string once parsed.
    assert json.loads(text)["observed"]["server"] == finding.observed["server"]

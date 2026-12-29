from pathlib import Path

import pytest
from conftest import NOW
from typer.testing import CliRunner

from webposture import __version__
from webposture.cli import app, run
from webposture.exit_codes import ExitCode
from webposture.ownership.store import DomainStore
from webposture.ownership.token import record_value

runner = CliRunner()


def test_help_lists_every_command() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("verify", "scan", "demo", "domains", "explain", "mcp"):
        assert command in result.output


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_verify_start_prints_the_txt_record(home: Path) -> None:
    result = runner.invoke(app, ["verify", "start", "www.example.co.kr"])
    assert result.exit_code == 0
    record = DomainStore().get("example.co.kr")
    assert record is not None
    assert "_webposture.example.co.kr" in result.output
    assert record_value(record.token) in result.output


def test_verify_start_rejects_a_public_suffix(home: Path) -> None:
    result = runner.invoke(app, ["verify", "start", "co.kr"])
    assert result.exit_code == ExitCode.NOT_VERIFIED
    assert DomainStore().all() == []


def test_verify_check_needs_start_first(home: Path) -> None:
    result = runner.invoke(app, ["verify", "check", "example.com"])
    assert result.exit_code == ExitCode.NOT_VERIFIED


def test_scan_refuses_an_unverified_domain(home: Path) -> None:
    result = runner.invoke(app, ["scan", "example.com"])
    assert result.exit_code == ExitCode.NOT_VERIFIED
    assert "소유 인증" in result.output


def test_scan_refuses_a_domain_whose_verification_only_started(home: Path) -> None:
    DomainStore().start("example.com", NOW)
    result = runner.invoke(app, ["scan", "example.com", "--format", "json", "--fail-under", "b"])
    assert result.exit_code == ExitCode.NOT_VERIFIED


def test_scan_has_no_way_to_skip_verification() -> None:
    result = runner.invoke(app, ["scan", "--help"])
    assert result.exit_code == 0
    for flag in ("--skip", "--force", "--no-verify", "--insecure", "--resolver"):
        assert flag not in result.output


def test_domains_lists_state(home: Path) -> None:
    assert "등록된 도메인이 없습니다" in runner.invoke(app, ["domains"]).output
    store = DomainStore()
    store.start("pending.example", NOW)
    store.start("done.example", NOW)
    store.mark_verified("done.example", NOW)

    result = runner.invoke(app, ["domains"])
    assert result.exit_code == 0
    assert "pending.example" in result.output
    assert "인증 대기" in result.output
    assert "인증됨" in result.output


def test_explain_known_check() -> None:
    result = runner.invoke(app, ["explain", "pqc-01"])
    assert result.exit_code == 0
    assert "[PQC-01] 하이브리드 키 교환" in result.output
    assert "2.7.1" in result.output


def test_explain_unknown_check() -> None:
    result = runner.invoke(app, ["explain", "NOPE-1"])
    assert result.exit_code == ExitCode.NOT_VERIFIED
    assert "TLS-01" in result.output


@pytest.mark.parametrize("argv", [["verify"], []])
def test_bare_groups_show_help(argv: list[str]) -> None:
    result = runner.invoke(app, argv)
    assert "Usage" in result.output


def _run(monkeypatch: pytest.MonkeyPatch, *args: str) -> int:
    monkeypatch.setattr("sys.argv", ["webposture", *args])
    with pytest.raises(SystemExit) as stopped:
        run()
    return int(stopped.value.code or 0)


@pytest.mark.parametrize(
    "content", ["{not json", "[]", '{"domains": {"example.com": {"token": 1}}}', "{}"]
)
def test_broken_store_is_a_failed_run_not_a_traceback(
    monkeypatch: pytest.MonkeyPatch,
    home: Path,
    capsys: pytest.CaptureFixture[str],
    content: str,
) -> None:
    home.mkdir(parents=True, exist_ok=True)
    (home / "domains.json").write_text(content)

    assert _run(monkeypatch, "domains") == ExitCode.SCAN_FAILED
    assert _run(monkeypatch, "scan", "example.com") == ExitCode.SCAN_FAILED
    captured = capsys.readouterr()
    assert "인증 기록 파일" in captured.err
    assert "Traceback" not in captured.err


def test_unexpected_error_exits_with_scan_failed(
    monkeypatch: pytest.MonkeyPatch, home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exit code 1 means "below --fail-under", so a crash must not produce it."""

    def boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr("webposture.cli.require_verified", boom)
    assert _run(monkeypatch, "scan", "example.com") == ExitCode.SCAN_FAILED
    assert "예상하지 못한 오류" in capsys.readouterr().err


def test_version_through_the_entry_point(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run(monkeypatch, "--version") == ExitCode.OK


def test_demo_shows_the_example_report_with_no_domain() -> None:
    result = runner.invoke(app, ["--lang", "en", "demo"])
    assert result.exit_code == ExitCode.OK
    assert "an example built from mock responses" in result.output
    assert "www.example.com" in result.output
    assert "Post-quantum readiness" in result.output


def test_demo_in_korean() -> None:
    result = runner.invoke(app, ["--lang", "ko", "demo"])
    assert result.exit_code == ExitCode.OK
    assert "모의 응답으로 만든 예시" in result.output
    assert "보안 점검 결과" in result.output


def test_demo_json_is_a_loadable_result() -> None:
    import json

    result = runner.invoke(app, ["--lang", "en", "demo", "--format", "json"])
    assert result.exit_code == ExitCode.OK
    data = json.loads(result.output)
    assert data["host"] == "www.example.com"
    assert data["language"] == "en"
    assert data["findings"]
    # The JSON is a plain result, with no example notice mixed in.
    assert "mock responses" not in result.output

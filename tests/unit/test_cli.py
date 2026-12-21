from pathlib import Path

import pytest
from conftest import NOW
from typer.testing import CliRunner

from naecheck import __version__
from naecheck.cli import app
from naecheck.exit_codes import ExitCode
from naecheck.ownership.store import DomainStore

runner = CliRunner()


def test_help_lists_every_command() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("verify", "scan", "domains", "explain"):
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
    assert "_naecheck.example.co.kr" in result.output
    assert f"naecheck-verify={record.token}" in result.output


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
    assert "아직 도메인이 없어요" in runner.invoke(app, ["domains"]).output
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

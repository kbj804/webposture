"""The Claude skill must describe the CLI and the JSON report as they really are."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import typer
import yaml
from typer.testing import CliRunner

from webposture.cli import app
from webposture.exit_codes import ExitCode
from webposture.models import Finding, Report, Severity, Status

SKILL = Path(__file__).parents[2] / "skills" / "webposture" / "SKILL.md"
runner = CliRunner()


def _parts() -> tuple[dict[str, str], str]:
    text = SKILL.read_text("utf-8")
    assert text.startswith("---\n")
    _, front, body = text.split("---\n", 2)
    return yaml.safe_load(front), body


def test_frontmatter_follows_the_skill_format() -> None:
    front, body = _parts()
    assert front["name"] == SKILL.parent.name == "webposture"
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", front["name"])
    assert 0 < len(front["description"]) <= 1024
    assert front["license"] == "Apache-2.0"
    assert len(front["compatibility"]) <= 500
    assert body.strip()
    assert "초안이다" not in body


def _commands(body: str) -> set[tuple[str, ...]]:
    found = set()
    for words in re.findall(r"`webposture ([^`]+)`", body):
        parts = words.split()
        if parts[0].startswith("-"):
            continue
        found.add(("verify", parts[1]) if parts[0] == "verify" else (parts[0],))
    return found


def test_every_command_in_the_skill_exists() -> None:
    _, body = _parts()
    commands = _commands(body)
    assert {("domains",), ("verify", "start"), ("verify", "check"), ("scan",), ("explain",)} <= (
        commands
    )
    for command in commands:
        result = runner.invoke(app, [*command, "--help"])
        assert result.exit_code == 0, command


def test_scan_options_in_the_skill_exist() -> None:
    _, body = _parts()
    # Read the options from the command itself: help text is styled and wrapped by Rich.
    group: Any = typer.main.get_command(app)
    known = {name for parameter in group.commands["scan"].params for name in parameter.opts}
    for option in ("--format", "--fail-under", "-o"):
        assert option in body
        assert option in known


@pytest.mark.parametrize("model", [Report, Finding])
def test_json_fields_in_the_skill_exist(model: type[Report] | type[Finding]) -> None:
    _, body = _parts()
    section = body.split("### 4. 결과 설명")[1].split("### 5.")[0]
    codes = {member.value for member in (*Status, *Severity)}
    codes |= {"null", "true", "false", "ko", "en"}
    named = set(re.findall(r"`([a-z_]+)`", section)) - codes
    known = set(Report.model_fields) | set(Finding.model_fields)
    assert named <= known, named - known
    assert named & set(model.model_fields)


def test_status_and_severity_words_match_the_report() -> None:
    _, body = _parts()
    for status in Status:
        assert f"`{status.value}`" in body
    for severity in Severity:
        assert f"`{severity.value}`" in body


def test_exit_code_table_matches_the_cli() -> None:
    _, body = _parts()
    table = body.split("## 종료 코드")[1].split("## 지킬 것")[0]
    listed = {int(code) for code in re.findall(r"^\| (\d) \|", table, flags=re.MULTILINE)}
    assert listed == {int(code) for code in ExitCode}

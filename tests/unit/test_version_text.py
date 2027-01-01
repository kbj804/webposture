"""Every place that names the current version must agree (``scripts/check_versions.py``).

The first test runs the check on the repository. The others copy the files the check reads,
change one place at a time and expect the check to fail, so that a rule which no longer
fails on anything is noticed.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from webposture import __version__

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check_versions.py"
OTHER = "9.9.9"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_versions", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look the module up while it is loading
    spec.loader.exec_module(module)
    return module


checker = _load()


@pytest.fixture
def copy(tmp_path: Path) -> Path:
    """A copy of the files the check reads, and nothing else."""
    for path in ROOT.iterdir():
        if path.is_file() and path.suffix in {".md", ".json", ".toml"}:
            shutil.copy(path, tmp_path / path.name)
    shutil.copytree(ROOT / "docs", tmp_path / "docs", ignore=shutil.ignore_patterns("assets"))
    package = tmp_path / "src" / "webposture"
    shutil.copytree(ROOT / "src" / "webposture" / "demo_data", package / "demo_data")
    shutil.copy(ROOT / checker.PACKAGE, package / "__init__.py")
    return tmp_path


def _replace(path: Path, old: str, new: str, count: int = 1) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text, f"{old!r} is not in {path.name}"
    path.write_text(text.replace(old, new, count), encoding="utf-8")


def _set_json(path: Path, change: Callable[[dict[str, Any]], None]) -> None:
    document = json.loads(path.read_text(encoding="utf-8"))
    change(document)
    path.write_text(json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8")


def test_the_repository_agrees_on_its_version() -> None:
    result = checker.check(ROOT)
    assert result.problems == []
    assert result.version == __version__
    # One line for each place, so that a place dropped from the check is noticed.
    assert len(result.places) == 15
    assert {found for _, found in result.places} == {__version__}
    assert result.pairs == len(checker.document_pairs(ROOT)) >= 20


def test_the_copy_used_by_these_tests_passes_unchanged(copy: Path) -> None:
    assert checker.check(copy).problems == []


def _package(root: Path) -> None:
    _replace(root / checker.PACKAGE, f'"{__version__}"', f'"{OTHER}"')


def _registry_entry(root: Path) -> None:
    _set_json(root / "server.json", lambda entry: entry.update(version=OTHER))


def _registry_package(root: Path) -> None:
    _set_json(root / "server.json", lambda entry: entry["packages"][0].update(version=OTHER))


def _static_version(root: Path) -> None:
    _replace(root / "pyproject.toml", "[project]\n", f'[project]\nversion = "{OTHER}"\n')


def _changelog_entry(root: Path) -> None:
    _replace(root / "CHANGELOG.md", f"## [{__version__}] - ", f"## [{OTHER}] - ")


def _changelog_without_unreleased(root: Path) -> None:
    _replace(root / "CHANGELOG.md", "## [Unreleased]\n", "")


def _changelog_date(root: Path) -> None:
    text = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    heading = next(line for line in text.splitlines() if line.startswith(f"## [{__version__}]"))
    _replace(root / "CHANGELOG.md", heading, f"## [{__version__}] - 2027-02-30")


def _changelog_link(root: Path) -> None:
    _replace(root / "CHANGELOG.md", f"[{__version__}]: https://", f"[{OTHER}]: https://")


def _limitations(name: str) -> Callable[[Path], None]:
    return lambda root: _replace(root / name, f"v{__version__}", f"v{OTHER}")


def _roadmap_row(name: str) -> Callable[[Path], None]:
    major, minor, _ = __version__.split(".")
    return lambda root: _replace(root / name, f"| v{major}.{minor} |", "| v0.0 |")


def _roadmap_status(root: Path) -> None:
    major, minor, _ = __version__.split(".")
    text = (root / "README.md").read_text(encoding="utf-8")
    row = next(line for line in text.splitlines() if line.startswith(f"| v{major}.{minor} |"))
    _replace(root / "README.md", row, row.replace("| Released |", "| Planned |"))


def _sample(name: str) -> Callable[[Path], None]:
    return lambda root: _replace(root / name, f"webposture {__version__}", f"webposture {OTHER}")


def _user_agent(root: Path) -> None:
    name = "docs/sample-report.md"
    _replace(root / name, f"webposture/{__version__}", f"webposture/{OTHER}")


def _demo_data(name: str) -> Callable[[Path], None]:
    return lambda root: _set_json(root / name, lambda report: report.update(tool_version=OTHER))


def _one_language_only(root: Path) -> None:
    path = root / "docs" / "mcp.md"
    path.write_text(
        path.read_text(encoding="utf-8") + "\nAvailable from 0.1.0.\n", encoding="utf-8"
    )


def _korean_particle(root: Path) -> None:
    path = root / "docs" / "mcp.ko.md"
    path.write_text(
        path.read_text(encoding="utf-8") + "\n0.1.0부터 제공합니다.\n", encoding="utf-8"
    )


def _missing_translation(root: Path) -> None:
    (root / "docs" / "mcp.md").unlink()


CHANGES: list[tuple[Callable[[Path], None], str]] = [
    (_registry_entry, "server.json version"),
    (_registry_package, "server.json packages[0].version"),
    (_static_version, "pyproject.toml [project] version"),
    (_changelog_entry, "CHANGELOG.md newest entry"),
    (_changelog_without_unreleased, "CHANGELOG.md: the first"),
    (_changelog_date, "CHANGELOG.md: the entry"),
    (_changelog_link, "CHANGELOG.md: the entry"),
    (_limitations("README.md"), "README.md limitations"),
    (_limitations("README.ko.md"), "README.ko.md limitations"),
    (_roadmap_row("README.md"), "README.md: the roadmap has no row"),
    (_roadmap_row("README.ko.md"), "README.ko.md: the roadmap has no row"),
    (_roadmap_status, "README.md: the roadmap row"),
    (_user_agent, "docs/sample-report.md"),
    *((_sample(name), name) for name in checker.SAMPLES),
    *((_demo_data(name), name) for name in checker.DEMO_DATA),
    (_one_language_only, "docs/mcp.md: named more often in the English version: 0.1.0"),
    (_korean_particle, "docs/mcp.md: named more often in the Korean version: 0.1.0"),
    (_missing_translation, "docs/mcp.md: mcp.ko.md has no English version"),
]


@pytest.mark.parametrize(
    ("change", "where"), CHANGES, ids=[f"{index:02d}" for index in range(len(CHANGES))]
)
def test_one_place_left_behind_fails(
    copy: Path, change: Callable[[Path], None], where: str
) -> None:
    change(copy)
    problems = checker.check(copy).problems
    assert any(problem.startswith(where) for problem in problems), problems


def test_a_raised_package_version_fails_everywhere_else(copy: Path) -> None:
    """The usual mistake: the version is raised and the other places are left as they were."""
    _package(copy)
    problems = checker.check(copy).problems
    for where in ("server.json version", "CHANGELOG.md newest entry", "README.md limitations"):
        assert any(problem.startswith(where) for problem in problems), problems
    assert any("README.ko.md: the roadmap has no row" in problem for problem in problems)
    assert any(problem.startswith("docs/sample-report.ko.html") for problem in problems)


def test_the_tag_must_name_the_package_version(copy: Path) -> None:
    assert checker.check(copy, tag=f"v{__version__}").problems == []
    assert any(p.startswith("the tag") for p in checker.check(copy, tag=f"v{OTHER}").problems)
    assert any("does not start" in p for p in checker.check(copy, tag=__version__).problems)


def test_the_command_reports_and_fails(copy: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert checker.main(["--root", str(copy)]) == 0
    assert f"places agree on {__version__}" in capsys.readouterr().out
    _registry_entry(copy)
    assert checker.main(["--root", str(copy)]) == 1
    assert "server.json version: names 9.9.9" in capsys.readouterr().err


def test_ci_runs_the_command() -> None:
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "uv run python scripts/check_versions.py" in workflow

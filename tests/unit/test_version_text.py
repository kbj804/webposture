"""Every place that names the current version must agree (``scripts/check_versions.py``),
and ``scripts/bump_version.py`` raises the version in those same places.

The first test runs the check on the repository. The next ones copy the files the check
reads, change one place at a time and expect the check to fail, so that a rule which no
longer fails on anything is noticed. The last ones raise the version in such a copy and
expect the check to pass on what the command wrote.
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
OTHER = "9.9.9"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look the module up while it is loading
    spec.loader.exec_module(module)
    return module


checker = _load("check_versions")
bump = _load("bump_version")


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


def _changelog_empty_entry(root: Path) -> None:
    path = root / "CHANGELOG.md"
    text = path.read_text(encoding="utf-8")
    first, second = [m for m in checker.ENTRY.finditer(text) if m.group(1) != "Unreleased"][:2]
    path.write_text(text[: first.end()] + "\n\n" + text[second.start() :], encoding="utf-8")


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
    (_changelog_empty_entry, "CHANGELOG.md: the entry"),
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


# --- scripts/bump_version.py -------------------------------------------------------------

DAY = "2027-02-03"
NOTES = "### 추가\n- 시험용 항목입니다.\n\n### English summary\n\nAn entry for the tests.\n"
IGNORED = shutil.ignore_patterns(
    ".git", ".venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist"
)


def _unreleased(root: Path, notes: str) -> None:
    """Set what stands under ``## [Unreleased]``, whatever the repository has there today."""
    path = root / "CHANGELOG.md"
    text = path.read_text(encoding="utf-8")
    start = text.index(bump.UNRELEASED) + len(bump.UNRELEASED)
    following = checker.ENTRY.search(text, start)
    assert following is not None
    body = f"\n{notes}\n" if notes else "\n"
    path.write_text(text[:start] + body + text[following.start() :], encoding="utf-8")


def _next(step: str) -> str:
    return str(bump.next_version(__version__, step))


def _snapshot(root: Path) -> dict[Path, bytes]:
    return {path: path.read_bytes() for path in sorted(root.rglob("*")) if path.is_file()}


def test_the_next_version() -> None:
    assert bump.next_version("0.15.3", "patch") == "0.15.4"
    assert bump.next_version("0.15.3", "minor") == "0.16.0"
    assert bump.next_version("0.15.3", "major") == "1.0.0"
    assert bump.next_version("0.15.3", "0.15.10") == "0.15.10"
    for refused in ("0.15.3", "0.15.2", "0.9.0", "v0.16.0", "0.16", "next"):
        with pytest.raises(bump.Refused):
            bump.next_version("0.15.3", refused)


def test_a_patch_release_is_written_in_every_place_but_the_samples(copy: Path) -> None:
    _unreleased(copy, NOTES)
    registry_before = (copy / "server.json").read_text(encoding="utf-8")
    new = _next("patch")

    assert bump.main(["patch", "--date", DAY, "--no-samples", "--root", str(copy)]) == 1

    # Only the reports that the tool writes itself are left, and the command says so.
    problems = checker.check(copy).problems
    assert len(problems) == len(checker.SAMPLES) + len(checker.DEMO_DATA)
    assert all(
        problem.startswith(("docs/sample-report", "src/webposture/demo_data"))
        for problem in problems
    )
    changelog = (copy / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## [Unreleased]\n\n## [{new}] - {DAY}\n\n### 추가\n- 시험용 항목입니다." in changelog
    assert (
        f"[{new}]: https://github.com/kbj804/webposture/releases/tag/v{new}\n[{__version__}]: "
        in changelog
    )
    assert f"as of v{new}" in (copy / "README.md").read_text(encoding="utf-8")
    assert f"v{new} 기준" in (copy / "README.ko.md").read_text(encoding="utf-8")
    # The layout of server.json is kept; only the two values change.
    registry = (copy / "server.json").read_text(encoding="utf-8")
    assert registry == registry_before.replace(f'"{__version__}"', f'"{new}"')
    assert registry.count(f'"version": "{new}"') == 2


def test_a_minor_release_gets_its_roadmap_rows(copy: Path) -> None:
    _unreleased(copy, NOTES)
    major, minor, _ = _next("minor").split(".")
    arguments = ["minor", "--date", DAY, "--no-samples", "--root", str(copy)]
    bump.main([*arguments, "--scope-en", "A new check", "--scope-ko", "새 점검"])
    assert f"| v{major}.{minor} | A new check | Released |" in (copy / "README.md").read_text(
        "utf-8"
    )
    assert f"| v{major}.{minor} | 새 점검 | 공개 |" in (copy / "README.ko.md").read_text("utf-8")
    assert not [problem for problem in checker.check(copy).problems if "roadmap" in problem]


def test_a_roadmap_row_written_beforehand_is_marked_released(copy: Path) -> None:
    _unreleased(copy, NOTES)
    major, minor, _ = _next("minor").split(".")
    for name, status in (("README.md", "Planned"), ("README.ko.md", "예정")):
        text = (copy / name).read_text(encoding="utf-8")
        last = list(checker.ROADMAP_ROW.finditer(text))[-1]
        row = f"\n| v{major}.{minor} | Scope | {status} |"
        (copy / name).write_text(text[: last.end()] + row + text[last.end() :], encoding="utf-8")
    assert checker.check(copy).problems == []  # a row ahead of the package may be planned

    bump.main(["minor", "--date", DAY, "--no-samples", "--root", str(copy)])
    assert f"| v{major}.{minor} | Scope | Released |" in (copy / "README.md").read_text("utf-8")
    assert f"| v{major}.{minor} | Scope | 공개 |" in (copy / "README.ko.md").read_text("utf-8")


@pytest.mark.parametrize(
    ("notes", "arguments", "reason"),
    [
        ("", ["patch"], 'nothing is written under "## [Unreleased]"'),
        (NOTES, ["minor"], "the roadmap has no row"),
        (
            NOTES,
            ["minor", "--scope-en", "Only one language"],
            "README.ko.md: the roadmap has no row",
        ),
        (NOTES, ["patch", "--scope-en", "x", "--scope-ko", "y"], "already has a row"),
        (NOTES, ["minor", "--scope-en", "a | b", "--scope-ko", "y"], "cannot hold |"),
        (NOTES, [__version__], "is not above the current version"),
    ],
)
def test_a_refused_run_writes_nothing(
    copy: Path, capsys: pytest.CaptureFixture[str], notes: str, arguments: list[str], reason: str
) -> None:
    _unreleased(copy, notes)
    before = _snapshot(copy)
    assert bump.main([*arguments, "--root", str(copy)]) == 1
    assert _snapshot(copy) == before
    error = capsys.readouterr().err
    assert error.startswith("Nothing was changed.") and reason in error


def test_a_dry_run_writes_nothing(copy: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _unreleased(copy, NOTES)
    before = _snapshot(copy)
    assert bump.main(["patch", "--dry-run", "--root", str(copy)]) == 0
    assert _snapshot(copy) == before
    assert f"{__version__} -> {_next('patch')}" in capsys.readouterr().out


def test_a_whole_release_is_prepared_by_one_command(tmp_path: Path) -> None:
    """On a full copy the command also has the tool write its sample reports again."""
    root = tmp_path / "repository"
    shutil.copytree(ROOT, root, ignore=IGNORED)
    _unreleased(root, NOTES)
    new = _next("minor")

    done = bump.main(
        [
            "minor",
            "--date",
            DAY,
            "--scope-en",
            "A new check",
            "--scope-ko",
            "새 점검",
            "--root",
            str(root),
        ]
    )

    result = checker.check(root, tag=f"v{new}")
    assert result.problems == []
    assert done == 0
    assert result.version == new
    assert {found for _, found in result.places} == {new}
    # The repository the tests run in was not touched.
    assert checker.check(ROOT).version == __version__

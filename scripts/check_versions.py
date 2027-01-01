#!/usr/bin/env python3
"""Check that every place in the repository that names the current version agrees.

The version is defined once, as ``__version__`` in ``src/webposture/__init__.py``. Other
files repeat it: the entry for the MCP Registry, the changelog, the README in both
languages, the sample reports and the data of ``webposture demo``. A release prepared with
one of them left behind goes out as it is, because a tag is pushed once. This script reads
those places and fails when one of them disagrees.

    python scripts/check_versions.py              # every place against the package version
    python scripts/check_versions.py --tag v0.2.0 # the same, and the tag about to be pushed

It needs Python 3.11 or later and nothing outside the standard library, and it opens no
network connection. CI runs it, and ``tests/unit/test_version_text.py`` runs the same
checks with the test suite. What it covers and what it does not is set out in
``docs/RELEASING.md`` ("Version text").
"""

from __future__ import annotations

import argparse
import datetime
import itertools
import json
import re
import sys
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE = "src/webposture/__init__.py"
VERSION = r"\d+\.\d+\.\d+"
ASSIGNMENT = re.compile(rf'^__version__ = "({VERSION})"$', re.MULTILINE)

# CHANGELOG.md: "## [Unreleased]", then "## [0.2.0] - 2026-01-31" for each release, newest
# first, and at the end of the file one link for each release.
ENTRY = re.compile(r"^## \[([^\]]+)\](.*)$", re.MULTILINE)
DATED = re.compile(r"^ - (\d{4}-\d{2}-\d{2})$")
LINK = re.compile(rf"^\[({VERSION})\]: (\S+)$", re.MULTILINE)
RELEASE_URL = "https://github.com/kbj804/webposture/releases/tag/v{version}"

# README: the sentence that dates the list of limitations, and the roadmap table.
AS_OF = {
    "README.md": re.compile(rf"\bas of v({VERSION})"),
    "README.ko.md": re.compile(rf"\bv({VERSION}) 기준"),
}
RELEASED = {"README.md": "Released", "README.ko.md": "공개"}
ROADMAP_ROW = re.compile(r"^\| v(\d+)\.(\d+) \|.*\| ([^|]+?) \|$", re.MULTILINE)

# Reports written by the tool name it as "webposture 0.2.0", and the User-Agent of its
# requests as "webposture/0.2.0".
TOOL_NAME = re.compile(rf"webposture[ /]({VERSION})")
SAMPLES = [
    "docs/sample-report.md",
    "docs/sample-report.ko.md",
    "docs/sample-report.html",
    "docs/sample-report.ko.html",
]
DEMO_DATA = [
    "src/webposture/demo_data/report.en.json",
    "src/webposture/demo_data/report.ko.json",
]

# A version number of any product in a document: 1.2.3 or v1.2.3, and v1.2 with the "v".
# A Korean particle may follow the number directly ("0.14.0부터"), so the pattern ends at
# anything but a Latin letter, a digit or one more ".<digit>".
NUMBER = re.compile(
    r"(?<![0-9A-Za-z_.])(?:v?\d+\.\d+\.\d+|v\d+\.\d+)(?![0-9A-Za-z_]|\.\d)",
)
SKIPPED_DIRECTORIES = {".git", ".venv", "node_modules", "dist", "build"}


@dataclass
class Result:
    """What the check read and what it found wrong."""

    version: str | None = None
    places: list[tuple[str, str]] = field(default_factory=list)
    pairs: int = 0
    problems: list[str] = field(default_factory=list)

    def place(self, where: str, found: str) -> None:
        self.places.append((where, found))
        if self.version is not None and found != self.version:
            self.problems.append(f"{where}: names {found}, the package is {self.version}")

    def problem(self, where: str, message: str) -> None:
        self.problems.append(f"{where}: {message}")


def _read(root: Path, name: str, result: Result) -> str | None:
    path = root / name
    if not path.is_file():
        result.problem(name, "the file is missing")
        return None
    return path.read_text(encoding="utf-8")


def _key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def _package(root: Path, result: Result) -> None:
    text = _read(root, PACKAGE, result)
    if text is None:
        return
    found = ASSIGNMENT.findall(text)
    if len(found) != 1:
        result.problem(PACKAGE, 'expected one line of the form __version__ = "1.2.3"')
        return
    result.version = found[0]
    result.places.append((PACKAGE, found[0]))


def _pyproject(root: Path, result: Result) -> None:
    """The build must take the version from the package and name none of its own."""
    text = _read(root, "pyproject.toml", result)
    if text is None:
        return
    document = tomllib.loads(text)
    project = document.get("project", {})
    if "version" in project:
        result.place("pyproject.toml [project] version", str(project["version"]))
    elif "version" not in project.get("dynamic", []):
        result.problem(
            "pyproject.toml", '[project] has neither a version nor dynamic = ["version"]'
        )
    source = document.get("tool", {}).get("hatch", {}).get("version", {}).get("path")
    if "version" in project.get("dynamic", []) and source != PACKAGE:
        result.problem(
            "pyproject.toml", f"[tool.hatch.version] path is {source!r}, not {PACKAGE!r}"
        )
    elif source == PACKAGE and result.version is not None:
        result.places.append(
            ("pyproject.toml (read from the package at build time)", result.version)
        )


def _registry_entry(root: Path, result: Result) -> None:
    text = _read(root, "server.json", result)
    if text is None:
        return
    entry = json.loads(text)
    result.place("server.json version", str(entry.get("version")))
    packages = entry.get("packages") or []
    if not packages:
        result.problem("server.json", "no package is listed")
    for index, package in enumerate(packages):
        result.place(f"server.json packages[{index}].version", str(package.get("version")))


def _changelog(root: Path, result: Result) -> None:
    name = "CHANGELOG.md"
    text = _read(root, name, result)
    if text is None:
        return
    entries = ENTRY.findall(text)
    if not entries or entries[0][0] != "Unreleased":
        result.problem(name, 'the first "## [...]" heading must be "## [Unreleased]"')
    releases = [(title, rest) for title, rest in entries if title != "Unreleased"]
    if not releases:
        result.problem(name, "no release entry was found")
        return
    result.place(f"{name} newest entry", releases[0][0])
    # The newest entry becomes the notes of the release, so it must say something.
    headings = [match for match in ENTRY.finditer(text) if match.group(1) != "Unreleased"]
    end = headings[1].start() if len(headings) > 1 else len(text)
    if not LINK.sub("", text[headings[0].end() : end]).strip():
        result.problem(name, f"the entry {releases[0][0]} is empty")
    versions: list[str] = []
    for title, rest in releases:
        dated = DATED.match(rest)
        if not re.fullmatch(VERSION, title) or dated is None:
            result.problem(
                name, f'"## [{title}]{rest}" is not of the form "## [1.2.3] - 2026-01-31"'
            )
            continue
        try:
            datetime.date.fromisoformat(dated.group(1))
        except ValueError:
            result.problem(
                name, f"the entry {title} has the date {dated.group(1)}, which does not exist"
            )
        versions.append(title)
    for newer, older in itertools.pairwise(versions):
        if _key(newer) <= _key(older):
            result.problem(
                name, f"the entry {newer} stands above {older}; entries run newest first"
            )
    links = dict(LINK.findall(text))
    for version in versions:
        expected = RELEASE_URL.format(version=version)
        if version not in links:
            result.problem(
                name, f"the entry {version} has no link at the end of the file ({expected})"
            )
        elif links[version] != expected:
            result.problem(name, f"the link of {version} is {links[version]}, expected {expected}")
    for version in links:
        if version not in versions:
            result.problem(name, f"the link [{version}] belongs to no entry")


def _readme(root: Path, name: str, result: Result) -> None:
    text = _read(root, name, result)
    if text is None:
        return
    dated = AS_OF[name].findall(text)
    if not dated:
        result.problem(name, f"no sentence dates the limitations ({AS_OF[name].pattern})")
    for found in dated:
        result.place(f"{name} limitations", found)
    rows = [
        ((int(major), int(minor)), status) for major, minor, status in ROADMAP_ROW.findall(text)
    ]
    if not rows:
        result.problem(name, "the roadmap table has no version row")
        return
    if result.version is None:
        return
    current = _key(result.version)[:2]
    label = "v{}.{}".format(*current)
    statuses = dict(rows)
    if len(statuses) != len(rows):
        result.problem(name, "the roadmap names a version in more than one row")
    if current not in statuses:
        result.problem(name, f"the roadmap has no row for {label}")
    elif statuses[current] != RELEASED[name]:
        result.problem(name, f'the roadmap row for {label} says "{statuses[current]}"')
    else:
        result.places.append((f"{name} roadmap row {label}", result.version))
    for (major, minor), status in rows:
        if (major, minor) > current and status == RELEASED[name]:
            result.problem(
                name, f'the roadmap calls v{major}.{minor} "{status}", ahead of the package'
            )
    order = [row for row, _ in rows]
    if order != sorted(order):
        result.problem(name, "the roadmap rows are not in ascending order")


def _written_by_the_tool(root: Path, result: Result) -> None:
    for name in SAMPLES:
        text = _read(root, name, result)
        if text is None:
            continue
        found = set(TOOL_NAME.findall(text))
        if not found:
            result.problem(name, "the report does not name the version of the tool")
        for version in sorted(found, key=_key):
            result.place(name, version)
    for name in DEMO_DATA:
        text = _read(root, name, result)
        if text is not None:
            result.place(f"{name} tool_version", str(json.loads(text).get("tool_version")))


def document_pairs(root: Path) -> list[tuple[Path, Path]]:
    """Every ``name.ko.md`` in the repository with the ``name.md`` beside it."""
    pairs = []
    for korean in sorted(root.rglob("*.ko.md")):
        if SKIPPED_DIRECTORIES.intersection(korean.relative_to(root).parts):
            continue
        pairs.append((korean.with_name(korean.name.removesuffix(".ko.md") + ".md"), korean))
    return pairs


def _both_languages(root: Path, result: Result) -> None:
    """The two versions of a document must name the same version numbers, of any product."""
    for english, korean in document_pairs(root):
        name = english.relative_to(root).as_posix()
        if not english.is_file():
            result.problem(name, f"{korean.name} has no English version beside it")
            continue
        result.pairs += 1
        in_english = Counter(NUMBER.findall(english.read_text(encoding="utf-8")))
        in_korean = Counter(NUMBER.findall(korean.read_text(encoding="utf-8")))
        for only, counted in (
            (in_english - in_korean, "English"),
            (in_korean - in_english, "Korean"),
        ):
            if only:
                listed = ", ".join(f"{number} ({count})" for number, count in sorted(only.items()))
                result.problem(name, f"named more often in the {counted} version: {listed}")


def check(root: Path, tag: str | None = None) -> Result:
    """Read every place that names the version under ``root`` and compare them."""
    result = Result()
    _package(root, result)
    _pyproject(root, result)
    _registry_entry(root, result)
    _changelog(root, result)
    for name in AS_OF:
        _readme(root, name, result)
    _written_by_the_tool(root, result)
    _both_languages(root, result)
    if tag is not None:
        result.place("the tag", tag.removeprefix("v") if tag.startswith("v") else tag)
        if not tag.startswith("v"):
            result.problem("the tag", f'"{tag}" does not start with "v"')
    return result


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("--tag", help="a tag that is about to be pushed, such as v0.2.0")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="the repository to check (default: the one this script is in)",
    )
    options = parser.parse_args(arguments)
    result = check(options.root, options.tag)
    width = max((len(where) for where, _ in result.places), default=0)
    for where, found in result.places:
        print(f"  {where.ljust(width)}  {found}")
    if result.problems:
        print(f"\n{len(result.problems)} problem(s):", file=sys.stderr)
        for problem in result.problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    print(
        f"\n{len(result.places)} places agree on {result.version}. "
        f"{result.pairs} documents name the same version numbers in English and Korean."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

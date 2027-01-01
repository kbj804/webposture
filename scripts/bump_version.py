#!/usr/bin/env python3
"""Raise the version in every place of the repository that names it.

``scripts/check_versions.py`` reads the places that name the current version and fails when
one of them disagrees. This script writes the same places, so that a release is prepared
with one command instead of an edit in each file:

    uv run python scripts/bump_version.py 0.2.1
    uv run python scripts/bump_version.py minor --scope-en "..." --scope-ko "..."
    uv run python scripts/bump_version.py patch --dry-run

Before it runs, the changes of the release are written under ``## [Unreleased]`` in
``CHANGELOG.md``; the script turns that section into the entry of the new version and stops
when the section is empty. It then runs the check and reports what is left to do by hand.

It changes files only. It makes no commit, creates no tag, pushes nothing and opens no
network connection. What it writes and what it leaves to the maintainer is set out in
``docs/RELEASING.md`` ("Version text").
"""

from __future__ import annotations

import argparse
import datetime
import importlib.util
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

# The check defines where the version is written and in which form. This script takes the
# places and the patterns from it, so that the two cannot drift apart.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_versions as places

STEPS = ("major", "minor", "patch")
UNRELEASED = "## [Unreleased]\n"
REGISTRY_VERSION = re.compile(r'("version":\s*")([^"]+)(")')
SAMPLE_TESTS = ["tests/unit/test_sample_report.py", "tests/unit/test_html_report.py"]
REGENERATE = "WEBPOSTURE_UPDATE_SAMPLE=1 uv run pytest " + " ".join(SAMPLE_TESTS)


class Refused(Exception):
    """The version cannot be raised as asked. Nothing has been written."""


@dataclass
class Plan:
    """The new text of each file, and what remains for the maintainer."""

    current: str
    new: str
    files: dict[str, str] = field(default_factory=dict)
    changes: list[str] = field(default_factory=list)
    by_hand: list[str] = field(default_factory=list)


def next_version(current: str, wanted: str) -> str:
    """``wanted`` is a version such as 0.2.1, or one of major, minor and patch."""
    major, minor, patch = (int(part) for part in current.split("."))
    if wanted in STEPS:
        return {
            "major": f"{major + 1}.0.0",
            "minor": f"{major}.{minor + 1}.0",
            "patch": f"{major}.{minor}.{patch + 1}",
        }[wanted]
    if not re.fullmatch(places.VERSION, wanted):
        raise Refused(
            f'"{wanted}" is neither a version such as 0.2.1 nor one of {", ".join(STEPS)}'
        )
    if tuple(int(part) for part in wanted.split(".")) <= (major, minor, patch):
        raise Refused(f"{wanted} is not above the current version {current}")
    return wanted


def _read(root: Path, name: str) -> str:
    path = root / name
    if not path.is_file():
        raise Refused(f"{name} is missing")
    return path.read_text(encoding="utf-8")


def _package(root: Path, plan: Plan) -> None:
    text = _read(root, places.PACKAGE)
    plan.files[places.PACKAGE] = places.ASSIGNMENT.sub(f'__version__ = "{plan.new}"', text)
    plan.changes.append(f"{places.PACKAGE}: __version__")


def _registry_entry(root: Path, plan: Plan) -> None:
    """Replace the values in place, so that the layout of the file stays as it is."""
    text = _read(root, "server.json")
    found = [match.group(2) for match in REGISTRY_VERSION.finditer(text)]
    if len(found) < 2 or set(found) != {plan.current}:
        raise Refused(
            f"server.json: expected the version values to be {plan.current}, found {found}"
        )
    plan.files["server.json"] = REGISTRY_VERSION.sub(rf"\g<1>{plan.new}\g<3>", text)
    plan.changes.append(f"server.json: {len(found)} version values")


def _changelog(root: Path, plan: Plan, date: datetime.date) -> None:
    name = "CHANGELOG.md"
    text = _read(root, name)
    if f"## [{plan.new}]" in text:
        raise Refused(f"{name} already has an entry for {plan.new}")
    start = text.find(UNRELEASED)
    following = places.ENTRY.search(text, start + len(UNRELEASED)) if start >= 0 else None
    if start < 0 or following is None:
        raise Refused(f'{name}: "## [Unreleased]" with a release entry below it was not found')
    body = text[start + len(UNRELEASED) : following.start()]
    if not body.strip():
        raise Refused(
            f'{name}: nothing is written under "## [Unreleased]". Write the changes of the '
            "release there first; that section becomes the entry and the release notes."
        )
    heading = f"## [{plan.new}] - {date.isoformat()}\n"
    text = text[: start + len(UNRELEASED)] + "\n" + heading + body + text[following.start() :]
    link = f"[{plan.new}]: {places.RELEASE_URL.format(version=plan.new)}\n"
    first_link = places.LINK.search(text)
    if first_link is None:
        text = text.rstrip("\n") + "\n\n" + link
    else:
        text = text[: first_link.start()] + link + text[first_link.start() :]
    plan.files[name] = text
    plan.changes.append(
        f'{name}: "## [Unreleased]" becomes the entry of {date.isoformat()}, and its link'
    )


def _readme(root: Path, name: str, plan: Plan, scope: str | None) -> None:
    text = _read(root, name)
    pattern = places.AS_OF[name]
    if not pattern.search(text):
        raise Refused(f"{name}: no sentence dates the limitations ({pattern.pattern})")
    text = pattern.sub(lambda match: match.group(0).replace(match.group(1), plan.new), text)
    plan.changes.append(f"{name}: the sentence above the list of limitations")

    major, minor = plan.new.split(".")[:2]
    label = f"v{major}.{minor}"
    released = places.RELEASED[name]
    rows = list(places.ROADMAP_ROW.finditer(text))
    if not rows:
        raise Refused(f"{name}: the roadmap table has no version row")
    row = next((found for found in rows if found.group(1, 2) == (major, minor)), None)
    if row is not None:
        if scope is not None:
            raise Refused(f"{name}: the roadmap already has a row for {label}; leave out the scope")
        if row.group(3) != released:
            line = row.group(0)
            changed = line[: line.rindex(f"| {row.group(3)} |")] + f"| {released} |"
            text = text[: row.start()] + changed + text[row.end() :]
            plan.changes.append(f'{name}: the roadmap row {label} now says "{released}"')
    elif scope is None:
        option = "--scope-en" if name == "README.md" else "--scope-ko"
        raise Refused(
            f"{name}: the roadmap has no row for {label}. Give its scope with {option}, "
            "or add the row to the table first; its status is then set here."
        )
    else:
        if "|" in scope or "\n" in scope:
            raise Refused(f"{name}: the scope of a roadmap row cannot hold | or a line break")
        last = rows[-1]
        text = (
            text[: last.end()]
            + f"\n| {label} | {scope.strip()} | {released} |"
            + text[last.end() :]
        )
        plan.changes.append(f"{name}: a roadmap row for {label}")
    plan.files[name] = text


def prepare(
    root: Path,
    wanted: str,
    date: datetime.date,
    scope_en: str | None = None,
    scope_ko: str | None = None,
) -> Plan:
    """Work out every change without writing anything. Raises ``Refused`` on a problem."""
    found = places.ASSIGNMENT.findall(_read(root, places.PACKAGE))
    if len(found) != 1:
        raise Refused(f'{places.PACKAGE}: expected one line of the form __version__ = "1.2.3"')
    plan = Plan(current=found[0], new=next_version(found[0], wanted))
    _package(root, plan)
    _registry_entry(root, plan)
    _changelog(root, plan, date)
    _readme(root, "README.md", plan, scope_en)
    _readme(root, "README.ko.md", plan, scope_ko)
    return plan


def write(root: Path, plan: Plan) -> None:
    for name, text in plan.files.items():
        (root / name).write_text(text, encoding="utf-8")


def regenerate_samples(root: Path) -> str | None:
    """Have the tool write its sample reports again. Returns what went wrong, if anything.

    The reports and the data of ``webposture demo`` are written by the tests that keep them
    up to date, run with ``WEBPOSTURE_UPDATE_SAMPLE`` set. They need the project environment.
    """
    if importlib.util.find_spec("pytest") is None:
        return "pytest is not installed for this Python; run the script with `uv run python`"
    environment = dict(os.environ, WEBPOSTURE_UPDATE_SAMPLE="1")
    # The package of this repository, and not one installed from elsewhere, writes the reports.
    environment["PYTHONPATH"] = os.pathsep.join(
        filter(None, [str(root / "src"), environment.get("PYTHONPATH")])
    )
    command = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *SAMPLE_TESTS]
    run = subprocess.run(
        command, cwd=root, env=environment, capture_output=True, text=True, check=False
    )
    if run.returncode != 0:
        return (
            "the tests that write the sample reports failed:\n"
            + run.stdout[-2000:]
            + run.stderr[-500:]
        )
    return None


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("version", help="the new version, such as 0.2.1, or major, minor or patch")
    parser.add_argument(
        "--date",
        type=datetime.date.fromisoformat,
        default=datetime.date.today(),
        help="the date of the changelog entry (default: today)",
    )
    parser.add_argument("--scope-en", help="scope text of a new roadmap row in README.md")
    parser.add_argument("--scope-ko", help="scope text of a new roadmap row in README.ko.md")
    parser.add_argument(
        "--no-samples",
        action="store_true",
        help="do not regenerate the sample reports and the demo data",
    )
    parser.add_argument("--dry-run", action="store_true", help="show the changes and write nothing")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="the repository to change (default: the one this script is in)",
    )
    options = parser.parse_args(arguments)
    root: Path = options.root

    try:
        plan = prepare(root, options.version, options.date, options.scope_en, options.scope_ko)
    except Refused as refusal:
        print(f"Nothing was changed. {refusal}", file=sys.stderr)
        return 1

    print(f"{plan.current} -> {plan.new}")
    for change in plan.changes:
        print(f"  {change}")
    if options.dry_run:
        samples = "left as they are" if options.no_samples else "regenerated"
        print(f"  sample reports and demo data: {samples}")
        print("\nDry run: nothing was written.")
        return 0

    write(root, plan)
    if options.no_samples:
        plan.by_hand.append(f"regenerate the sample reports and the demo data: {REGENERATE}")
    else:
        failure = regenerate_samples(root)
        if failure is None:
            print("  sample reports and demo data: regenerated")
        else:
            plan.by_hand.append(
                f"regenerate the sample reports and the demo data ({REGENERATE}): {failure}"
            )

    result = places.check(root)
    if not result.problems and not plan.by_hand:
        print(f"\n{len(result.places)} places agree on {result.version}. Not done by this script:")
        print("  the other documents in both languages, the checks, the commit and the tag")
        print("  (docs/RELEASING.md, steps 3 to 6).")
        return 0
    print("\nThe files were written, and this is left to do by hand:", file=sys.stderr)
    for item in plan.by_hand:
        print(f"  {item}", file=sys.stderr)
    if result.problems:
        print("scripts/check_versions.py still reports:", file=sys.stderr)
        for problem in result.problems:
            print(f"  {problem}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())

"""Rendering checks for the documents people read on GitHub and PyPI."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
README = ROOT / "README.md"
LINK = re.compile(r"\]\(([^)\s]+)\)")
CODE_SPAN = re.compile(r"`[^`]*`")
DOCUMENTS = [
    *ROOT.glob("*.md"),
    *(ROOT / "docs").glob("*.md"),
    *(ROOT / "docs" / "checks").glob("*.md"),
    *(ROOT / "tests" / "lab").glob("*.md"),
    ROOT / "src" / "webposture" / "report" / "templates" / "ko" / "report.md.j2",
]


def test_readme_has_no_relative_links() -> None:
    # README.md is the long description on PyPI, where relative links do not resolve.
    targets = LINK.findall(README.read_text(encoding="utf-8"))
    assert targets
    relative = [t for t in targets if not t.startswith(("https://", "#"))]
    assert relative == []


def test_no_line_has_two_tildes_outside_code() -> None:
    # GitHub renders text between two tildes on one line as strikethrough.
    offenders = []
    for path in DOCUMENTS:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if line.startswith(("    ", "\t")):
                continue
            if CODE_SPAN.sub("", line).count("~") >= 2:
                offenders.append(f"{path.relative_to(ROOT)}:{number}")
    assert offenders == []

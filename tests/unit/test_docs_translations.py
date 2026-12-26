"""Documents are kept in English (name.md) and Korean (name.ko.md); the two must not drift."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PAIRED = [
    "README",
    "CONTRIBUTING",
    "SECURITY",
    "docs/architecture",
    "docs/checks/README",
    "docs/checks/active",
    "docs/checks/cookies",
    "docs/checks/dns",
    "docs/checks/exposure",
    "docs/checks/headers",
    "docs/checks/pqc",
    "docs/checks/tls",
    "docs/RELEASING",
    "docs/case-study",
    "docs/html-report",
    "docs/kisa-guide",
    "docs/mcp",
    "docs/sample-report",
    "docs/use-cases",
    "tests/lab/README",
]
FENCE = re.compile(r"^\s*```")
HEADING = re.compile(r"^(#{1,6}) ")
TABLE_ROW = re.compile(r"^\s*\|")


def _shape(path: Path) -> dict[str, object]:
    headings: list[int] = []
    fences = 0
    rows = 0
    in_code = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if FENCE.match(line):
            fences += 1
            in_code = not in_code
            continue
        if in_code:
            continue
        if match := HEADING.match(line):
            headings.append(len(match.group(1)))
        elif TABLE_ROW.match(line):
            rows += 1
    return {"headings": headings, "code blocks": fences // 2, "table rows": rows}


def test_every_korean_document_is_listed() -> None:
    found = {
        str(path.relative_to(ROOT)).removesuffix(".ko.md")
        for path in ROOT.rglob("*.ko.md")
        if ".venv" not in path.parts and "dist" not in path.parts
    }
    assert found == set(PAIRED)


@pytest.mark.parametrize("stem", PAIRED)
def test_both_languages_have_the_same_shape(stem: str) -> None:
    english = ROOT / f"{stem}.md"
    korean = ROOT / f"{stem}.ko.md"
    assert english.is_file() and korean.is_file()
    assert _shape(english) == _shape(korean)


@pytest.mark.parametrize("stem", PAIRED)
def test_each_language_links_to_the_other(stem: str) -> None:
    name = Path(stem).name
    english = (ROOT / f"{stem}.md").read_text(encoding="utf-8")
    korean = (ROOT / f"{stem}.ko.md").read_text(encoding="utf-8")
    assert re.search(rf"\[한국어\]\(\S*{re.escape(name)}\.ko\.md\)", english)
    assert re.search(rf"\[English\]\(\S*{re.escape(name)}\.md\)", korean)

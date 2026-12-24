"""The check guide (docs/checks) explains every check and quotes checks.yaml exactly."""

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
GUIDE = ROOT / "docs" / "checks"
CHECKS = yaml.safe_load(
    (ROOT / "src" / "webposture" / "standards" / "checks.yaml").read_text(encoding="utf-8")
)["checks"]
# Check ID prefix -> the document that explains those checks.
DOCUMENTS = {
    "TLS": "tls",
    "HDR": "headers",
    "CKY": "cookies",
    "PQC": "pqc",
    "DNS": "dns",
    "EXP": "exposure",
    "active": "active",
}
LANGUAGES = {
    "en": {
        "suffix": ".md",
        "title": "title_en",
        "criterion": "pass_criteria_en",
        "severity": {"high": "High", "medium": "Medium", "low": "Low"},
        "related": "related",
        "none": "None",
    },
    "ko": {
        "suffix": ".ko.md",
        "title": "title",
        "criterion": "pass_criteria",
        "severity": {"high": "상", "medium": "중", "low": "하"},
        "related": "관련",
        "none": "없음",
    },
}
SECTION = re.compile(r"^## (?P<id>[A-Z]{3}-\d{2}|[A-Z]{2}) (?P<title>.+)$", re.MULTILINE)
INDEX_ROW = re.compile(
    r"^\| \[(?P<id>[A-Z]{3}-\d{2}|[A-Z]{2})\]\((?P<target>[^)]+)\) \| (?P<rest>.+) \|$"
)
# The parts every explanation has, in order. The numbers of both languages must agree.
PARTS = 6


def _path(check_id: str, lang: str) -> Path:
    prefix = check_id.split("-")[0] if "-" in check_id else "active"
    return GUIDE / (DOCUMENTS[prefix] + LANGUAGES[lang]["suffix"])


def _sections(path: Path) -> dict[str, tuple[str, str]]:
    """Check ID -> (heading title, section text) for one document."""
    text = path.read_text(encoding="utf-8")
    matches = list(SECTION.finditer(text))
    sections = {}
    for match, following in zip(matches, [*matches[1:], None], strict=True):
        end = following.start() if following else text.find("\n## ", match.end())
        sections[match["id"]] = (match["title"], text[match.end() : end if end != -1 else None])
    return sections


def _cells(row: str) -> list[str]:
    return [cell.strip() for cell in row.strip().strip("|").split("|")]


def _standards(check: dict[str, object], lang: str) -> str:
    words = LANGUAGES[lang]
    direct = [str(code) for code in check.get("kisa_web", [])]
    related = [f"{code} ({words['related']})" for code in check.get("kisa_web_related", [])]
    return ", ".join([*direct, *related]) or str(words["none"])


def _anchor(heading: str) -> str:
    """The anchor GitHub gives a heading: lower case, punctuation dropped, spaces to hyphens."""
    kept = "".join(char for char in heading.lower() if char.isalnum() or char in " -_")
    return kept.replace(" ", "-")


@pytest.mark.parametrize("lang", LANGUAGES)
def test_every_check_is_explained_once_and_in_order(lang: str) -> None:
    explained: list[str] = []
    for stem in DOCUMENTS.values():
        explained.extend(_sections(GUIDE / (stem + LANGUAGES[lang]["suffix"])))
    assert explained == [check["id"] for check in CHECKS]


@pytest.mark.parametrize("lang", LANGUAGES)
@pytest.mark.parametrize("check", CHECKS, ids=lambda check: check["id"])
def test_explanation_quotes_the_check_criteria(check: dict[str, object], lang: str) -> None:
    words = LANGUAGES[lang]
    title, body = _sections(_path(str(check["id"]), lang))[str(check["id"])]
    assert title == check[words["title"]]

    rows = [line for line in body.splitlines() if line.startswith("|")]
    assert len(rows) == 3, "a header row, a separator and one row of values"
    assert _cells(rows[2]) == [
        words["severity"][check["severity"]],
        check[words["criterion"]],
        _standards(check, lang),
        ", ".join(check["isms_p"]),
    ]


@pytest.mark.parametrize("check", CHECKS, ids=lambda check: check["id"])
def test_both_languages_explain_the_same_parts(check: dict[str, object]) -> None:
    counts = {}
    for lang in LANGUAGES:
        _, body = _sections(_path(str(check["id"]), lang))[str(check["id"])]
        counts[lang] = len(re.findall(r"^\*\*[^*]+\.\*\*", body, re.MULTILINE))
        assert len(re.findall(r"^> ", body, re.MULTILINE)) == 1, "one block of report wording"
    assert counts == {"en": PARTS, "ko": PARTS}


@pytest.mark.parametrize("lang", LANGUAGES)
def test_index_lists_every_check_and_links_to_its_explanation(lang: str) -> None:
    words = LANGUAGES[lang]
    index = (GUIDE / ("README" + words["suffix"])).read_text(encoding="utf-8")
    rows = [match for line in index.splitlines() if (match := INDEX_ROW.match(line))]
    assert [row["id"] for row in rows] == [check["id"] for check in CHECKS]
    for row, check in zip(rows, CHECKS, strict=True):
        name, severity, _ = _cells(row["rest"])
        assert name == check[words["title"]]
        assert severity == words["severity"][check["severity"]]
        document, _, anchor = row["target"].partition("#")
        assert document == _path(check["id"], lang).name
        assert anchor == _anchor(f"{check['id']} {check[words['title']]}")

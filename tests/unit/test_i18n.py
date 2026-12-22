"""Korean and English output must say the same things and stay in step."""

from __future__ import annotations

import ast
import json
import re
import threading
from importlib import resources
from pathlib import Path
from typing import Any

import pytest
import yaml
from conftest import StaticProbe, good_cert, good_hello
from test_scan_report import scan, weak_site
from typer.testing import CliRunner

from webposture.checks import load_checks
from webposture.cli import app
from webposture.exit_codes import ExitCode
from webposture.i18n import (
    ENV_VAR,
    detect_language,
    localize,
    parse_language,
    set_language,
    tr,
    use_language,
)
from webposture.models import Severity, Status, severity_label, status_label
from webposture.ownership.store import DomainStore
from webposture.report.remediation import SERVERS, load_remediations
from webposture.report.render import render_json, render_markdown

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "src" / "webposture"
HANGUL = re.compile(r"[\uac00-\ud7a3]")
runner = CliRunner()

__all__ = ["StaticProbe", "good_cert", "good_hello"]


# --- choosing the language -------------------------------------------------------------


@pytest.mark.parametrize(
    ("environ", "expected"),
    [
        ({}, "en"),
        ({"LANG": "ko_KR.UTF-8"}, "ko"),
        ({"LANG": "en_US.UTF-8"}, "en"),
        ({"LANG": "C"}, "en"),
        ({"LANG": "ja_JP.UTF-8"}, "en"),
        ({"LC_ALL": "en_US.UTF-8", "LANG": "ko_KR.UTF-8"}, "en"),
        ({"LC_MESSAGES": "ko_KR.UTF-8", "LANG": "en_US.UTF-8"}, "ko"),
        ({ENV_VAR: "en", "LANG": "ko_KR.UTF-8"}, "en"),
        ({ENV_VAR: "ko", "LANG": "en_US.UTF-8"}, "ko"),
        ({ENV_VAR: "nonsense", "LANG": "ko_KR.UTF-8"}, "ko"),
    ],
)
def test_language_comes_from_the_variable_then_the_locale(
    environ: dict[str, str], expected: str
) -> None:
    assert detect_language(environ) == expected


def test_language_names() -> None:
    assert parse_language("KO") == "ko"
    assert parse_language("en-US") == "en"
    assert parse_language("fr") is None


def test_tr_follows_the_current_language(english: None) -> None:
    assert tr("취약", "Fail") == "Fail"
    set_language("ko")
    assert tr("취약", "Fail") == "취약"


def test_use_language_is_for_one_thread_only() -> None:
    """The MCP server answers overlapping calls in different languages."""
    seen: dict[str, str] = {}
    entered = threading.Event()
    release = threading.Event()

    def english_call() -> None:
        with use_language("en"):
            entered.set()
            release.wait(timeout=5)
            seen["thread"] = tr("취약", "Fail")

    worker = threading.Thread(target=english_call)
    worker.start()
    assert entered.wait(timeout=5)
    seen["main"] = tr("취약", "Fail")
    release.set()
    worker.join(timeout=5)

    assert seen == {"thread": "Fail", "main": "취약"}
    with use_language("en"):
        assert tr("취약", "Fail") == "Fail"
        with use_language(None):
            assert tr("취약", "Fail") == "Fail"
    assert tr("취약", "Fail") == "취약"


def test_localize_folds_english_keys() -> None:
    data = {"title": "제목", "title_en": "Title", "id": "X", "items": [{"a": "가", "a_en": "A"}]}
    assert localize(data, "ko") == {"title": "제목", "id": "X", "items": [{"a": "가"}]}
    assert localize(data, "en") == {"title": "Title", "id": "X", "items": [{"a": "A"}]}


# --- sentences in the code -------------------------------------------------------------


def _modules() -> list[Path]:
    return sorted(SOURCE.rglob("*.py"))


def _docstrings(tree: ast.AST) -> set[int]:
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            found.add(id(node.value))
    return found


def _placeholders(node: ast.expr) -> set[str]:
    """Names of the values an f-string puts into the sentence, helper functions aside."""
    names: set[str] = set()
    helpers: set[str] = set()
    for value in (part for part in ast.walk(node) if isinstance(part, ast.FormattedValue)):
        for part in ast.walk(value):
            if isinstance(part, ast.Name):
                names.add(part.id)
            if isinstance(part, ast.Call) and isinstance(part.func, ast.Name):
                helpers.add(part.func.id)
    return names - helpers


def _has_hangul(node: ast.AST) -> bool:
    return any(
        isinstance(part, ast.Constant) and isinstance(part.value, str) and HANGUL.search(part.value)
        for part in ast.walk(node)
    )


def test_every_korean_sentence_in_the_code_has_an_english_one() -> None:
    problems = []
    calls = 0
    for path in _modules():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        inside: set[int] = set()
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and getattr(node.func, "id", None) == "tr"):
                continue
            calls += 1
            where = f"{path.relative_to(ROOT)}:{node.lineno}"
            korean, english = node.args
            inside.update(id(part) for part in ast.walk(node))
            if _has_hangul(english):
                problems.append(f"{where}: Korean in the English sentence")
            if _placeholders(korean) != _placeholders(english):
                problems.append(f"{where}: the two sentences use different values")
        skip = inside | _docstrings(tree)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and HANGUL.search(node.value)
                and id(node) not in skip
            ):
                problems.append(f"{path.relative_to(ROOT)}:{node.lineno}: Korean outside tr()")
    assert problems == []
    assert calls > 150


def test_labels_exist_in_both_languages(english: None) -> None:
    for status in Status:
        assert not HANGUL.search(status_label(status))
    for severity in Severity:
        assert not HANGUL.search(severity_label(severity))
    set_language("ko")
    assert status_label(Status.FAIL) == "취약"
    assert severity_label(Severity.HIGH) == "상"


# --- data files ------------------------------------------------------------------------


def _yaml(name: str) -> Any:
    text = resources.files("webposture.standards").joinpath(name).read_text("utf-8")
    return yaml.safe_load(text)


def _untranslated(data: Any, where: str) -> list[str]:
    """Keys whose value holds Korean but have no ``_en`` twin, and twins that hold Korean."""
    problems = []
    if isinstance(data, list):
        for index, item in enumerate(data):
            problems += _untranslated(item, f"{where}[{index}]")
    elif isinstance(data, dict):
        for key, value in data.items():
            here = f"{where}.{key}"
            if str(key).endswith("_en"):
                if HANGUL.search(json.dumps(value, ensure_ascii=False)):
                    problems.append(f"{here}: Korean in the English text")
                if str(key)[:-3] not in data:
                    problems.append(f"{here}: no Korean text for it")
            elif isinstance(value, str | dict) and f"{key}_en" in data:
                continue
            elif isinstance(value, str):
                if HANGUL.search(value):
                    problems.append(f"{here}: no English text")
            else:
                problems += _untranslated(value, here)
    return problems


@pytest.mark.parametrize(
    "name",
    ["checks.yaml", "remediation.yaml", "kisa_web.yaml", "isms_p.yaml", "pqc_timeline.yaml"],
)
def test_data_files_carry_both_languages(name: str) -> None:
    assert _untranslated(_yaml(name), name) == []


def test_item_names_cover_the_same_codes() -> None:
    for name in ("kisa_web.yaml", "isms_p.yaml"):
        data = _yaml(name)
        assert set(data["items"]) == set(data["items_en"])


def _directives(code: str) -> list[str]:
    return [line for line in code.splitlines() if not line.strip().startswith("#")]


def test_english_configuration_examples_differ_only_in_comments() -> None:
    for key, item in _yaml("remediation.yaml")["items"].items():
        for server, _, _ in SERVERS:
            english = item.get(f"{server}_en")
            if english is None:
                assert not HANGUL.search(item.get(server) or ""), f"{key}.{server}"
                continue
            assert _directives(english) == _directives(item[server]), f"{key}.{server}"
            assert english.count("\n") == item[server].count("\n"), f"{key}.{server}"


def test_checks_and_fixes_read_in_english(english: None) -> None:
    for spec in load_checks().values():
        assert not HANGUL.search(spec.title + spec.pass_criteria), spec.id
    for key, remediation in load_remediations().items():
        text = remediation.action + (remediation.note or "")
        text += "".join(example.code for example in remediation.examples())
        assert not HANGUL.search(text), key
    set_language("ko")
    assert load_checks()["TLS-01"].title == "HTTPS 강제"


# --- report templates ------------------------------------------------------------------

TAG = re.compile(r"\{%-?\s*(.*?)\s*[-+]?%\}|\{\{\s*(.*?)\s*\}\}")


def _template(language: str) -> str:
    path = SOURCE / "report" / "templates" / language / "report.md.j2"
    return re.sub(r"\{#.*?#\}", "", path.read_text(encoding="utf-8"), flags=re.DOTALL)


def test_templates_have_the_same_logic_and_layout() -> None:
    korean, english = _template("ko"), _template("en")
    assert TAG.findall(korean) == TAG.findall(english)

    def layout(text: str) -> list[str]:
        marks = []
        for line in text.splitlines():
            if match := re.match(r"(#+) ", line):
                marks.append(match.group(1))
            elif line.startswith("|"):
                marks.append(f"row{line.count('|')}")
            elif line.startswith(("- ", "> ")):
                marks.append(line[0])
        return marks

    assert layout(korean) == layout(english)
    assert not HANGUL.search(english)


# --- whole reports and commands --------------------------------------------------------


def test_english_report_has_no_korean(store: DomainStore, english: None) -> None:
    report = scan(store, weak_site)
    assert report.language == "en"
    markdown = render_markdown(report)
    assert markdown.startswith("# Security check results for example.com")
    assert not HANGUL.search(markdown)
    assert not HANGUL.search(render_json(report))


def test_json_codes_are_the_same_in_both_languages(store: DomainStore) -> None:
    korean = json.loads(render_json(scan(store, weak_site)))
    set_language("en")
    english = json.loads(render_json(scan(store, weak_site)))
    assert (korean["language"], english["language"]) == ("ko", "en")

    def codes(data: dict[str, Any]) -> list[tuple[str, str, str]]:
        return [(item["id"], item["status"], item["severity"]) for item in data["findings"]]

    assert codes(korean) == codes(english)
    assert {status for _, status, _ in codes(korean)} <= {member.value for member in Status}
    assert korean["findings"][0]["summary"] != english["findings"][0]["summary"]


def test_lang_option_switches_command_output() -> None:
    korean = runner.invoke(app, ["explain", "TLS-07", "--lang", "ko"])
    assert korean.exit_code == ExitCode.OK
    assert "조치 방법:" in korean.stdout

    english = runner.invoke(app, ["explain", "TLS-07", "--lang", "en"])
    assert english.exit_code == ExitCode.OK
    assert "Pass criterion:" in english.stdout and "Fix:" in english.stdout
    assert not HANGUL.search(english.stdout)

    before = runner.invoke(app, ["--lang", "en", "explain", "PQC-01"])
    assert "Severity: High" in before.stdout


def test_every_check_explains_itself_in_english() -> None:
    for check_id in load_checks():
        result = runner.invoke(app, ["explain", check_id, "--lang", "en"])
        assert result.exit_code == ExitCode.OK
        assert not HANGUL.search(result.stdout), check_id


def test_unverified_domain_is_refused_in_english(home: Path) -> None:
    result = runner.invoke(app, ["scan", "example.com", "--lang", "en"])
    assert result.exit_code == ExitCode.NOT_VERIFIED
    assert "Nothing was scanned." in result.output
    assert "There is no way to skip verification." in result.output
    assert not HANGUL.search(result.output)


def test_unknown_language_is_rejected() -> None:
    result = runner.invoke(app, ["explain", "TLS-07", "--lang", "fr"])
    assert result.exit_code != ExitCode.OK

"""The HTML report, the comparison with an earlier result and the ``report`` command."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from datetime import timedelta
from html.parser import HTMLParser
from importlib import resources
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import verified_target
from markupsafe import Markup
from sample import HTML_SAMPLE_PATHS, build_sample_html
from test_scan_report import good_site, probe_set, scan, weak_site
from typer.testing import CliRunner

import webposture.cli
import webposture.scan
from webposture.checks import load_checks
from webposture.cli import app
from webposture.exit_codes import ExitCode
from webposture.i18n import Language, set_language
from webposture.models import Report, Status
from webposture.ownership.guard import VerifiedTarget
from webposture.ownership.store import DomainStore
from webposture.report.html import (
    Change,
    ComparisonError,
    bar_segments,
    clean,
    compare,
    evidence,
    guide,
    isms_rows,
    kisa_coverage,
    kisa_rows,
    render_html,
    rich,
    style_hash,
)
from webposture.report.load import ResultFileError, load_result
from webposture.report.render import render_json

runner = CliRunner()
HANGUL = re.compile(r"[\uac00-\ud7a3]")
TEMPLATE = (
    Path(__file__).resolve().parents[2]
    / "src"
    / "webposture"
    / "report"
    / "templates"
    / "report.html.j2"
)


class _Page(HTMLParser):
    """Collects what a test needs to know about the page's structure."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.attributes: list[tuple[str, str, str | None]] = []
        self.ids: list[str] = []
        self.open: list[str] = []
        self.text: list[str] = []
        self.style = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        if tag not in {"meta", "br", "rect"}:
            self.open.append(tag)
        for name, value in attrs:
            self.attributes.append((tag, name, value))
            if name == "id" and value:
                self.ids.append(value)

    def handle_endtag(self, tag: str) -> None:
        if tag in {"meta", "br", "rect"}:
            return
        assert self.open and self.open[-1] == tag, f"</{tag}> closes <{self.open[-1:]}>"
        self.open.pop()

    def handle_data(self, data: str) -> None:
        if self.open and self.open[-1] == "style":
            self.style += data
        else:
            self.text.append(data)


def parse(html: str) -> _Page:
    page = _Page()
    page.feed(html)
    page.close()
    assert page.open == []
    return page


def earlier(report: Report, days: int = 7) -> Report:
    return report.model_copy(update={"scanned_at": report.scanned_at - timedelta(days=days)})


# --- the document itself ---------------------------------------------------------------


def test_html_is_one_self_contained_document(store: DomainStore) -> None:
    html = render_html(scan(store, weak_site))
    assert html.startswith('<!DOCTYPE html>\n<html lang="ko">')
    assert html.endswith("</html>\n")
    page = parse(html)
    # Nothing that runs, and nothing that is fetched.
    assert not {"script", "iframe", "img", "link", "object", "embed", "form"} & set(page.tags)
    for tag, name, value in page.attributes:
        assert not name.startswith("on"), (tag, name)
        assert name not in {"style", "src", "srcset"}, (tag, name)
        if name == "href":
            assert value and value.startswith("#"), value
    # Every link inside the page leads somewhere.
    targets = {value[1:] for _, name, value in page.attributes if name == "href" and value}
    assert targets <= set(page.ids)
    assert len(page.ids) == len(set(page.ids))


def test_content_security_policy_allows_only_the_page_s_own_style(store: DomainStore) -> None:
    html = render_html(scan(store, good_site))
    page = parse(html)
    policy = next(
        value
        for tag, name, value in page.attributes
        if tag == "meta" and name == "content" and value and "default-src" in value
    )
    digest = base64.b64encode(hashlib.sha256(page.style.encode()).digest()).decode()
    assert digest == style_hash()
    assert policy == (
        f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    )
    css = resources.files("webposture.report").joinpath("templates/report.css").read_text("utf-8")
    assert page.style == css
    assert "url(" not in css and "@import" not in css


def test_html_has_every_section_and_every_check(store: DomainStore) -> None:
    report = scan(store, weak_site)
    html = render_html(report)
    page = parse(html)
    for anchor in ("overview", "summary", "kisa", "isms-p", "details", "plan", "pqc", "appendix"):
        assert anchor in page.ids
    assert "comparison" not in page.ids
    assert [check_id for check_id in page.ids if check_id in load_checks()] == [
        finding.id for finding in report.findings
    ]
    assert "<h1>example.com 웹 보안 점검 결과보고서</h1>" in html
    assert '<h2 id="kisa">3. KISA 가이드 항목별 결과</h2>' in html
    assert "2027-01-04 10:45 (KST)" in html
    assert "분석·평가 수행자가 최종 결정한다고 밝히고 있습니다(가이드 2쪽)" in html
    # The cells a reviewer fills in: two in the overview and five per failed check.
    failed = sum(1 for finding in report.findings if finding.status is Status.FAIL)
    editable = [tag for tag, name, _ in page.attributes if name == "contenteditable"]
    assert failed > 0 and len(editable) == 2 + 5 * failed
    # The requests of the scan are all listed, for matching against the access log.
    assert html.count('<td class="mono nowrap">') == len(report.requests)


def test_a_report_without_failures_has_no_plan_table(store: DomainStore) -> None:
    report = scan(store, good_site)
    assert not [finding for finding in report.findings if finding.status is Status.FAIL]
    html = render_html(report)
    assert "취약으로 판정한 항목이 없습니다." in html
    assert "취약으로 판정한 항목이 없어 조치할 항목이 없습니다." in html
    assert 'class="plan"' not in html


def test_a_subdomain_shows_the_verified_domain(store: DomainStore) -> None:
    html = render_html(scan(store, good_site, host="www.example.com"))
    assert "<code>www.example.com</code> (소유를 인증한 도메인 <code>example.com</code>)" in html


# --- text from the scanned server --------------------------------------------------------


def test_hostile_header_values_are_escaped(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers=[
                ("server", "x/1.0 <img src=x onerror=alert(1)> </td><script>alert(2)</script>"),
                ("set-cookie", '"><svg onload=alert(3)>=1'),
                ("referrer-policy", 'bogus" onmouseover="alert(4)'),
            ],
        )

    html = render_html(scan(store, handler))
    page = parse(html)
    assert "script" not in page.tags and "img" not in page.tags
    assert page.tags.count("svg") <= 1  # the summary bar only
    assert "<img" not in html and "<script" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    for _, name, _ in page.attributes:
        assert not name.startswith("on")


def test_rich_adds_code_elements_and_nothing_else() -> None:
    assert rich("값 `a<b>` & `c`") == Markup("값 <code>a&lt;b&gt;</code> &amp; <code>c</code>")
    assert rich("<b>굵게</b>") == Markup("&lt;b&gt;굵게&lt;/b&gt;")
    assert rich("짝이 없는 ` 하나") == Markup("짝이 없는 ` 하나")


def test_clean_shows_characters_that_would_hide_or_reorder_text() -> None:
    assert clean("a\u202eb\u200bc\x07d\x9be") == "a\\u202eb\\u200bc\\u0007d\\u009be"
    assert clean("줄\n바꿈\t탭") == "줄\n바꿈\t탭"


def test_evidence_rows_keep_the_names_of_the_json(store: DomainStore) -> None:
    report = scan(store, weak_site)
    banner = next(finding for finding in report.findings if finding.id == "HDR-05")
    assert evidence(banner) == [("server", "nginx/1.18.0")]
    versions = next(finding for finding in report.findings if finding.id == "TLS-02")
    name, value = evidence(versions)[0]
    assert name == "versions" and "TLS 1.3: 예" in value


# --- the KISA guide and ISMS-P -----------------------------------------------------------


def test_guide_data_is_complete() -> None:
    data = guide()
    areas = {area["id"]: area for area in data["areas"]}
    assert len(areas["web_service"]["codes"]) == 26
    assert len(areas["web_application"]["codes"]) == 21
    codes = [code for area in data["areas"] for code in area["codes"]]
    assert len(codes) == len(set(codes)) == 47
    # Two items outside the web chapters are recorded for the zone transfer check alone.
    others = [code for area in data["other_areas"] for code in area["codes"]]
    assert others == ["U-50", "W-25"]
    assert set(codes) | set(others) == set(data["items"]) == set(data["importance"])
    assert set(data["importance"].values()) <= {"high", "medium", "low"}
    # The guide rates every web application item "high".
    assert {data["importance"][code] for code in areas["web_application"]["codes"]} == {"high"}
    assert (data["importance"]["WEB-16"], data["importance"]["WEB-20"]) == ("medium", "high")
    # Every item of the guide is described: where it starts, what the guide asks, and how
    # it is confirmed. An item a check points at also says how far that check goes.
    used = {
        code for spec in load_checks().values() for code in (*spec.kisa_web, *spec.kisa_web_related)
    }
    assert set(data["details"]) == set(data["items"])
    assert used <= set(data["details"])
    assert set(data["methods"]) == {"outside", "active", "account", "inside"}
    for code, detail in data["details"].items():
        assert detail["page"] > 0 and detail["criterion"], code
        assert bool(detail.get("scope")) == (code in used), code
        if code in codes:
            assert detail["method"] in data["methods"], code
            assert detail["how"], code
    # A check judges an item either from outside or by an active test. Those are exactly the
    # items sorted as "outside" or "active"; the two methods are kept apart below.
    judged = {code for spec in load_checks().values() for code in spec.kisa_web}
    outside = {code for code in codes if data["details"][code]["method"] == "outside"}
    active = {code for code in codes if data["details"][code]["method"] == "active"}
    assert outside | active == judged & set(codes)
    assert len(outside) == 13
    assert len(active) == 5
    sorted_as = [data["details"][code]["method"] for code in codes]
    assert {name: sorted_as.count(name) for name in data["methods"]} == {
        "outside": 13,
        "active": 5,
        "account": 10,
        "inside": 19,
    }
    # The pages follow the guide: chapter 3 runs from 274, chapter 10 from 679.
    pages = [data["details"][code]["page"] for code in codes]
    assert pages == sorted(pages) and (pages[0], pages[26]) == (274, 679)


def test_kisa_rows_follow_the_guide_and_judge_by_direct_checks(store: DomainStore) -> None:
    rows = {row.code: row for row in kisa_rows(scan(store, weak_site))}
    assert list(rows) == ["WEB-16", "WEB-20", "WEB-21", "IL", "XS", "CF", "SN", "CC"]
    # weak_site answers plain HTTP without a redirect and shows its version.
    assert [finding.id for finding in rows["WEB-21"].direct] == ["TLS-01"]
    assert rows["WEB-21"].verdict.code == "fail"
    assert [finding.id for finding in rows["WEB-16"].direct] == ["HDR-05"]
    assert rows["WEB-16"].verdict.code == "fail"
    assert (rows["WEB-16"].importance, rows["WEB-16"].page) == ("중", 316)
    # "SSL/TLS enabled" is judged by TLS-09 alone. How well TLS is set up is only related.
    assert [finding.id for finding in rows["WEB-20"].direct] == ["TLS-09"]
    assert [finding.id for finding in rows["WEB-20"].related] == [
        "TLS-02",
        "TLS-03",
        "TLS-04",
        "TLS-05",
    ]
    assert rows["WEB-20"].verdict.code == "pass"
    # An item with a verdict needs no "how to confirm"; one that is only related gets it.
    assert rows["WEB-20"].how is None and rows["WEB-21"].how is None
    assert rows["XS"].direct == () and rows["XS"].how is not None
    assert "취약점 진단" in rows["XS"].how
    assert rows["SN"].area == "Web Application(웹)" and rows["SN"].importance == "상"

    good = {row.code: row for row in kisa_rows(scan(store, good_site))}
    assert good["WEB-21"].verdict.code == "pass"
    assert good["WEB-21"].verdict.label == "점검 범위에서 양호"


def test_an_unknown_guide_code_from_an_older_result_is_still_listed(store: DomainStore) -> None:
    report = scan(store, good_site)
    report.findings[0].kisa_web = ["CI-17"]
    rows = kisa_rows(report)
    assert rows[-1].code == "CI-17" and rows[-1].name == "" and rows[-1].page is None
    assert "CI-17" in render_html(report)


def test_coverage_names_what_the_scan_does_not_judge(store: DomainStore) -> None:
    service, application = kisa_coverage(scan(store, weak_site))
    assert (service.chapter, service.total, service.covered) == (
        3,
        26,
        ("WEB-16", "WEB-20", "WEB-21"),
    )
    assert len(service.uncovered) == 23
    assert (application.total, application.covered) == (21, ("IL", "XS", "CF", "SN", "CC"))
    by_code = {item.code: item for item in application.uncovered}
    injection = by_code["SI"]
    assert (injection.name, injection.importance, injection.page) == ("SQL 인젝션", "상", 693)
    assert injection.method == "능동 시험(입력값 조작)"
    assert injection.criterion and injection.how and "SQL" in injection.how
    assert by_code["IN"].method == "능동 시험(계정 필요)"
    assert {item.code: item.method for item in service.uncovered}["WEB-09"] == "서버 내부 확인"
    # Every item the scan leaves out says how it is confirmed.
    for item in (*service.uncovered, *application.uncovered):
        assert item.page and item.criterion and item.method and item.how, item.code
    html = render_html(scan(store, weak_site))
    assert "<th>확인 방식</th><th>확인 방법</th>" in html
    assert "ps -eo user,comm" in html
    assert "직접 확인하는 방법" in html
    assert "3장 웹 서비스: 26개 항목 가운데 23개를 다루지 않음" in html
    assert "10장 Web Application(웹): 21개 항목 가운데 16개를 다루지 않음" in html


def test_isms_rows_count_verdicts_per_control(store: DomainStore) -> None:
    report = scan(store, weak_site)
    rows = isms_rows(report)
    assert [row.number for row in rows] == ["2.7.1", "2.7.2", "2.10.3"]
    assert sum(sum(row.counts.values()) for row in rows) == len(report.findings)
    assert rows[0].name == "암호정책 적용"


def test_bar_segments_fill_the_bar_exactly() -> None:
    counts = {"fail": 1, "pass": 16, "unknown": 0, "not_applicable": 3}
    segments = bar_segments(counts)
    assert [status for status, _, _ in segments] == ["fail", "pass", "not_applicable"]
    assert segments[0][1] == 0
    assert sum(width for _, _, width in segments) == 1000
    assert bar_segments({"fail": 0, "pass": 0, "unknown": 0, "not_applicable": 0}) == []


# --- comparison with an earlier result ---------------------------------------------------


def test_compare_says_what_was_fixed_and_what_was_not(store: DomainStore) -> None:
    before = earlier(scan(store, weak_site))
    after = scan(store, good_site)
    comparison = compare(after, before)
    changes = {row.id: row.change for row in comparison.rows}
    assert changes["TLS-01"] is Change.RESOLVED
    assert changes["HDR-02"] is Change.STILL_PASSING
    assert comparison.counts["resolved"] >= 5
    assert comparison.counts["regressed"] == 0
    assert comparison.same_criteria

    back = compare(scan(store, weak_site), earlier(scan(store, good_site)))
    assert {row.id: row.change for row in back.rows}["TLS-01"] is Change.REGRESSED


def test_compare_handles_checks_only_one_result_has(store: DomainStore) -> None:
    before = earlier(scan(store, weak_site))
    removed = before.findings.pop(0)
    after = scan(store, weak_site)
    extra = after.findings.pop(1)
    before.tool_version = "0.1.0"
    comparison = compare(after, before)
    by_id = {row.id: row for row in comparison.rows}
    assert by_id[removed.id].change is Change.NEW_CHECK and by_id[removed.id].before is None
    assert by_id[extra.id].change is Change.REMOVED_CHECK and by_id[extra.id].after is None
    assert not comparison.same_criteria
    html = render_html(after, before)
    assert "두 점검의 도구 버전이나 점검 기준이 다릅니다." in html
    parse(html)


def test_compare_refuses_another_host_and_the_wrong_order(store: DomainStore) -> None:
    report = scan(store, good_site)
    with pytest.raises(ComparisonError, match="같은 호스트"):
        compare(report, earlier(scan(store, good_site, host="www.example.com")))
    with pytest.raises(ComparisonError, match="먼저 점검한 결과"):
        compare(report, report)


def test_html_with_a_baseline_gains_the_comparison_section(store: DomainStore) -> None:
    html = render_html(scan(store, good_site), earlier(scan(store, weak_site)))
    page = parse(html)
    assert "comparison" in page.ids
    assert '<h2 id="comparison">3. 이전 점검과 비교</h2>' in html
    assert '<h2 id="kisa">4. KISA 가이드 항목별 결과</h2>' in html
    assert "2026-12-28 10:45 (KST)에 수행한 이전 점검 결과와 비교했습니다." in html
    assert '<span class="badge c-resolved">조치됨</span>' in html


# --- both languages ----------------------------------------------------------------------


def test_english_html_has_no_korean(store: DomainStore, english: None) -> None:
    html = render_html(scan(store, weak_site), earlier(scan(store, good_site)))
    assert '<html lang="en">' in html
    assert "<h1>Web security check report for example.com</h1>" in html
    assert "2027-01-04 01:45 (UTC)" in html
    assert not HANGUL.search(html)
    parse(html)


_STRING = r'"((?:[^"\\]|\\.)*)"'
TR_CALL = re.compile(rf"\btr\({_STRING},\s*{_STRING}\)")
PLACEHOLDER = re.compile(r"%(?:\((\w+)\))?[sd]")


def test_template_sentences_exist_in_both_languages() -> None:
    text = re.sub(r"\{#.*?#\}", "", TEMPLATE.read_text(encoding="utf-8"), flags=re.DOTALL)
    calls = TR_CALL.findall(text)
    assert len(calls) > 120
    assert len(re.findall(r"\btr\(", text)) == len(calls), "a tr() call the test cannot read"
    for korean, english in calls:
        assert not HANGUL.search(english), english
        assert HANGUL.search(korean) or korean == english, korean
        # Same values, in the same order unless they are named.
        named = [match.group(1) for match in PLACEHOLDER.finditer(korean)]
        if any(named):
            assert all(named)
            assert sorted(named) == sorted(m.group(1) for m in PLACEHOLDER.finditer(english))
        else:
            assert PLACEHOLDER.findall(korean) == PLACEHOLDER.findall(english), korean
            assert [m.group() for m in PLACEHOLDER.finditer(korean)] == [
                m.group() for m in PLACEHOLDER.finditer(english)
            ], korean
        assert korean.count("%") == len(PLACEHOLDER.findall(korean)), korean
        assert english.count("%") == len(PLACEHOLDER.findall(english)), english
    # Korean outside tr() would show up in the English report.
    outside = TR_CALL.sub("", text)
    assert not HANGUL.search(outside)


# --- saved results -----------------------------------------------------------------------


def test_load_result_reads_what_scan_wrote(store: DomainStore, tmp_path: Path) -> None:
    report = scan(store, weak_site)
    path = tmp_path / "result.json"
    path.write_text(render_json(report), encoding="utf-8")
    assert load_result(path) == report


def test_load_result_reads_the_labels_of_results_before_0_2(
    store: DomainStore, tmp_path: Path
) -> None:
    data: dict[str, Any] = json.loads(render_json(scan(store, weak_site)))
    labels = {"pass": "양호", "fail": "취약", "not_applicable": "해당 없음", "unknown": "점검 불가"}
    for finding in data["findings"]:
        finding["status"] = labels[finding["status"]]
        finding["severity"] = {"high": "상", "medium": "중", "low": "하"}[finding["severity"]]
    for key in ("language", "cdn", "standards_version"):
        data.pop(key, None)
    path = tmp_path / "old.json"
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    loaded = load_result(path)
    assert [finding.status for finding in loaded.findings] == [
        finding.status for finding in scan(store, weak_site).findings
    ]
    assert loaded.language == "ko"


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("# 리포트", "JSON 파일이 아닙니다"),
        ("[1, 2]", "webposture 점검 결과가 아닙니다"),
        ('{"host": "example.com"}', "webposture 점검 결과가 아닙니다"),
        ('{"host": "example.com", "findings": [{"id": "X"}]}', "형식을 읽을 수 없습니다"),
    ],
)
def test_load_result_says_why_a_file_cannot_be_used(
    tmp_path: Path, content: str, message: str
) -> None:
    path = tmp_path / "result.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ResultFileError, match=message):
        load_result(path)
    with pytest.raises(ResultFileError, match="읽지 못했습니다"):
        load_result(tmp_path / "missing.json")


# --- commands ----------------------------------------------------------------------------


@pytest.fixture
def cli(store: DomainStore, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[httpx.Request]:
    """``webposture scan`` against ``weak_site``, with in-memory DNS, in a temporary folder."""
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return weak_site(request)

    def fake_require_verified(host: str, *, store: DomainStore) -> VerifiedTarget:
        return verified_target(store, host)

    monkeypatch.setattr(webposture.cli, "require_verified", fake_require_verified)
    monkeypatch.setattr(webposture.scan, "default_probes", lambda: probe_set(handler))
    monkeypatch.chdir(tmp_path)
    return sent


def save(tmp_path: Path, name: str, report: Report) -> Path:
    path = tmp_path / name
    path.write_text(render_json(report), encoding="utf-8")
    return path


def test_cli_scan_writes_report_html(cli: list[httpx.Request], tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", "example.com", "--format", "html"])
    assert result.exit_code == ExitCode.OK, result.output
    assert "리포트: report.html" in result.stdout
    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert html.startswith("<!DOCTYPE html>")
    parse(html)


def test_cli_scan_html_with_a_baseline(
    cli: list[httpx.Request], store: DomainStore, tmp_path: Path
) -> None:
    # The command stamps the scan with the real time, so the baseline has to be long ago.
    before = earlier(scan(store, good_site), days=3650)
    save(tmp_path, "before.json", before)
    result = runner.invoke(
        app, ["scan", "example.com", "--format", "html", "--baseline", "before.json", "-o", "-"]
    )
    assert result.exit_code == ExitCode.OK, result.output
    assert '<h2 id="comparison">3. 이전 점검과 비교</h2>' in result.stdout
    assert '<span class="badge c-regressed">새로 취약</span>' in result.stdout


def test_cli_a_baseline_that_cannot_be_used_stops_the_scan_before_any_request(
    cli: list[httpx.Request], store: DomainStore, tmp_path: Path
) -> None:
    save(tmp_path, "other.json", earlier(scan(store, good_site, host="www.example.com")))
    (tmp_path / "broken.json").write_text("{", encoding="utf-8")
    save(tmp_path, "before.json", earlier(scan(store, good_site)))
    cli.clear()

    other = runner.invoke(
        app, ["scan", "example.com", "--format", "html", "--baseline", "other.json"]
    )
    assert other.exit_code == ExitCode.SCAN_FAILED
    assert "www.example.com의 점검 결과입니다" in other.stderr

    broken = runner.invoke(
        app, ["scan", "example.com", "--format", "html", "--baseline", "broken.json"]
    )
    assert broken.exit_code == ExitCode.SCAN_FAILED
    assert "JSON 파일이 아닙니다" in broken.stderr

    markdown = runner.invoke(app, ["scan", "example.com", "--baseline", "before.json"])
    assert markdown.exit_code == ExitCode.SCAN_FAILED
    assert "--format html과 함께 사용합니다" in markdown.stderr

    assert cli == []
    assert not (tmp_path / "report.html").exists() and not (tmp_path / "report.md").exists()


def test_cli_report_renders_a_saved_result_without_the_network(
    store: DomainStore, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def explode(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("the report command must not scan or verify")

    monkeypatch.setattr(webposture.cli, "require_verified", explode)
    monkeypatch.setattr(webposture.scan, "default_probes", explode)
    monkeypatch.chdir(tmp_path)
    report = scan(store, weak_site)
    save(tmp_path, "after.json", report)
    save(tmp_path, "before.json", earlier(scan(store, good_site)))

    result = runner.invoke(app, ["report", "after.json"])
    assert result.exit_code == ExitCode.OK, result.output
    assert "리포트: report.html" in result.stdout
    assert (tmp_path / "report.html").read_text(encoding="utf-8") == render_html(report)

    compared = runner.invoke(
        app, ["report", "after.json", "--baseline", "before.json", "-o", "follow-up.html"]
    )
    assert compared.exit_code == ExitCode.OK, compared.output
    assert 'id="comparison"' in (tmp_path / "follow-up.html").read_text(encoding="utf-8")

    markdown = runner.invoke(app, ["report", "after.json", "--format", "md", "-o", "-"])
    assert markdown.exit_code == ExitCode.OK
    assert markdown.stdout.startswith("# example.com 보안 점검 결과")

    refused = runner.invoke(app, ["report", "after.json", "--format", "json"])
    assert refused.exit_code == ExitCode.SCAN_FAILED
    missing = runner.invoke(app, ["report", "nothing.json"])
    assert missing.exit_code == ExitCode.SCAN_FAILED
    assert "읽지 못했습니다" in missing.stderr


def test_cli_report_is_written_in_the_language_of_the_result(
    store: DomainStore, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    set_language("en")
    save(tmp_path, "english.json", scan(store, weak_site))
    set_language("ko")
    result = runner.invoke(app, ["report", "english.json", "-o", "-", "--lang", "ko"])
    assert result.exit_code == ExitCode.OK, result.output
    assert '<html lang="en">' in result.stdout
    assert not HANGUL.search(result.stdout)


# --- the sample in docs/ -----------------------------------------------------------------


@pytest.mark.parametrize("language", ["ko", "en"])
def test_sample_html_report_is_up_to_date(store: DomainStore, language: Language) -> None:
    set_language(language)
    path = HTML_SAMPLE_PATHS[language]
    html = build_sample_html(store)
    if os.environ.get("WEBPOSTURE_UPDATE_SAMPLE"):
        path.write_text(html, encoding="utf-8")
    assert path.read_text(encoding="utf-8") == html, (
        f"docs/{path.name} is stale. Run with WEBPOSTURE_UPDATE_SAMPLE=1 to refresh it."
    )
    page = parse(html)
    assert "comparison" in page.ids

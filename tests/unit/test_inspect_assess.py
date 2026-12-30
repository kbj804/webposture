"""``webposture inspect``, the assessment worksheet and their place in the HTML report."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml
from sample import sample_report
from serverside_helpers import write
from test_serverside_tomcat import build as build_tomcat
from typer.testing import CliRunner

from webposture.assessment import (
    ASSESSMENT_KIND,
    AssessmentFileError,
    load_assessment,
    render_worksheet,
    worksheet_codes,
)
from webposture.cli import app
from webposture.exit_codes import ExitCode
from webposture.i18n import set_language
from webposture.models import Report
from webposture.ownership.store import DomainStore
from webposture.report.html import guide, kisa_coverage, kisa_extra, render_html
from webposture.report.render import render_json
from webposture.serverside import run as run_module
from webposture.serverside.model import (
    GUIDE_TARGETS,
    INSPECTED_CODES,
    Inspection,
    ItemStatus,
    ServerKind,
    combine,
)
from webposture.serverside.run import (
    InspectionFileError,
    item_statuses,
    load_inspection,
    render_inspection,
    run_inspection,
)

runner = CliRunner()
HANGUL = re.compile(r"[\uac00-\ud7a3]")

NGINX = "user www-data;\nevents {}\nhttp { server { root /var/www/html; ssi on; } }"
APACHE = "LoadModule mpm_event_module x.so\nUser www-data\nDocumentRoot /srv/site\n"


IIS_CONFIG = """<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="DefaultAppPool"><processModel identityType="ApplicationPoolIdentity" /></add>
    </applicationPools>
    <sites>
      <site name="Default Web Site" id="1">
        <application path="/">
          <virtualDirectory path="/" physicalPath="C:\\sites\\app" />
        </application>
      </site>
    </sites>
  </system.applicationHost>
  <system.webServer>
    <security>
      <isapiCgiRestriction notListedIsapisAllowed="false" notListedCgisAllowed="false" />
      <requestFiltering allowDoubleEscaping="false">
        <requestLimits maxAllowedContentLength="10485760" />
      </requestFiltering>
    </security>
    <handlers />
  </system.webServer>
</configuration>
"""


@pytest.fixture
def servers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    """One small configuration per server, and no server found anywhere else."""
    monkeypatch.setattr(run_module, "detect", lambda: {})
    return {
        "nginx": write(tmp_path / "nginx" / "nginx.conf", NGINX),
        "apache": write(tmp_path / "apache2" / "apache2.conf", APACHE),
        "tomcat": build_tomcat(tmp_path),
        "iis": write(tmp_path / "iis" / "applicationHost.config", IIS_CONFIG),
    }


def web_codes() -> set[str]:
    return {code for area in guide()["areas"] for code in area["codes"]}


def inspect_all(servers: dict[str, Path]) -> Inspection:
    return run_inspection(
        nginx_config=servers["nginx"],
        apache_config=servers["apache"],
        tomcat_base=servers["tomcat"],
        iis_config=servers["iis"],
        run_binary=False,
        proc=servers["nginx"].parent / "no-proc",
    )


# --- the inspection ----------------------------------------------------------------------


def test_the_inspected_items_are_the_guides_server_side_items() -> None:
    details = guide()["details"]
    inside = {code for code, detail in details.items() if detail.get("method") == "inside"}
    assert set(INSPECTED_CODES) == inside
    assert len(INSPECTED_CODES) == 19
    for names in GUIDE_TARGETS.values():
        assert set(names) <= {"Apache", "Tomcat", "Nginx", "IIS", "JEUS", "WebtoB"}


def test_every_server_gets_a_verdict_on_every_item(servers: dict[str, Path]) -> None:
    inspection = inspect_all(servers)
    assert [server.kind for server in inspection.servers] == list(ServerKind)
    assert len(inspection.verdicts) == 19 * 4
    for kind in ServerKind:
        codes = [verdict.code for verdict in inspection.verdicts if verdict.server is kind]
        assert codes == list(INSPECTED_CODES)
    not_for_nginx = [
        verdict
        for verdict in inspection.verdicts
        if verdict.server is ServerKind.NGINX and verdict.code == "WEB-01"
    ]
    assert not_for_nginx[0].status is ItemStatus.NOT_APPLICABLE
    assert "Tomcat, JEUS" in not_for_nginx[0].summary
    overall = item_statuses(inspection)
    assert overall["WEB-19"] is ItemStatus.FAIL  # nginx has ssi on
    assert overall["WEB-23"] is ItemStatus.NOT_APPLICABLE


def test_the_worst_status_wins() -> None:
    statuses = [ItemStatus.PASS, ItemStatus.NOT_APPLICABLE]
    assert combine(statuses) is ItemStatus.PASS
    assert combine([*statuses, ItemStatus.UNKNOWN]) is ItemStatus.UNKNOWN
    assert combine([*statuses, ItemStatus.UNKNOWN, ItemStatus.REVIEW]) is ItemStatus.REVIEW
    assert combine([*statuses, ItemStatus.REVIEW, ItemStatus.FAIL]) is ItemStatus.FAIL
    assert combine([ItemStatus.NOT_APPLICABLE]) is ItemStatus.NOT_APPLICABLE


def test_an_unreadable_configuration_is_unknown_not_a_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(run_module, "detect", lambda: {})
    broken = write(tmp_path / "nginx.conf", "http { server {")
    inspection = run_inspection(nginx_config=broken, run_binary=False)
    targeted = [v for v in inspection.verdicts if v.status is not ItemStatus.NOT_APPLICABLE]
    assert len(targeted) == 13
    assert {verdict.status for verdict in targeted} == {ItemStatus.UNKNOWN}
    assert len(inspection.notes) == 1 and "nginx.conf" in inspection.notes[0]


def test_only_named_servers_are_inspected_without_detection(tmp_path: Path) -> None:
    main = write(tmp_path / "nginx.conf", NGINX)
    inspection = run_inspection(nginx_config=main, auto=False, run_binary=False)
    assert [server.kind for server in inspection.servers] == [ServerKind.NGINX]
    assert run_inspection(auto=False).servers == ()


def test_an_inspection_survives_being_saved(servers: dict[str, Path], tmp_path: Path) -> None:
    inspection = inspect_all(servers)
    path = tmp_path / "inspection.json"
    path.write_text(render_inspection(inspection), encoding="utf-8")
    assert load_inspection(path) == inspection
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["kind"] == "webposture-inspection"
    assert data["schema_version"] == "0.1"


@pytest.mark.parametrize(
    "text", ["not json", "[]", '{"kind": "something-else"}', '{"kind": "webposture-inspection"}']
)
def test_other_files_are_not_taken_for_an_inspection(tmp_path: Path, text: str) -> None:
    path = write(tmp_path / "x.json", text)
    with pytest.raises(InspectionFileError):
        load_inspection(path)
    with pytest.raises(InspectionFileError):
        load_inspection(tmp_path / "missing.json")


def test_inspect_sends_nothing_over_the_network(servers: dict[str, Path]) -> None:
    # The autouse fixture of conftest.py fails any connection that is not loopback, and
    # the inspection opens none at all: no module under serverside imports a client.
    package = Path(run_module.__file__).parent
    for module in package.glob("*.py"):
        text = module.read_text(encoding="utf-8")
        assert "httpx" not in text and "urllib" not in text and "import ssl" not in text
        assert "socket.create_connection" not in text
    inspect_all(servers)


def test_cli_inspect_writes_the_result_and_prints_what_to_act_on(
    servers: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(
        app, ["inspect", "--nginx", str(servers["nginx"]), "--tomcat", str(servers["tomcat"])]
    )
    assert result.exit_code == ExitCode.OK, result.output
    assert "결과: inspection.json" in result.stdout
    assert "[취약] WEB-19 Nginx" in result.stdout
    saved = load_inspection(tmp_path / "inspection.json")
    assert [server.kind for server in saved.servers] == [ServerKind.NGINX, ServerKind.TOMCAT]
    piped = runner.invoke(app, ["inspect", "--nginx", str(servers["nginx"]), "-o", "-"])
    assert json.loads(piped.stdout)["kind"] == "webposture-inspection"


def test_cli_inspect_says_so_when_no_server_is_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(run_module, "detect", lambda: {})
    result = runner.invoke(app, ["inspect"])
    assert result.exit_code == ExitCode.SCAN_FAILED
    assert "--nginx" in result.stderr
    assert not (tmp_path / "inspection.json").exists()


def test_cli_inspect_needs_no_verified_domain(
    servers: dict[str, Path], home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Nothing is scanned, so the ownership store is not even read.
    monkeypatch.chdir(home)
    result = runner.invoke(app, ["inspect", "--nginx", str(servers["nginx"]), "--no-detect"])
    assert result.exit_code == ExitCode.OK, result.output
    assert not (home / "domains.json").exists()


# --- the worksheet -----------------------------------------------------------------------


def test_the_worksheet_lists_what_the_outside_checks_do_not_judge(store: DomainStore) -> None:
    assert len(worksheet_codes(None)) == 34
    report = sample_report(store)
    judged = {code for finding in report.findings for code in finding.kisa_web}
    codes = worksheet_codes(report)
    assert not judged & set(codes)
    assert len(codes) == 47 - len(judged & web_codes())


@pytest.mark.parametrize(
    ("lang", "phrase"),
    [("ko", "로그인 없이 이용하는 조회 기능"), ("en", "used without logging in")],
)
def test_the_worksheet_asks_about_inquiries_that_need_no_login(lang: str, phrase: str) -> None:
    """Both the authorization item and the repeated-request item ask about them."""
    set_language(lang)
    worksheet = yaml.safe_load(render_worksheet(None, None))
    items = {item["code"]: item for item in worksheet["items"]}
    for code in ("IN", "AU"):
        assert phrase in json.dumps(items[code], ensure_ascii=False)


@pytest.mark.parametrize("language", ["ko", "en"])
def test_a_blank_worksheet_loads_as_no_entries(
    servers: dict[str, Path], tmp_path: Path, language: str
) -> None:
    set_language("ko" if language == "ko" else "en")
    text = render_worksheet(None, inspect_all(servers))
    document = yaml.safe_load(text)
    assert document["kind"] == ASSESSMENT_KIND
    assert len(document["items"]) == 34
    first = document["items"][0]
    assert list(first) == [
        "code", "name", "importance", "criterion", "how", "inspection", "status", "evidence",
    ]  # fmt: skip
    assert "inspection" not in document["items"][-1]  # an application item
    if language == "en":
        assert not HANGUL.search(text)
    path = write(tmp_path / "assessment.yaml", text)
    assert load_assessment(path).entries == ()


def fill(path: Path, entries: dict[str, tuple[str, str]], **top: str) -> Path:
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    document.update(top)
    for item in document["items"]:
        if item["code"] in entries:
            item["status"], item["evidence"] = entries[item["code"]]
    path.write_text(yaml.safe_dump(document, allow_unicode=True, sort_keys=False), "utf-8")
    return path


def test_filled_entries_are_read_in_either_language(tmp_path: Path) -> None:
    path = write(tmp_path / "assessment.yaml", render_worksheet(None, None))
    fill(
        path,
        {
            "SI": ("양호", "바인드 변수 사용을 코드에서 확인"),
            "XS": ("FAIL", "게시판 제목에서 스크립트가 실행됨"),
            "WEB-23": ("해당없음", ""),
            "CF": ("Not applicable", ""),
        },
        assessor="김보안",
        assessed_on="2027-01-05",
    )
    assessment = load_assessment(path)
    assert assessment.assessor == "김보안"
    found = {entry.code: entry.status for entry in assessment.entries}
    assert found == {
        "WEB-23": ItemStatus.NOT_APPLICABLE,
        "SI": ItemStatus.PASS,
        "XS": ItemStatus.FAIL,
        "CF": ItemStatus.NOT_APPLICABLE,
    }


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"items": [{"code": "SI", "status": "괜찮음"}]}, "status"),
        ({"items": [{"code": "ZZ", "status": "양호"}]}, "ZZ"),
        ({"items": [{"code": "SI", "status": "양호"}, {"code": "SI", "status": "취약"}]}, "두 번"),
        ({"assessed_on": "1월 5일"}, "YYYY-MM-DD"),
        ({"items": [{"code": "SI", "status": "양호", "evidence": "x" * 5000}]}, "evidence"),
        ({"items": "none"}, "items"),
        ({"kind": "other"}, "확인 기록지가 아닙니다"),
    ],
)
def test_a_worksheet_that_cannot_be_read_is_refused(
    tmp_path: Path, change: dict[str, object], message: str
) -> None:
    document = {"kind": ASSESSMENT_KIND, "items": [], **change}
    path = write(tmp_path / "assessment.yaml", yaml.safe_dump(document, allow_unicode=True))
    with pytest.raises(AssessmentFileError, match=message):
        load_assessment(path)


def test_cli_assess_init_does_not_overwrite_a_filled_worksheet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    first = runner.invoke(app, ["assess", "init"])
    assert first.exit_code == ExitCode.OK, first.output
    assert "항목 34개" in first.stdout
    again = runner.invoke(app, ["assess", "init"])
    assert again.exit_code == ExitCode.SCAN_FAILED
    assert "--force" in again.stderr
    forced = runner.invoke(app, ["assess", "init", "--force", "--lang", "en"])
    assert forced.exit_code == ExitCode.OK
    assert not HANGUL.search((tmp_path / "assessment.yaml").read_text(encoding="utf-8"))


# --- the report --------------------------------------------------------------------------


def save(directory: Path, name: str, report: Report) -> Path:
    return write(directory / name, render_json(report))


def test_the_report_is_unchanged_without_an_inspection_or_an_assessment(
    store: DomainStore,
) -> None:
    report = sample_report(store)
    assert kisa_extra(report, None, None) is None
    assert render_html(report) == render_html(report, inspection=None, assessment=None)
    assert "판정 현황" not in render_html(report)


def test_the_report_gains_the_items_judged_on_the_server_and_by_the_assessor(
    store: DomainStore, servers: dict[str, Path], tmp_path: Path
) -> None:
    report = sample_report(store)
    inspection = inspect_all(servers)
    path = write(tmp_path / "assessment.yaml", render_worksheet(report, inspection))
    fill(
        path,
        {
            "WEB-19": ("양호", "SSI를 쓰는 페이지는 내부망 전용임을 확인"),
            "XS": ("취약", "제목에 <script>alert(1)</script> 입력 시 실행됨"),
        },
        assessor="김보안",
        assessed_on="2027-01-05",
    )
    assessment = load_assessment(path)
    extra = kisa_extra(report, inspection, assessment)
    assert extra is not None
    rows = {row.code: row for row in extra.rows}
    # The assessor's record is the result; the inspection stays visible beside it.
    assert rows["WEB-19"].verdict.code == "pass"
    assert rows["WEB-19"].basis == "담당자 확인"
    assert any(item.verdict.code == "fail" for item in rows["WEB-19"].servers)
    assert rows["XS"].verdict.code == "fail" and rows["XS"].servers == ()
    assert rows["WEB-01"].basis == "서버 설정 점검"
    # A server the guide does not target is left out once another server was judged.
    assert [item.server for item in rows["WEB-01"].servers] == ["Tomcat"]
    assert rows["WEB-24"].verdict.code == "review" and rows["WEB-24"].how
    assert sum(row.total for row in extra.tally) == extra.total == 47
    by_label = {row.label: row for row in extra.tally}
    assert by_label["담당자 확인"].total == 2
    assert by_label["서버 설정 점검"].total == 18
    outside = {code for finding in report.findings for code in finding.kisa_web}
    assert by_label["외부 점검"].total == len(outside & web_codes())
    assert by_label["판정 없음"].total == 47 - 20 - len(outside & web_codes())

    html = render_html(report, inspection=inspection, assessment=assessment)
    assert "서버 설정 점검과 담당자 확인으로 판정한 항목" in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)" not in html
    assert "김보안" in html and "2027-01-05" in html
    assert "webposture가 검증한 내용이 아닙니다" in html
    assert f"점검한 서버가 {report.host}을(를) 서비스하는 서버인지는" in html
    # Judged items leave the table of uncovered items.
    uncovered = html.split("이 점검이 다루지 않는 가이드 항목")[1].split('id="isms-p"')[0]
    assert "<strong>WEB-01</strong>" not in uncovered
    assert "<strong>XS</strong>" not in uncovered
    left = [item.code for area in kisa_coverage(report, extra.judged) for item in area.uncovered]
    assert left and not set(left) & extra.judged
    assert f"<strong>{left[-1]}</strong>" in uncovered


def test_an_outside_verdict_is_not_replaced_by_the_assessor(
    store: DomainStore, tmp_path: Path
) -> None:
    report = sample_report(store)
    judged = {code for finding in report.findings for code in finding.kisa_web}
    code = sorted(judged & web_codes())[0]
    document = {
        "kind": ASSESSMENT_KIND,
        "items": [{"code": code, "status": "양호", "evidence": "직접 확인"}],
    }
    path = write(tmp_path / "assessment.yaml", yaml.safe_dump(document, allow_unicode=True))
    extra = kisa_extra(report, None, load_assessment(path))
    assert extra is not None
    assert extra.ignored == (code,)
    assert extra.rows == ()
    assert f"반영하지 않았습니다: {code}." in render_html(report, assessment=load_assessment(path))


def test_cli_report_takes_the_inspection_and_the_assessment(
    store: DomainStore, servers: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    save(tmp_path, "result.json", sample_report(store))
    write(tmp_path / "inspection.json", render_inspection(inspect_all(servers)))
    made = runner.invoke(
        app, ["assess", "init", "--result", "result.json", "--inspection", "inspection.json"]
    )
    assert made.exit_code == ExitCode.OK, made.output
    fill(tmp_path / "assessment.yaml", {"SI": ("양호", "코드 검토")})
    result = runner.invoke(
        app,
        [
            "report",
            "result.json",
            "--inspection",
            "inspection.json",
            "--assessment",
            "assessment.yaml",
        ],
    )
    assert result.exit_code == ExitCode.OK, result.output
    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "가이드 웹 항목 47개의 판정 현황" in html

    markdown = runner.invoke(
        app, ["report", "result.json", "--format", "md", "--inspection", "inspection.json"]
    )
    assert markdown.exit_code == ExitCode.SCAN_FAILED
    assert "--format html" in markdown.stderr
    wrong = runner.invoke(app, ["report", "result.json", "--inspection", "result.json"])
    assert wrong.exit_code == ExitCode.SCAN_FAILED
    wrong = runner.invoke(app, ["report", "result.json", "--assessment", "inspection.json"])
    assert wrong.exit_code == ExitCode.SCAN_FAILED


def test_the_english_report_has_no_korean(
    store: DomainStore, servers: dict[str, Path], tmp_path: Path, english: None
) -> None:
    report = sample_report(store)
    inspection = inspect_all(servers)
    path = write(tmp_path / "assessment.yaml", render_worksheet(report, inspection))
    fill(path, {"SI": ("pass", "Reviewed the code: every query uses bind variables.")})
    html = render_html(report, inspection=inspection, assessment=load_assessment(path))
    assert "Verdicts over the 47 web items of the guide" in html
    assert not HANGUL.search(html)


def test_credentials_in_a_url_are_masked_in_the_evidence(tmp_path: Path) -> None:
    target = "http://svc:s3cr3t-pw@10.0.0.5:8080"
    body = f"events {{}}\nhttp {{ server {{ location / {{ proxy_pass {target}; }} }} }}"
    main = write(tmp_path / "nginx.conf", body)
    inspection = run_inspection(nginx_config=main, auto=False, run_binary=False)
    text = render_inspection(inspection)
    assert "s3cr3t-pw" not in text
    assert "proxy_pass http://***@10.0.0.5:8080" in text


def test_a_directory_that_cannot_be_listed_is_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = build_tomcat(tmp_path)

    def refuse(path: Path) -> None:
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr(run_module.tomcat, "load", refuse)
    inspection = run_inspection(tomcat_base=base, auto=False)
    assert {verdict.status for verdict in inspection.verdicts} == {ItemStatus.UNKNOWN}
    assert "Permission denied" in inspection.notes[0]


@pytest.mark.parametrize(
    "text",
    [
        "kind: webposture-assessment\nassessed_on: 2027-13-45\nitems: []\n",
        'kind: webposture-assessment\nassessed_on: "2027-02-30"\nitems: []\n',
        "kind: webposture-assessment\nassessor: [a, b]\nitems: []\n",
        "kind: webposture-assessment\nitems:\n  - {code: SI, status: 양호, evidence: {a: 1}}\n",
        "kind: webposture-assessment\nitems: " + "[" * 3000 + "]" * 3000 + "\n",
    ],
)
def test_a_worksheet_with_values_of_the_wrong_kind_is_refused(tmp_path: Path, text: str) -> None:
    path = write(tmp_path / "assessment.yaml", text)
    with pytest.raises(AssessmentFileError):
        load_assessment(path)


def test_a_long_assessor_name_is_cut(tmp_path: Path) -> None:
    text = f"kind: webposture-assessment\nassessor: {'가' * 5000}\nitems: []\n"
    assert len(load_assessment(write(tmp_path / "assessment.yaml", text)).assessor) == 200


def test_a_deeply_nested_inspection_file_is_refused(tmp_path: Path) -> None:
    path = write(tmp_path / "inspection.json", "[" * 100_000 + "]" * 100_000)
    with pytest.raises(InspectionFileError):
        load_inspection(path)


def test_an_item_that_could_not_be_checked_stays_among_the_uncovered(
    store: DomainStore, servers: dict[str, Path]
) -> None:
    report = sample_report(store)
    inspection = inspect_all(servers)
    extra = kisa_extra(report, inspection, None)
    assert extra is not None
    unknown = {row.code for row in extra.rows if row.verdict.code == "unknown"}
    assert "WEB-26" in unknown  # no log directory was found for any server
    assert not unknown & extra.judged
    left = {item.code for area in kisa_coverage(report, extra.judged) for item in area.uncovered}
    assert unknown <= left
    assert sum(row.total for row in extra.tally) == 47


def test_what_was_not_read_is_noted_and_holds_back_a_pass(tmp_path: Path) -> None:
    main = write(
        tmp_path / "apache2.conf",
        "LoadModule mpm_event_module x.so\nUser www-data\nInclude ${SITES}/*.conf\n",
    )
    inspection = run_inspection(apache_config=main, auto=False, run_binary=False)
    assert any("SITES" in note for note in inspection.notes)
    apache_verdicts = [v for v in inspection.verdicts if v.server is ServerKind.APACHE]
    assert ItemStatus.PASS not in {verdict.status for verdict in apache_verdicts}


@pytest.mark.parametrize("option", ["--nginx", "--apache", "--tomcat"])
def test_cli_inspect_refuses_a_path_that_holds_no_configuration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, option: str
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(run_module, "detect", lambda: {})
    result = runner.invoke(app, ["inspect", option, str(tmp_path / "missing"), "--no-detect"])
    assert result.exit_code == ExitCode.SCAN_FAILED, result.output
    assert "missing" in result.stderr.replace("\n", "")
    assert not (tmp_path / "inspection.json").exists()


def test_one_server_failing_in_an_unforeseen_way_costs_only_that_server(
    servers: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    def explode(*args: object, **kwargs: object) -> None:
        raise RuntimeError("something nobody foresaw")

    monkeypatch.setattr(run_module.tomcat, "inspect", explode)
    inspection = inspect_all(servers)
    by_server = {
        kind: {v.status for v in inspection.verdicts if v.server is kind} for kind in ServerKind
    }
    assert by_server[ServerKind.TOMCAT] == {ItemStatus.UNKNOWN}
    assert ItemStatus.FAIL in by_server[ServerKind.NGINX]
    assert any("something nobody foresaw" in note for note in inspection.notes)


@pytest.mark.parametrize(
    "text",
    [
        '{"kind": "webposture-inspection", "hostname": ' + "9" * 5000 + "}",
        '{"kind": "webposture-inspection", "hostname": "\\ud800"}',
    ],
)
def test_an_inspection_file_with_values_that_cannot_be_used_is_refused(
    tmp_path: Path, text: str
) -> None:
    path = write(tmp_path / "inspection.json", text)
    with pytest.raises(InspectionFileError):
        load_inspection(path)


@pytest.mark.parametrize(
    "text",
    [
        "kind: webposture-assessment\nassessor: 0x" + "F" * 6000 + "\nitems: []\n",
        'kind: webposture-assessment\nassessor: "\\ud800"\nitems: []\n',
    ],
)
def test_a_worksheet_with_values_that_cannot_be_printed_is_refused(
    tmp_path: Path, text: str
) -> None:
    path = write(tmp_path / "assessment.yaml", text)
    with pytest.raises(AssessmentFileError):
        load_assessment(path)


def test_masking_a_long_line_takes_no_time_to_speak_of() -> None:
    """A line of tens of thousands of characters must not stall the masking patterns."""
    import time

    from webposture.serverside.model import redact

    started = time.perf_counter()
    for line in ("A" * 40_000, "-" * 40_000, "KEY" * 13_000, "://" * 13_000, "E=" * 20_000):
        redact(" transport input telnet " + line)
    assert time.perf_counter() - started < 20  # it took minutes before the repeats were bounded
    assert redact("db.password          = hunter2") == "db.password          = ***"


def test_a_very_long_evidence_line_is_cut() -> None:
    from webposture.serverside.model import MAX_EVIDENCE_CHARACTERS, cut

    (line,) = cut(["ServerTokens Full " + "x" * 1_000_000])
    assert len(line) == MAX_EVIDENCE_CHARACTERS + 1 and line.endswith("…")
    assert cut(["password = " + "s" * 5000]) == ("password = ***",)

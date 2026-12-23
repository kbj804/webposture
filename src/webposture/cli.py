"""Command line interface.

Commands: ``verify start``, ``verify check``, ``scan``, ``report``, ``domains``, ``explain``
and ``mcp``.
Exit codes are defined in :mod:`webposture.exit_codes`.

Output is Korean or English (:mod:`webposture.i18n`). ``--lang`` is accepted before the
command and by each command. Help text is built when this module is imported, so the
language for it is read from ``sys.argv`` and the environment at that point.
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from webposture import __version__, audit
from webposture.checks import get_check, load_checks
from webposture.exit_codes import ExitCode
from webposture.i18n import Language, parse_language, set_language, tr, use_language
from webposture.models import Report, Target, severity_label
from webposture.ownership.dns_verify import check_txt
from webposture.ownership.domain import InvalidDomainError, parse_target
from webposture.ownership.guard import (
    NotVerifiedError,
    TargetAddressError,
    VerificationUnavailableError,
    require_verified,
)
from webposture.ownership.store import DomainStore, StoreError
from webposture.ownership.token import record_name, record_value
from webposture.report.html import ComparisonError, render_html
from webposture.report.load import ResultFileError, load_result
from webposture.report.remediation import get_remediation
from webposture.report.render import (
    fail_breakdown,
    pqc_line,
    render_json,
    render_markdown,
    summary_counts,
)
from webposture.scan import ScanFailedError, run_scan
from webposture.scoring.pqc_score import Grade


def _language_from_arguments(arguments: list[str]) -> Language | None:
    """The value of ``--lang`` on the command line, if it names a language."""
    for index, argument in enumerate(arguments):
        if argument == "--lang" and index + 1 < len(arguments):
            return parse_language(arguments[index + 1])
        if argument.startswith("--lang="):
            return parse_language(argument.partition("=")[2])
    return None


# Decided before the commands are declared, because their help text is built right here.
set_language(_language_from_arguments(sys.argv[1:]))


class LangChoice(StrEnum):
    KO = "ko"
    EN = "en"


def _use_language(value: LangChoice | None) -> None:
    if value is not None:
        set_language("ko" if value is LangChoice.KO else "en")


LangOption = Annotated[
    LangChoice | None,
    typer.Option(
        "--lang",
        callback=_use_language,
        is_eager=True,
        case_sensitive=False,
        help=tr(
            "출력 언어. 지정하지 않으면 WEBPOSTURE_LANG 환경 변수, 시스템 언어 순으로 정합니다.",
            "Output language. Without it, the WEBPOSTURE_LANG environment variable and "
            "then the system locale decide.",
        ),
    ),
]

app = typer.Typer(
    name="webposture",
    help=tr(
        "소유를 인증한 도메인만 점검하는 웹 보안·양자내성 준비도 점검 도구.",
        "Web security and post-quantum readiness checks, only for domains whose "
        "ownership you have verified.",
    ),
    no_args_is_help=True,
    add_completion=False,
)
verify_app = typer.Typer(
    help=tr(
        "도메인 소유를 DNS TXT 레코드로 인증합니다.",
        "Verify ownership of a domain with a DNS TXT record.",
    ),
    no_args_is_help=True,
)
app.add_typer(verify_app, name="verify")

out = Console(highlight=False)
err = Console(stderr=True, highlight=False)


class ReportFormat(StrEnum):
    MARKDOWN = "md"
    JSON = "json"
    HTML = "html"


def _say(message: str = "") -> None:
    out.print(message, markup=False, soft_wrap=True)


def _fail(message: str, code: ExitCode) -> typer.Exit:
    err.print(message, markup=False, soft_wrap=True)
    return typer.Exit(code)


def _target(raw: str) -> Target:
    try:
        return parse_target(raw)
    except InvalidDomainError as exc:
        raise _fail(str(exc), ExitCode.NOT_VERIFIED) from exc


def _version(value: bool) -> None:
    if value:
        _say(f"webposture {__version__}")
        raise typer.Exit()


@app.callback(
    help=tr(
        "소유를 인증한 도메인만 점검합니다. 인증하지 않은 도메인은 점검을 거부합니다.",
        "Checks only domains whose ownership you have verified. Unverified domains are refused.",
    )
)
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version,
            is_eager=True,
            help=tr("버전을 출력하고 종료합니다.", "Print the version and exit."),
        ),
    ] = False,
    lang: LangOption = None,
) -> None:
    pass


DomainArgument = Annotated[
    str,
    typer.Argument(
        help=tr("인증할 도메인. 예: example.com", "Domain to verify. Example: example.com")
    ),
]


@verify_app.command(
    "start",
    help=tr(
        "토큰을 만들고 DNS에 추가할 TXT 레코드를 출력합니다.",
        "Create a token and print the TXT record to add to DNS.",
    ),
)
def verify_start(domain: DomainArgument, lang: LangOption = None) -> None:
    target = _target(domain)
    record = DomainStore().start(target.domain, datetime.now(UTC))

    if target.host != target.domain:
        _say(
            tr(
                f"인증 단위는 등록 도메인인 {target.domain}입니다. 하위 도메인도 함께 인증됩니다.",
                f"Verification is for the registrable domain, {target.domain}. "
                "Its subdomains are covered as well.",
            )
        )
    _say(
        tr(
            f"{target.domain} 소유 인증을 시작합니다.",
            f"Starting ownership verification for {target.domain}.",
        )
    )
    _say()
    _say(
        tr(
            "DNS 관리 화면에서 아래 TXT 레코드를 추가하십시오.",
            "Add the TXT record below at your DNS provider.",
        )
    )
    name, value = record_name(target.domain), record_value(record.token)
    _say(tr(f"  이름: {name}", f"  Name:  {name}"))
    _say(tr(f"  값:   {value}", f"  Value: {value}"))
    _say()
    _say(
        tr(
            f"추가한 뒤 `webposture verify check {target.domain}`을 실행하십시오.",
            f"After adding it, run `webposture verify check {target.domain}`.",
        )
    )


@verify_app.command(
    "check",
    help=tr(
        "공개 DNS 두 곳에서 TXT 레코드를 확인하고 인증을 기록합니다.",
        "Check the TXT record at two public DNS resolvers and record the verification.",
    ),
)
def verify_check(domain: DomainArgument, lang: LangOption = None) -> None:
    target = _target(domain)
    store = DomainStore()
    record = store.get(target.domain)
    if record is None:
        raise _fail(
            tr(
                f"{target.domain}은 아직 인증을 시작하지 않았습니다. "
                f"먼저 `webposture verify start {target.domain}`을 실행하십시오.",
                f"Verification has not been started for {target.domain}. "
                f"Run `webposture verify start {target.domain}` first.",
            ),
            ExitCode.NOT_VERIFIED,
        )

    result = check_txt(target.domain, record.token)
    for outcome in result.outcomes:
        if outcome.error is not None:
            state = tr(f"조회 실패 ({outcome.error})", f"lookup failed ({outcome.error})")
        elif outcome.matched:
            state = tr("확인됨", "confirmed")
        else:
            state = tr("레코드 없음 또는 값이 다름", "no record, or a different value")
        _say(f"  {outcome.resolver}: {state}")

    if result.ok:
        store.mark_verified(target.domain, datetime.now(UTC))
        _say(
            tr(
                f"{target.domain} 소유 인증을 마쳤습니다.",
                f"Ownership of {target.domain} is verified.",
            )
        )
        return
    if result.mismatch:
        raise _fail(
            tr(
                f"{result.record} TXT 레코드가 아직 확인되지 않습니다. "
                "DNS 변경이 반영되는 데 몇 분 걸릴 수 있습니다.",
                f"The TXT record {result.record} is not confirmed yet. "
                "A DNS change can take a few minutes to appear.",
            ),
            ExitCode.NOT_VERIFIED,
        )
    raise _fail(
        tr(
            "DNS를 조회하지 못했습니다. 잠시 뒤에 다시 시도하십시오.",
            "The DNS lookup failed. Try again shortly.",
        ),
        ExitCode.SCAN_FAILED,
    )


@app.command(
    help=tr(
        "인증을 시작했거나 마친 도메인 목록을 출력합니다.",
        "List the domains whose verification has been started or completed.",
    )
)
def domains(lang: LangOption = None) -> None:
    records = DomainStore().all()
    if not records:
        _say(
            tr(
                "등록된 도메인이 없습니다. `webposture verify start <도메인>`으로 시작하십시오.",
                "No domains are registered. Start with `webposture verify start <domain>`.",
            )
        )
        return
    table = Table(tr("도메인", "Domain"), tr("상태", "State"), tr("인증 시각", "Verified at"))
    for record in records:
        verified_at = record.verified_at
        table.add_row(
            record.domain,
            tr("인증됨", "verified") if verified_at else tr("인증 대기", "pending"),
            verified_at.astimezone().strftime("%Y-%m-%d %H:%M %Z") if verified_at else "-",
        )
    out.print(table)


@app.command(
    help=tr(
        "점검 항목의 기준과 연결된 KISA·ISMS-P 항목을 출력합니다.",
        "Print a check's criterion and the KISA and ISMS-P items it maps to.",
    )
)
def explain(
    check_id: Annotated[
        str,
        typer.Argument(help=tr("점검 항목 ID. 예: PQC-01", "Check ID. Example: PQC-01")),
    ],
    lang: LangOption = None,
) -> None:
    spec = get_check(check_id)
    if spec is None:
        known = ", ".join(load_checks())
        raise _fail(
            tr(
                f"{check_id} 항목은 없습니다. 사용할 수 있는 항목: {known}",
                f"There is no check {check_id}. Available checks: {known}",
            ),
            ExitCode.NOT_VERIFIED,
        )
    _say(f"[{spec.id}] {spec.title}")
    _say(tr(f"  양호 기준: {spec.pass_criteria}", f"  Pass criterion: {spec.pass_criteria}"))
    severity = severity_label(spec.severity)
    _say(tr(f"  중요도: {severity}", f"  Severity: {severity}"))
    if spec.kisa_web:
        codes = ", ".join(spec.kisa_web)
        _say(tr(f"  KISA 항목: {codes}", f"  KISA items: {codes}"))
    if spec.kisa_web_related:
        codes = ", ".join(spec.kisa_web_related)
        _say(tr(f"  KISA 항목(관련): {codes}", f"  KISA items (related): {codes}"))
    if spec.isms_p:
        _say(f"  ISMS-P: {', '.join(spec.isms_p)}")
    remediation = get_remediation(spec.remediation)
    if remediation is None:
        _say(
            tr(
                "  조치 방법은 아직 작성되지 않았습니다.",
                "  No fix has been written for this check yet.",
            )
        )
        return
    action = remediation.action.strip()
    _say(tr(f"  조치 방법: {action}", f"  Fix: {action}"))
    for example in remediation.examples():
        _say(tr(f"  {example.label} 예시:", f"  {example.label} example:"))
        for line in example.code.splitlines():
            _say(f"    {line}")
    if remediation.note:
        note = remediation.note.strip()
        _say(tr(f"  참고: {note}", f"  Note: {note}"))


STDOUT = "-"


def _default_output(report_format: ReportFormat) -> Path:
    return Path(f"report.{report_format.value}")


def _summary_line(report: Report) -> str:
    counts = summary_counts(report)
    breakdown = fail_breakdown(report)
    return tr(
        f"{report.host} 점검을 마쳤습니다. "
        f"취약 {counts['fail']}개{breakdown}, 양호 {counts['pass']}개, "
        f"점검 불가 {counts['unknown']}개, 해당 없음 {counts['not_applicable']}개. "
        f"양자내성 준비도: {pqc_line(report)}.",
        f"Scan of {report.host} finished. "
        f"Fail {counts['fail']}{breakdown}, pass {counts['pass']}, "
        f"could not check {counts['unknown']}, not applicable {counts['not_applicable']}. "
        f"Post-quantum readiness: {pqc_line(report)}.",
    )


_GRADE_ORDER = [Grade.D, Grade.C, Grade.B, Grade.A]


def _apply_threshold(report: Report, fail_under: Grade | None) -> None:
    """Exit non-zero when ``--fail-under`` is set and the readiness grade is below it."""
    if fail_under is None:
        return
    if report.pqc_grade is None:
        # A threshold that cannot be judged must not pass silently.
        raise _fail(
            tr(
                "양자내성 준비도 점수를 계산하지 못해 --fail-under 기준을 판단할 수 없습니다.",
                "The post-quantum readiness score could not be calculated, "
                "so the --fail-under threshold cannot be judged.",
            ),
            ExitCode.SCAN_FAILED,
        )
    grade = Grade(report.pqc_grade)
    if _GRADE_ORDER.index(grade) < _GRADE_ORDER.index(fail_under):
        raise _fail(
            tr(
                f"양자내성 준비도가 {grade.value} 등급({report.pqc_score}점)이라 "
                f"기준인 {fail_under.value} 등급에 미치지 못합니다.",
                f"Post-quantum readiness is grade {grade.value} ({report.pqc_score} points), "
                f"below the threshold of grade {fail_under.value}.",
            ),
            ExitCode.BELOW_THRESHOLD,
        )


BaselineOption = Annotated[
    Path | None,
    typer.Option(
        "--baseline",
        help=tr(
            "이전 점검의 JSON 결과. HTML 리포트에 이전 점검과의 비교(조치됨, 계속 취약, "
            "새로 취약)를 넣습니다. --format html과 함께 사용합니다.",
            "JSON result of an earlier scan. The HTML report gains a comparison with it "
            "(fixed, still failing, newly failing). Use with --format html.",
        ),
    ),
]


def _load_baseline(path: Path | None, report_format: ReportFormat, host: str) -> Report | None:
    """The earlier result to compare with, checked before anything is sent or written."""
    if path is None:
        return None
    if report_format is not ReportFormat.HTML:
        raise _fail(
            tr(
                "--baseline은 --format html과 함께 사용합니다. 이전 점검과의 비교는 "
                "HTML 리포트에만 들어갑니다.",
                "--baseline is used together with --format html. The comparison with an "
                "earlier scan is part of the HTML report only.",
            ),
            ExitCode.SCAN_FAILED,
        )
    try:
        baseline = load_result(path)
    except ResultFileError as exc:
        raise _fail(str(exc), ExitCode.SCAN_FAILED) from exc
    if baseline.host != host:
        raise _fail(
            tr(
                f"{path}은(는) {baseline.host}의 점검 결과입니다. {host}의 이전 결과를 "
                "지정하십시오. 같은 호스트의 결과끼리만 비교합니다.",
                f"{path} is a scan of {baseline.host}. Give an earlier result for {host}. "
                "Only results for the same host are compared.",
            ),
            ExitCode.SCAN_FAILED,
        )
    return baseline


def _render(report: Report, report_format: ReportFormat, baseline: Report | None) -> str:
    if report_format is ReportFormat.JSON:
        return render_json(report)
    if report_format is ReportFormat.MARKDOWN:
        return render_markdown(report)
    try:
        return render_html(report, baseline)
    except ComparisonError as exc:
        raise _fail(str(exc), ExitCode.SCAN_FAILED) from exc


def _write(text: str, output: str | None, report_format: ReportFormat) -> Path | None:
    """Write the report. ``None`` when it went to standard output."""
    if output == STDOUT:
        # Plain write: Rich would wrap long lines and break Markdown tables, JSON and HTML.
        typer.echo(text, nl=False)
        return None
    path = Path(output) if output else _default_output(report_format)
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise _fail(
            tr(
                f"리포트를 {path}에 쓰지 못했습니다: {exc}",
                f"Could not write the report to {path}: {exc}",
            ),
            ExitCode.SCAN_FAILED,
        ) from exc
    return path


@app.command(
    help=tr(
        "소유를 인증한 도메인을 점검하고 리포트를 만듭니다.",
        "Scan a domain whose ownership is verified and write the report.",
    )
)
def scan(
    host: Annotated[
        str,
        typer.Argument(
            help=tr(
                "점검할 호스트. 예: example.com, www.example.com",
                "Host to scan. Examples: example.com, www.example.com",
            )
        ),
    ],
    report_format: Annotated[
        ReportFormat, typer.Option("--format", help=tr("리포트 형식.", "Report format."))
    ] = ReportFormat.MARKDOWN,
    output: Annotated[
        str | None,
        typer.Option(
            "--output",
            "-o",
            help=tr(
                "리포트를 쓸 파일. 기본값은 형식에 따라 report.md, report.json, report.html. "
                "'-'를 주면 표준 출력으로 내보냅니다.",
                "File to write the report to. The default is report.md, report.json or "
                "report.html, by format. '-' writes to standard output.",
            ),
        ),
    ] = None,
    baseline: BaselineOption = None,
    fail_under: Annotated[
        Grade | None,
        typer.Option(
            "--fail-under",
            help=tr(
                "양자내성 준비도가 이 등급보다 낮으면 종료 코드 1로 종료합니다. CI용.",
                "Exit with code 1 when post-quantum readiness is below this grade. For CI.",
            ),
            case_sensitive=False,
        ),
    ] = None,
    exposure: Annotated[
        bool,
        typer.Option(
            "--exposure",
            help=tr(
                "노출 점검(EXP-01~08)을 함께 실행합니다. 요청을 최대 40회 보냅니다. 첫 페이지 "
                "밖의 정해진 경로 25개에 GET 요청을 보내 디렉터리 목록, 저장소·환경 파일, 기본 "
                "설치 페이지, 관리자 페이지가 외부에 응답하는지 확인하고, 존재하지 않는 경로의 "
                "에러 페이지를 확인하며, OPTIONS 요청 2개와 TRACE 요청 1개로 WebDAV와 TRACE "
                "메서드를 확인합니다. PUT, DELETE처럼 서버의 내용을 바꾸는 요청은 보내지 "
                "않습니다. 영역 전송 점검(DNS-04)도 실행하여 도메인의 네임서버마다 영역 전송을 "
                "한 번 요청합니다.",
                "Also run the exposure checks (EXP-01 to EXP-08), with at most 40 requests. "
                "GET requests go to a fixed list of 25 paths beyond the first page, to see "
                "whether directory listings, repository and environment files, default pages "
                "or administrator pages answer from outside; the error page for a path that "
                "does not exist is checked; and two OPTIONS requests and one TRACE request "
                "check WebDAV and the TRACE method. No request that changes what is on the "
                "server, such as PUT or DELETE, is sent. The zone transfer check (DNS-04) runs "
                "as well: each name server of the domain is asked once for a zone transfer.",
            ),
        ),
    ] = False,
    lang: LangOption = None,
) -> None:
    try:
        target = require_verified(host, store=DomainStore())
    except InvalidDomainError as exc:
        raise _fail(str(exc), ExitCode.NOT_VERIFIED) from exc
    except NotVerifiedError as exc:
        raise _fail(
            tr(
                f"점검하지 않았습니다. {exc.reason}\n"
                f"`webposture verify start {exc.domain}`으로 소유 인증을 먼저 진행하십시오. "
                "인증을 건너뛰는 방법은 없습니다.",
                f"Nothing was scanned. {exc.reason}\n"
                f"Verify ownership first with `webposture verify start {exc.domain}`. "
                "There is no way to skip verification.",
            ),
            ExitCode.NOT_VERIFIED,
        ) from exc
    except TargetAddressError as exc:
        raise _fail(
            tr(f"점검하지 않았습니다. {exc}", f"Nothing was scanned. {exc}"),
            ExitCode.NOT_VERIFIED,
        ) from exc
    except VerificationUnavailableError as exc:
        raise _fail(str(exc), ExitCode.SCAN_FAILED) from exc

    # Read the earlier result first: a file that cannot be used should cost no requests.
    earlier = _load_baseline(baseline, report_format, target.host)

    try:
        audit.record(
            "scan",
            datetime.now(UTC),
            host=target.host,
            domain=target.domain,
            addresses=list(target.addresses),
            exposure=exposure,
        )
    except audit.AuditLogError as exc:
        raise _fail(
            tr(f"점검하지 않았습니다. {exc}", f"Nothing was scanned. {exc}"),
            ExitCode.SCAN_FAILED,
        ) from exc
    try:
        report = run_scan(target, exposure_checks=exposure)
    except ScanFailedError as exc:
        raise _fail(str(exc), ExitCode.SCAN_FAILED) from exc
    try:
        audit.record(
            "scan_done", datetime.now(UTC), host=target.host, requests=len(report.requests)
        )
    except audit.AuditLogError as exc:
        # The scan already ran and its start is on record, so the report is still given.
        err.print(
            tr(
                f"점검은 마쳤지만 종료 기록을 남기지 못했습니다. {exc}",
                f"The scan finished, but its end could not be logged. {exc}",
            ),
            markup=False,
        )

    text = _render(report, report_format, earlier)
    path = _write(text, output, report_format)
    if path is None:
        err.print(_summary_line(report), markup=False, soft_wrap=True)
    else:
        _say(_summary_line(report))
        _say(tr(f"리포트: {path}", f"Report: {path}"))
    _apply_threshold(report, fail_under)


@app.command(
    name="report",
    help=tr(
        "저장해 둔 JSON 결과로 HTML이나 Markdown 리포트를 다시 만듭니다. "
        "네트워크에 접속하지 않습니다.",
        "Write an HTML or Markdown report again from a saved JSON result. "
        "Nothing is sent over the network.",
    ),
)
def report_command(
    result: Annotated[
        Path,
        typer.Argument(
            help=tr(
                "`webposture scan --format json`으로 저장한 결과 파일.",
                "A result file saved with `webposture scan --format json`.",
            )
        ),
    ],
    report_format: Annotated[
        ReportFormat,
        typer.Option(
            "--format", help=tr("리포트 형식: html 또는 md.", "Report format: html or md.")
        ),
    ] = ReportFormat.HTML,
    output: Annotated[
        str | None,
        typer.Option(
            "--output",
            "-o",
            help=tr(
                "리포트를 쓸 파일. 기본값은 report.html(또는 report.md). "
                "'-'를 주면 표준 출력으로 내보냅니다.",
                "File to write the report to. The default is report.html (or report.md). "
                "'-' writes to standard output.",
            ),
        ),
    ] = None,
    baseline: BaselineOption = None,
    lang: LangOption = None,
) -> None:
    if report_format is ReportFormat.JSON:
        raise _fail(
            tr(
                "결과 파일이 이미 JSON입니다. --format에는 html이나 md를 지정하십시오.",
                "The result file is already JSON. Give --format html or md.",
            ),
            ExitCode.SCAN_FAILED,
        )
    try:
        report = load_result(result)
    except ResultFileError as exc:
        raise _fail(str(exc), ExitCode.SCAN_FAILED) from exc
    earlier = _load_baseline(baseline, report_format, report.host)
    # The sentences of a result are in the language of the scan that made it, so the
    # report is written in that language whatever --lang says.
    with use_language(parse_language(report.language)):
        text = _render(report, report_format, earlier)
    path = _write(text, output, report_format)
    if path is not None:
        _say(tr(f"리포트: {path}", f"Report: {path}"))


MCP_EXTRA = "webposture[mcp]"


@app.command(
    name="mcp",
    help=tr(
        "MCP 서버를 표준 입출력으로 실행합니다. Claude 같은 MCP 클라이언트가 실행하는 명령입니다.",
        "Run the MCP server on standard input and output. An MCP client such as Claude "
        "starts this command.",
    ),
)
def mcp_server(lang: LangOption = None) -> None:
    try:
        from webposture.mcp_server import serve
    except ModuleNotFoundError as exc:
        # Only a missing (or pre-2.0) mcp package is expected here. Anything else is a bug.
        if (exc.name or "").partition(".")[0] != "mcp":
            raise
        raise _fail(
            tr(
                "MCP 서버를 실행하려면 mcp 패키지(2.0 이상)가 필요합니다. "
                f'`pip install "{MCP_EXTRA}"`로 설치하거나 '
                f'`uvx --from "{MCP_EXTRA}" webposture mcp`로 실행하십시오.',
                "The MCP server needs the mcp package (2.0 or later). "
                f'Install it with `pip install "{MCP_EXTRA}"`, or run '
                f'`uvx --from "{MCP_EXTRA}" webposture mcp`.',
            ),
            ExitCode.SCAN_FAILED,
        ) from exc
    if sys.stdin.isatty():
        err.print(
            tr(
                "MCP 서버를 시작했습니다. 이 명령은 MCP 클라이언트가 실행하며, 표준 입력으로 "
                "MCP 메시지를 기다립니다. 종료하려면 Ctrl+C를 누르십시오.",
                "The MCP server has started. An MCP client starts this command; it waits "
                "for MCP messages on standard input. Press Ctrl+C to stop.",
            ),
            markup=False,
            soft_wrap=True,
        )
    serve()


def run() -> None:
    """Entry point of the ``webposture`` command.

    An error nobody planned for must not look like a finished scan. Without this, Python
    would exit with code 1, which the CLI contract reserves for "below ``--fail-under``".
    """
    try:
        app()
    except StoreError as exc:
        err.print(str(exc), markup=False, soft_wrap=True)
        sys.exit(ExitCode.SCAN_FAILED)
    except Exception as exc:
        err.print(
            tr(
                f"예상하지 못한 오류로 중단했습니다: {type(exc).__name__}: {exc}\n"
                "점검 결과는 없습니다. 같은 오류가 반복되면 저장소 이슈로 알려 주십시오.",
                f"Stopped by an unexpected error: {type(exc).__name__}: {exc}\n"
                "There is no scan result. If the same error repeats, "
                "report it as an issue on the repository.",
            ),
            markup=False,
            soft_wrap=True,
        )
        sys.exit(ExitCode.SCAN_FAILED)

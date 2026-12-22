"""Command line interface.

Commands: ``verify start``, ``verify check``, ``scan``, ``domains`` and ``explain``.
Exit codes are defined in :mod:`webposture.exit_codes`.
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
from webposture.models import Report, Target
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

app = typer.Typer(
    name="webposture",
    help="소유를 인증한 도메인만 점검하는 웹 보안·양자내성 준비도 점검 도구.",
    no_args_is_help=True,
    add_completion=False,
)
verify_app = typer.Typer(help="도메인 소유를 DNS TXT 레코드로 인증해요.", no_args_is_help=True)
app.add_typer(verify_app, name="verify")

out = Console(highlight=False)
err = Console(stderr=True, highlight=False)


class ReportFormat(StrEnum):
    MARKDOWN = "md"
    JSON = "json"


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


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_version, is_eager=True, help="버전을 보여 주고 끝내요."
        ),
    ] = False,
) -> None:
    """webposture는 내 도메인만 점검해요. 인증하지 않은 도메인은 점검을 거부해요."""


@verify_app.command("start")
def verify_start(
    domain: Annotated[str, typer.Argument(help="인증할 도메인. 예: example.com")],
) -> None:
    """토큰을 만들고 DNS에 넣을 TXT 레코드를 알려 줘요."""
    target = _target(domain)
    record = DomainStore().start(target.domain, datetime.now(UTC))

    if target.host != target.domain:
        _say(f"인증 단위는 등록 도메인인 {target.domain}이에요. 하위 도메인도 함께 인증돼요.")
    _say(f"{target.domain} 소유 인증을 시작해요.")
    _say()
    _say("DNS 관리 화면에서 아래 TXT 레코드를 추가하세요.")
    _say(f"  이름: {record_name(target.domain)}")
    _say(f"  값:   {record_value(record.token)}")
    _say()
    _say(f"추가한 뒤 `webposture verify check {target.domain}`을 실행하세요.")


@verify_app.command("check")
def verify_check(
    domain: Annotated[str, typer.Argument(help="인증할 도메인. 예: example.com")],
) -> None:
    """공개 DNS 두 곳에서 TXT 레코드를 확인하고 인증을 기록해요."""
    target = _target(domain)
    store = DomainStore()
    record = store.get(target.domain)
    if record is None:
        raise _fail(
            f"{target.domain}은 아직 인증을 시작하지 않았어요. "
            f"먼저 `webposture verify start {target.domain}`을 실행하세요.",
            ExitCode.NOT_VERIFIED,
        )

    result = check_txt(target.domain, record.token)
    for outcome in result.outcomes:
        if outcome.error is not None:
            state = f"조회 실패 ({outcome.error})"
        else:
            state = "확인됨" if outcome.matched else "레코드 없음 또는 값이 다름"
        _say(f"  {outcome.resolver}: {state}")

    if result.ok:
        store.mark_verified(target.domain, datetime.now(UTC))
        _say(f"{target.domain} 소유 인증을 마쳤어요.")
        return
    if result.mismatch:
        raise _fail(
            f"{result.record} TXT 레코드가 아직 확인되지 않아요. "
            "DNS 변경이 퍼지는 데 몇 분 걸릴 수 있어요.",
            ExitCode.NOT_VERIFIED,
        )
    raise _fail("DNS를 조회하지 못했어요. 잠시 뒤에 다시 시도하세요.", ExitCode.SCAN_FAILED)


@app.command()
def domains() -> None:
    """인증을 시작했거나 마친 도메인 목록을 보여 줘요."""
    records = DomainStore().all()
    if not records:
        _say("아직 도메인이 없어요. `webposture verify start <도메인>`으로 시작하세요.")
        return
    table = Table("도메인", "상태", "인증 시각")
    for record in records:
        verified_at = record.verified_at
        table.add_row(
            record.domain,
            "인증됨" if verified_at else "인증 대기",
            verified_at.astimezone().strftime("%Y-%m-%d %H:%M %Z") if verified_at else "-",
        )
    out.print(table)


@app.command()
def explain(
    check_id: Annotated[str, typer.Argument(help="점검 항목 ID. 예: PQC-01")],
) -> None:
    """점검 항목의 기준과 연결된 KISA·ISMS-P 항목을 보여 줘요."""
    spec = get_check(check_id)
    if spec is None:
        known = ", ".join(load_checks())
        raise _fail(f"{check_id}라는 항목은 없어요. 있는 항목: {known}", ExitCode.NOT_VERIFIED)
    _say(f"[{spec.id}] {spec.title}")
    _say(f"  양호 기준: {spec.pass_criteria}")
    _say(f"  중요도: {spec.severity.value}")
    if spec.kisa_web:
        _say(f"  KISA 웹 항목: {', '.join(spec.kisa_web)}")
    if spec.kisa_web_related:
        _say(f"  KISA 웹 항목(관련): {', '.join(spec.kisa_web_related)}")
    if spec.isms_p:
        _say(f"  ISMS-P: {', '.join(spec.isms_p)}")
    remediation = get_remediation(spec.remediation)
    if remediation is None:
        _say("  조치 방법 문구는 아직 준비 중이에요.")
        return
    _say(f"  조치 방법: {remediation.action.strip()}")
    for example in remediation.examples():
        _say(f"  {example.label} 예시:")
        for line in example.code.splitlines():
            _say(f"    {line}")
    if remediation.note:
        _say(f"  참고: {remediation.note.strip()}")


STDOUT = "-"


def _default_output(report_format: ReportFormat) -> Path:
    return Path(f"report.{report_format.value}")


def _summary_line(report: Report) -> str:
    counts = summary_counts(report)
    return (
        f"{report.host} 점검을 마쳤어요. "
        f"취약 {counts['fail']}개{fail_breakdown(report)}, 양호 {counts['pass']}개, "
        f"점검 불가 {counts['unknown']}개, 해당 없음 {counts['not_applicable']}개. "
        f"양자내성 준비도: {pqc_line(report)}."
    )


_GRADE_ORDER = [Grade.D, Grade.C, Grade.B, Grade.A]


def _apply_threshold(report: Report, fail_under: Grade | None) -> None:
    """Exit non-zero when ``--fail-under`` is set and the readiness grade is below it."""
    if fail_under is None:
        return
    if report.pqc_grade is None:
        # A threshold that cannot be judged must not pass silently.
        raise _fail(
            "양자내성 준비도 점수를 계산하지 못해서 --fail-under 기준을 판단할 수 없어요.",
            ExitCode.SCAN_FAILED,
        )
    grade = Grade(report.pqc_grade)
    if _GRADE_ORDER.index(grade) < _GRADE_ORDER.index(fail_under):
        raise _fail(
            f"양자내성 준비도가 {grade.value} 등급({report.pqc_score}점)이라 "
            f"기준인 {fail_under.value} 등급에 못 미쳐요.",
            ExitCode.BELOW_THRESHOLD,
        )


@app.command()
def scan(
    host: Annotated[str, typer.Argument(help="점검할 호스트. 예: example.com, www.example.com")],
    report_format: Annotated[
        ReportFormat, typer.Option("--format", help="리포트 형식.")
    ] = ReportFormat.MARKDOWN,
    output: Annotated[
        str | None,
        typer.Option(
            "--output",
            "-o",
            help="리포트를 쓸 파일. 기본값은 report.md(또는 report.json). '-'면 화면에 출력해요.",
        ),
    ] = None,
    fail_under: Annotated[
        Grade | None,
        typer.Option(
            "--fail-under",
            help="양자내성 준비도가 이 등급보다 낮으면 종료 코드 1로 끝내요. CI용.",
            case_sensitive=False,
        ),
    ] = None,
) -> None:
    """소유를 인증한 도메인을 점검하고 리포트를 만들어요."""
    try:
        target = require_verified(host, store=DomainStore())
    except InvalidDomainError as exc:
        raise _fail(str(exc), ExitCode.NOT_VERIFIED) from exc
    except NotVerifiedError as exc:
        raise _fail(
            f"점검하지 않았어요. {exc.reason}\n"
            f"`webposture verify start {exc.domain}`으로 소유 인증부터 하세요. "
            "인증을 건너뛰는 방법은 없어요.",
            ExitCode.NOT_VERIFIED,
        ) from exc
    except TargetAddressError as exc:
        raise _fail(f"점검하지 않았어요. {exc}", ExitCode.NOT_VERIFIED) from exc
    except VerificationUnavailableError as exc:
        raise _fail(str(exc), ExitCode.SCAN_FAILED) from exc

    try:
        audit.record(
            "scan",
            datetime.now(UTC),
            host=target.host,
            domain=target.domain,
            addresses=list(target.addresses),
        )
    except audit.AuditLogError as exc:
        raise _fail(f"점검하지 않았어요. {exc}", ExitCode.SCAN_FAILED) from exc
    try:
        report = run_scan(target)
    except ScanFailedError as exc:
        raise _fail(str(exc), ExitCode.SCAN_FAILED) from exc
    try:
        audit.record(
            "scan_done", datetime.now(UTC), host=target.host, requests=len(report.requests)
        )
    except audit.AuditLogError as exc:
        # The scan already ran and its start is on record, so the report is still given.
        err.print(f"점검은 마쳤지만 끝난 기록을 남기지 못했어요. {exc}", markup=False)

    text = render_json(report) if report_format is ReportFormat.JSON else render_markdown(report)
    if output == STDOUT:
        # Plain write: Rich would wrap long lines and break Markdown tables and JSON.
        typer.echo(text, nl=False)
        err.print(_summary_line(report), markup=False, soft_wrap=True)
        _apply_threshold(report, fail_under)
        return

    path = Path(output) if output else _default_output(report_format)
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise _fail(f"리포트를 {path}에 쓰지 못했어요: {exc}", ExitCode.SCAN_FAILED) from exc
    _say(_summary_line(report))
    _say(f"리포트: {path}")
    _apply_threshold(report, fail_under)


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
            f"예상하지 못한 오류로 멈췄어요: {type(exc).__name__}: {exc}\n"
            "점검 결과는 없어요. 같은 오류가 반복되면 저장소 이슈로 알려 주세요.",
            markup=False,
            soft_wrap=True,
        )
        sys.exit(ExitCode.SCAN_FAILED)

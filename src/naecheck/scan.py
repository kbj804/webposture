"""Run the probes against a verified target and turn what they saw into a report.

Every entry point (CLI, skill, later the MCP server) calls :func:`run_scan`. It only takes
a :class:`~naecheck.ownership.guard.VerifiedTarget`, so there is no way to scan a host
that has not passed the ownership gate.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from naecheck import __version__
from naecheck.checks import cookies, headers, load_checks, quote, standards_version, tls
from naecheck.models import Finding, Report, SkippedCheck
from naecheck.ownership.guard import VerifiedTarget
from naecheck.probes import Probe, run_probe
from naecheck.probes.http import HttpObservation, HttpProbe
from naecheck.probes.limits import RequestBudget

HttpCheck = Callable[[HttpObservation], Finding]

HTTP_CHECKS: dict[str, HttpCheck] = {
    "TLS-01": tls.check_https_redirect,
    "TLS-07": tls.check_hsts,
    "HDR-01": headers.check_csp,
    "HDR-02": headers.check_nosniff,
    "HDR-03": headers.check_frame_options,
    "HDR-04": headers.check_referrer_policy,
    "HDR-05": headers.check_server_banner,
    "HDR-06": headers.check_cors,
    "CKY-01": cookies.check_secure,
    "CKY-02": cookies.check_http_only,
    "CKY-03": cookies.check_same_site,
}

NOT_YET = "이 버전은 아직 점검하지 않아요. TLS 프로브가 들어오는 다음 버전에서 점검해요."


class ScanFailedError(Exception):
    """Nothing could be observed, so there is nothing honest to report."""


def evaluate_http(observed: HttpObservation) -> list[Finding]:
    """Run every HTTP-based check, in the order of ``checks.yaml``."""
    return [
        HTTP_CHECKS[check_id](observed) for check_id in load_checks() if check_id in HTTP_CHECKS
    ]


def notes_for(observed: HttpObservation) -> list[str]:
    notes: list[str] = []
    if observed.external_redirect:
        notes.append(
            f"첫 응답이 다른 호스트({quote(observed.external_redirect)})로 넘어가요. "
            "naecheck은 인증한 호스트 밖으로 따라가지 않아요. 그 호스트의 결과가 필요하면 "
            "그 호스트 이름으로 따로 점검하세요."
        )
    if observed.cdn:
        notes.append(
            f"응답이 {observed.cdn}를 거쳐서 와요(CDN 경유). 헤더 일부는 원본 서버가 아니라 "
            "CDN 설정에서 붙였을 수 있어요."
        )
    return notes


def run_scan(
    target: VerifiedTarget,
    *,
    http_probe: Probe | None = None,
    now: datetime | None = None,
) -> Report:
    """Scan ``target`` and return the report.

    Raises:
        ScanFailedError: neither HTTP nor HTTPS answered.
    """
    budget = RequestBudget()
    observation = run_probe(http_probe or HttpProbe(budget=budget), target)
    observed = HttpObservation.from_observation(observation)

    if observed.plain is None and not observed.secure:
        reasons = [
            f"HTTP: {observed.plain_error or '응답 없음'}",
            f"HTTPS: {observed.secure_error or '응답 없음'}",
        ]
        raise ScanFailedError(f"{target.host}에 접속하지 못했어요. " + ", ".join(reasons))

    notes = notes_for(observed)
    if observation.error:
        notes.append(observation.error)

    skipped = [
        SkippedCheck(id=spec.id, title=spec.title, reason=NOT_YET)
        for spec in load_checks().values()
        if spec.id not in HTTP_CHECKS
    ]
    return Report(
        tool_version=__version__,
        standards_version=standards_version(),
        host=target.host,
        domain=target.domain,
        scanned_at=now if now is not None else datetime.now(UTC),
        ownership_checked_at=target.checked_at,
        findings=evaluate_http(observed),
        skipped=skipped,
        requests=observed.requests,
        notes=notes,
    )

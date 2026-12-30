"""Read a result that ``webposture scan --format json`` saved earlier.

A saved result is rendered again as HTML or Markdown (``webposture report``) and serves as
the earlier scan in a comparison (``--baseline``). Nothing here touches the network.

Results written before 0.2.0 carry the Korean labels in ``status`` and ``severity``. They
are mapped to the codes used since, so an old result can still serve as a baseline.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from webposture.i18n import tr, use_language
from webposture.models import Report, Severity, Status, severity_label, status_label

MAX_RESULT_BYTES = 5_000_000
"""A result is a few tens of kilobytes. Anything far larger is not one."""


def _legacy_labels() -> tuple[dict[str, str], dict[str, str]]:
    """The Korean labels results before 0.2.0 carry, mapped to today's codes."""
    with use_language("ko"):
        statuses = {status_label(status): status.value for status in Status}
        severities = {severity_label(severity): severity.value for severity in Severity}
    return statuses, severities


class ResultFileError(Exception):
    """The file is not a result this version can read. The message says why."""


def _normalise(data: dict[str, Any]) -> dict[str, Any]:
    statuses, severities = _legacy_labels()
    findings = data.get("findings")
    if isinstance(findings, list):
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            status = finding.get("status")
            if isinstance(status, str):
                finding["status"] = statuses.get(status, status)
            severity = finding.get("severity")
            if isinstance(severity, str):
                finding["severity"] = severities.get(severity, severity)
    return data


def load_result(path: Path) -> Report:
    """The report stored in ``path``, or :class:`ResultFileError`."""
    try:
        if path.stat().st_size > MAX_RESULT_BYTES:
            raise ResultFileError(
                tr(
                    f"{path}은(는) 점검 결과 파일로 보기에는 너무 큽니다.",
                    f"{path} is too large to be a scan result.",
                )
            )
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ResultFileError(
            tr(f"{path}을(를) 읽지 못했습니다: {exc}", f"Could not read {path}: {exc}")
        ) from exc
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        # ValueError covers JSON that does not parse and numbers too long to be read;
        # RecursionError a file nested deeper than any result is.
        raise ResultFileError(
            tr(
                f"{path}은(는) JSON 파일이 아닙니다. "
                "`webposture scan --format json`으로 저장한 결과가 필요합니다.",
                f"{path} is not a JSON file. "
                "A result saved with `webposture scan --format json` is needed.",
            )
        ) from exc
    if not isinstance(data, dict) or "findings" not in data or "host" not in data:
        raise ResultFileError(
            tr(
                f"{path}은(는) webposture 점검 결과가 아닙니다. "
                "`webposture scan --format json`으로 저장한 결과가 필요합니다.",
                f"{path} is not a webposture scan result. "
                "A result saved with `webposture scan --format json` is needed.",
            )
        )
    try:
        return Report.model_validate(_normalise(data))
    except ValidationError as exc:
        problems = exc.error_count()
        raise ResultFileError(
            tr(
                f"{path}의 형식을 읽을 수 없습니다(맞지 않는 값 {problems}개). "
                "이 버전이 읽지 못하는 형식이거나 손상된 파일입니다.",
                f"The format of {path} could not be read ({problems} values do not fit). "
                "It is a format this version cannot read, or the file is damaged.",
            )
        ) from exc

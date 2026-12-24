"""The assessment worksheet: verdicts a person records for the items no check can judge.

Fifteen items of the KISA guide are about what an application does with crafted input or
after login, and several of the server-side items turn on a judgment only the operator can
make. ``webposture assess init`` writes a YAML worksheet that lists those items with the
guide's criterion and what to look at. The assessor fills in a verdict and the evidence
for it, and ``webposture report --assessment`` puts the entries into the report.

webposture does not verify what the worksheet says. The report marks every such entry as
recorded by the assessor.
"""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path
from typing import Any, Final

import yaml
from pydantic import BaseModel, ConfigDict

from webposture.i18n import LANGUAGES, tr, use_language
from webposture.models import Report, Status
from webposture.serverside.model import Inspection, ItemStatus, item_status_label
from webposture.serverside.run import item_statuses

ASSESSMENT_KIND: Final = "webposture-assessment"
ASSESSMENT_SCHEMA_VERSION: Final = "0.1"
MAX_ASSESSMENT_BYTES: Final = 2_000_000
MAX_EVIDENCE_CHARACTERS: Final = 4000
MAX_NAME_CHARACTERS: Final = 200

_ENGLISH_WORDS: Final[dict[str, ItemStatus]] = {
    "pass": ItemStatus.PASS,
    "good": ItemStatus.PASS,
    "fail": ItemStatus.FAIL,
    "vulnerable": ItemStatus.FAIL,
    "notapplicable": ItemStatus.NOT_APPLICABLE,
    "not_applicable": ItemStatus.NOT_APPLICABLE,
    "n/a": ItemStatus.NOT_APPLICABLE,
}


def _status_words() -> dict[str, ItemStatus]:
    """The words a worksheet may use for a verdict, in both languages, without spaces."""
    words = dict(_ENGLISH_WORDS)
    for language in LANGUAGES:
        with use_language(language):
            for status in (ItemStatus.PASS, ItemStatus.FAIL, ItemStatus.NOT_APPLICABLE):
                words[item_status_label(status).lower().replace(" ", "")] = status
    return words


_DATE: Final = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class AssessmentFileError(Exception):
    """The file is not a worksheet this version can read. The message says why."""


class Entry(BaseModel):
    """What the assessor recorded for one guide item."""

    model_config = ConfigDict(frozen=True)

    code: str
    status: ItemStatus
    evidence: str = ""


class Assessment(BaseModel):
    """The filled-in entries of a worksheet. Items left blank are not part of it."""

    model_config = ConfigDict(frozen=True)

    assessor: str = ""
    assessed_on: str = ""
    entries: tuple[Entry, ...] = ()

    def by_code(self) -> dict[str, Entry]:
        return {entry.code: entry for entry in self.entries}


def _guide() -> dict[str, Any]:
    from webposture.report.html import guide

    return guide()


def _web_codes(data: dict[str, Any]) -> list[str]:
    return [code for area in data["areas"] for code in area["codes"]]


def worksheet_codes(report: Report | None) -> list[str]:
    """The items a worksheet lists: those the outside checks do not judge directly."""
    data = _guide()
    codes = _web_codes(data)
    if report is None:
        return [code for code in codes if data["details"].get(code, {}).get("method") != "outside"]
    # An item judged "could not check" is not judged: it stays on the worksheet.
    judged = {
        code
        for finding in report.findings
        if finding.status is not Status.UNKNOWN
        for code in finding.kisa_web
    }
    return [code for code in codes if code not in judged]


def render_worksheet(report: Report | None, inspection: Inspection | None) -> str:
    """A blank worksheet as YAML text, in the current language."""
    data = _guide()
    automated = item_statuses(inspection) if inspection is not None else {}
    items = []
    for code in worksheet_codes(report):
        detail = data["details"].get(code, {})
        item: dict[str, Any] = {
            "code": code,
            "name": data["items"].get(code, ""),
            "importance": _importance(data, code),
            "criterion": detail.get("criterion", ""),
            "how": detail.get("how", ""),
        }
        if code in automated:
            item["inspection"] = item_status_label(automated[code])
        item["status"] = ""
        item["evidence"] = ""
        items.append(item)
    document = {
        "kind": ASSESSMENT_KIND,
        "schema_version": ASSESSMENT_SCHEMA_VERSION,
        "target": report.host if report is not None else "",
        "assessor": "",
        "assessed_on": "",
        "items": items,
    }
    header = tr(
        "# webposture 확인 기록지\n"
        "#\n"
        "# 자동 점검이 판정하지 못하는 KISA 가이드 항목을 담당자가 확인하고 기록하는 파일입니다.\n"
        "# 항목마다 status에 양호, 취약, 해당 없음 가운데 하나를 적고 evidence에 근거를 적습니다.\n"
        "# status를 비워 둔 항목은 리포트에서 판정하지 않은 항목으로 남습니다.\n"
        "# inspection은 서버 설정 점검(webposture inspect)의 결과이며 참고용입니다.\n"
        "# evidence에 비밀번호, 인증 토큰 같은 비밀 값을 적지 마십시오. 리포트에 그대로 실립니다.\n"
        "# assessed_on은 YYYY-MM-DD 형식으로 적습니다.\n"
        "#\n"
        "# 리포트에 반영: webposture report result.json --assessment 이 파일\n",
        "# webposture assessment worksheet\n"
        "#\n"
        "# For the KISA guide items no automated check can judge: the assessor checks each\n"
        "# one and records the outcome here. Set status to pass, fail or not applicable\n"
        "# and give the grounds in evidence. An item whose status is left empty stays\n"
        "# unjudged in the report.\n"
        "# inspection is the result of the server-side inspection (webposture inspect),\n"
        "# for reference.\n"
        "# Do not put passwords, tokens or other secrets in evidence. It goes into the\n"
        "# report as written.\n"
        "# Write assessed_on as YYYY-MM-DD.\n"
        "#\n"
        "# To put it into the report: webposture report result.json --assessment this-file\n",
    )
    body = yaml.safe_dump(document, allow_unicode=True, sort_keys=False, width=10_000)
    return f"{header}\n{body}"


def _importance(data: dict[str, Any], code: str) -> str:
    from webposture.models import Severity, severity_label

    value = data["importance"].get(code)
    return severity_label(Severity(value)) if value else ""


def _text(value: object) -> str:
    """A scalar of the worksheet as text. Lists and mappings are not text."""
    if value is None:
        return ""
    if isinstance(value, list | dict):
        raise AssessmentFileError(
            tr(
                "확인 기록지의 값은 목록이나 묶음이 아니라 글이어야 합니다.",
                "A value of the worksheet has to be text, not a list or a mapping.",
            )
        )
    return str(value).strip()


def _valid_date(value: str) -> bool:
    if not _DATE.match(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def load_assessment(path: Path) -> Assessment:
    """The filled-in entries of the worksheet in ``path``, or :class:`AssessmentFileError`."""
    try:
        if path.stat().st_size > MAX_ASSESSMENT_BYTES:
            raise AssessmentFileError(
                tr(
                    f"{path}은(는) 확인 기록지로 보기에는 너무 큽니다.",
                    f"{path} is too large to be an assessment worksheet.",
                )
            )
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        # Nothing that cannot be written into a report: a lone surrogate, a number too
        # long to print.
        json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AssessmentFileError(
            tr(f"{path}을(를) 읽지 못했습니다: {exc}", f"Could not read {path}: {exc}")
        ) from exc
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        # ValueError: PyYAML builds a date from an unquoted value such as 2027-13-45.
        raise AssessmentFileError(
            tr(
                f"{path}은(는) 올바른 YAML이 아닙니다: {exc}",
                f"{path} is not valid YAML: {exc}",
            )
        ) from exc
    if not isinstance(data, dict) or data.get("kind") != ASSESSMENT_KIND:
        raise AssessmentFileError(
            tr(
                f"{path}은(는) 확인 기록지가 아닙니다. `webposture assess init`으로 만든 "
                "파일이 필요합니다.",
                f"{path} is not an assessment worksheet. A file made with `webposture "
                "assess init` is needed.",
            )
        )
    items = data.get("items")
    if not isinstance(items, list):
        raise AssessmentFileError(
            tr(f"{path}에 items 목록이 없습니다.", f"{path} has no items list.")
        )
    assessed_on = _text(data.get("assessed_on"))
    if assessed_on and not _valid_date(assessed_on):
        raise AssessmentFileError(
            tr(
                f"{path}: assessed_on은 YYYY-MM-DD 형식으로 적으십시오({assessed_on}).",
                f"{path}: write assessed_on as YYYY-MM-DD ({assessed_on}).",
            )
        )
    known = set(_web_codes(_guide()))
    words = _status_words()
    entries: list[Entry] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        code = _text(item.get("code"))
        word = _text(item.get("status"))
        if not word:
            continue
        if code not in known:
            raise AssessmentFileError(
                tr(
                    f"{path}: {code or '(비어 있음)'}은(는) 가이드의 웹 항목 코드가 아닙니다.",
                    f"{path}: {code or '(empty)'} is not a web item code of the guide.",
                )
            )
        if code in seen:
            raise AssessmentFileError(
                tr(f"{path}: {code} 항목이 두 번 있습니다.", f"{path}: {code} appears twice.")
            )
        status = words.get(word.lower().replace(" ", ""))
        if status is None:
            raise AssessmentFileError(
                tr(
                    f"{path}: {code}의 status({word})를 읽을 수 없습니다. 양호, 취약, "
                    "해당 없음 가운데 하나를 적으십시오.",
                    f"{path}: the status of {code} ({word}) cannot be read. Write pass, "
                    "fail or not applicable.",
                )
            )
        evidence = _text(item.get("evidence"))
        if len(evidence) > MAX_EVIDENCE_CHARACTERS:
            raise AssessmentFileError(
                tr(
                    f"{path}: {code}의 evidence가 너무 깁니다({MAX_EVIDENCE_CHARACTERS}자 이하).",
                    f"{path}: the evidence of {code} is too long "
                    f"({MAX_EVIDENCE_CHARACTERS} characters at most).",
                )
            )
        seen.add(code)
        entries.append(Entry(code=code, status=status, evidence=evidence))
    return Assessment(
        assessor=_text(data.get("assessor"))[:MAX_NAME_CHARACTERS],
        assessed_on=assessed_on,
        entries=tuple(entries),
    )

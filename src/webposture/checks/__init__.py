"""Checks turn observations into findings. No network access happens here.

What each check means, and which KISA / ISMS-P items it maps to, lives in
``standards/checks.yaml`` so that a revised standard only needs a data change.
"""

from __future__ import annotations

from functools import cache
from importlib import resources
from typing import Any

import yaml
from pydantic import BaseModel, Field

from webposture.i18n import Language, get_language, localize, tr
from webposture.models import Finding, Severity, Status

MAX_QUOTED = 120
MAX_OBSERVED = 300
"""Longest server-supplied string kept in a finding's ``observed`` data."""


class CheckSpec(BaseModel):
    id: str
    title: str
    pass_criteria: str
    severity: Severity
    kisa_web: list[str] = Field(default_factory=list)
    kisa_web_related: list[str] = Field(default_factory=list)
    isms_p: list[str] = Field(default_factory=list)
    remediation: str | None = None


@cache
def _document() -> dict[str, Any]:
    text = resources.files("webposture.standards").joinpath("checks.yaml").read_text("utf-8")
    loaded: dict[str, Any] = yaml.safe_load(text)
    return loaded


@cache
def _checks(language: Language) -> dict[str, CheckSpec]:
    items = localize(_document()["checks"], language)
    specs = [CheckSpec.model_validate(item) for item in items]
    return {spec.id: spec for spec in specs}


def load_checks() -> dict[str, CheckSpec]:
    """Every check definition in the current language, keyed by ID (``TLS-01`` ... ``PQC-02``)."""
    return _checks(get_language())


def standards_version() -> str:
    return str(_document()["version"])


def get_check(check_id: str) -> CheckSpec | None:
    return load_checks().get(check_id.strip().upper())


def quote(value: object) -> str:
    """Wrap a value that came from the server in a Markdown code span.

    Header values and cookie names are attacker-controlled text as far as a report is
    concerned. Control characters and backticks are removed and long values are cut, so
    the result cannot break out of the code span.
    """
    text = "".join(ch if ch.isprintable() else " " for ch in str(value))
    text = " ".join(text.replace("`", "'").split())
    if len(text) > MAX_QUOTED:
        text = text[: MAX_QUOTED - 1] + "…"
    return f"`{text}`" if text else tr("(빈 값)", "(empty)")


def _trim(value: Any) -> Any:
    """Cut long strings inside ``observed``. A report needs the evidence, not 8 kB of header."""
    if isinstance(value, str):
        return value if len(value) <= MAX_OBSERVED else value[: MAX_OBSERVED - 1] + "…"
    if isinstance(value, dict):
        return {_trim(key): _trim(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_trim(item) for item in value]
    return value


def make_finding(
    check_id: str,
    status: Status,
    summary: str,
    observed: dict[str, Any] | None = None,
) -> Finding:
    """Build a finding, taking title, severity and standard mappings from ``checks.yaml``."""
    spec = load_checks()[check_id]
    return Finding(
        id=spec.id,
        title=spec.title,
        status=status,
        severity=spec.severity,
        summary=summary,
        observed=_trim(observed or {}),
        kisa_web=spec.kisa_web,
        kisa_web_related=spec.kisa_web_related,
        isms_p=spec.isms_p,
        remediation=spec.remediation,
    )


__all__ = [
    "CheckSpec",
    "get_check",
    "load_checks",
    "make_finding",
    "quote",
    "standards_version",
]

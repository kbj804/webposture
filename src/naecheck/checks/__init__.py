"""Checks turn observations into findings. No network access happens here.

What each check means, and which KISA / ISMS-P items it maps to, lives in
``standards/checks.yaml`` so that a revised standard only needs a data change.
"""

from __future__ import annotations

from functools import cache
from importlib import resources

import yaml
from pydantic import BaseModel, Field

from naecheck.models import Severity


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
def load_checks() -> dict[str, CheckSpec]:
    """Load every check definition, keyed by ID (``TLS-01`` ... ``PQC-02``)."""
    text = resources.files("naecheck.standards").joinpath("checks.yaml").read_text("utf-8")
    specs = [CheckSpec.model_validate(item) for item in yaml.safe_load(text)["checks"]]
    return {spec.id: spec for spec in specs}


def get_check(check_id: str) -> CheckSpec | None:
    return load_checks().get(check_id.strip().upper())


__all__ = ["CheckSpec", "get_check", "load_checks"]

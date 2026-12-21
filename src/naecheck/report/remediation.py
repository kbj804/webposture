"""Remediation texts, loaded from ``standards/remediation.yaml``."""

from __future__ import annotations

from functools import cache
from importlib import resources

import yaml
from pydantic import BaseModel


class Remediation(BaseModel):
    action: str
    nginx: str | None = None
    note: str | None = None


@cache
def load_remediations() -> dict[str, Remediation]:
    text = resources.files("naecheck.standards").joinpath("remediation.yaml").read_text("utf-8")
    items = yaml.safe_load(text)["items"]
    return {key: Remediation.model_validate(value) for key, value in items.items()}


def get_remediation(key: str | None) -> Remediation | None:
    return load_remediations().get(key) if key else None

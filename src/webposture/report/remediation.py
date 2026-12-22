"""Remediation texts, loaded from ``standards/remediation.yaml``."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from importlib import resources

import yaml
from pydantic import BaseModel


@dataclass(frozen=True)
class Example:
    """A configuration example for one web server."""

    server: str
    label: str
    language: str
    code: str


SERVERS: tuple[tuple[str, str, str], ...] = (
    ("nginx", "nginx", "nginx"),
    ("apache", "Apache", "apache"),
    ("caddy", "Caddy", "caddyfile"),
)
"""Field name, display name and code fence language, in the order they are shown."""


class Remediation(BaseModel):
    action: str
    nginx: str | None = None
    apache: str | None = None
    caddy: str | None = None
    note: str | None = None

    def examples(self) -> list[Example]:
        found = []
        for server, label, language in SERVERS:
            code = getattr(self, server)
            if code and code.strip():
                found.append(Example(server, label, language, code.rstrip()))
        return found


@cache
def load_remediations() -> dict[str, Remediation]:
    text = resources.files("webposture.standards").joinpath("remediation.yaml").read_text("utf-8")
    items = yaml.safe_load(text)["items"]
    return {key: Remediation.model_validate(value) for key, value in items.items()}


def get_remediation(key: str | None) -> Remediation | None:
    return load_remediations().get(key) if key else None

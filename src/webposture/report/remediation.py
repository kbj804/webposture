"""Remediation texts, loaded from ``standards/remediation.yaml``."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from importlib import resources

import yaml
from pydantic import BaseModel

from webposture.i18n import Language, get_language, localize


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
def _remediations(language: Language) -> dict[str, Remediation]:
    text = resources.files("webposture.standards").joinpath("remediation.yaml").read_text("utf-8")
    items = localize(yaml.safe_load(text)["items"], language)
    return {key: Remediation.model_validate(value) for key, value in items.items()}


def load_remediations() -> dict[str, Remediation]:
    """Remediation texts in the current language."""
    return _remediations(get_language())


def get_remediation(key: str | None) -> Remediation | None:
    return load_remediations().get(key) if key else None

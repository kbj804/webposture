"""Render a :class:`naecheck.models.Report` as a Korean Markdown report (milestone M1)."""

from __future__ import annotations

from naecheck.models import Report


def render_markdown(report: Report) -> str:
    raise NotImplementedError("Markdown report arrives in milestone M1")


def render_json(report: Report) -> str:
    """The JSON form is the report model itself; ``schema_version`` pins the format."""
    return report.model_dump_json(indent=2)

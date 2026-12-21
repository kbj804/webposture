"""HTTP probe: response headers, cookies and redirects of the first page (milestone M1)."""

from __future__ import annotations

from naecheck.models import Observation
from naecheck.ownership.guard import VerifiedTarget


class HttpProbe:
    name = "http"

    def run(self, target: VerifiedTarget) -> Observation:
        raise NotImplementedError("HTTP probe arrives in milestone M1")

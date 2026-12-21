"""Certificate probe: validity period, key size and signature algorithm (milestone M2)."""

from __future__ import annotations

from naecheck.models import Observation
from naecheck.ownership.guard import VerifiedTarget


class TlsCertProbe:
    name = "tls_cert"

    def run(self, target: VerifiedTarget) -> Observation:
        raise NotImplementedError("certificate probe arrives in milestone M2")

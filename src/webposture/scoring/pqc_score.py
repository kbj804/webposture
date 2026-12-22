"""Post-quantum readiness score (0-100).

Key exchange carries 60 points because "harvest now, decrypt later" attacks target the key
exchange. Without hybrid key exchange the score tops out at 50, which is grade C.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

MAX_CERT_LIFETIME_DAYS = 100

WEIGHTS: dict[str, int] = {
    "tls13": 10,
    "hybrid_supported": 40,  # PQC-01
    "hybrid_preferred": 10,  # PQC-02
    "legacy_tls_disabled": 10,  # TLS-02
    "rsa_kex_disabled": 10,  # TLS-04
    "weak_suites_disabled": 5,  # TLS-03
    "cert_key_ok": 5,  # TLS-06
    "short_lived_cert": 10,
}


class Grade(StrEnum):
    A = "A"
    B = "B"
    C = "C"
    D = "D"


@dataclass(frozen=True)
class PqcInputs:
    tls13: bool
    hybrid_supported: bool
    hybrid_preferred: bool
    legacy_tls_disabled: bool
    rsa_kex_disabled: bool
    weak_suites_disabled: bool
    cert_key_ok: bool
    cert_lifetime_days: int | None
    """Validity period of the certificate. Short lifetimes hint at automated renewal."""


@dataclass(frozen=True)
class PqcScore:
    points: int
    grade: Grade
    breakdown: dict[str, int]


def grade_for(points: int) -> Grade:
    if points >= 85:
        return Grade.A
    if points >= 70:
        return Grade.B
    if points >= 50:
        return Grade.C
    return Grade.D


def score(inputs: PqcInputs) -> PqcScore:
    earned = {
        "tls13": inputs.tls13,
        "hybrid_supported": inputs.hybrid_supported,
        # Preferring a group the server does not support is meaningless.
        "hybrid_preferred": inputs.hybrid_supported and inputs.hybrid_preferred,
        "legacy_tls_disabled": inputs.legacy_tls_disabled,
        "rsa_kex_disabled": inputs.rsa_kex_disabled,
        "weak_suites_disabled": inputs.weak_suites_disabled,
        "cert_key_ok": inputs.cert_key_ok,
        "short_lived_cert": (
            inputs.cert_lifetime_days is not None
            and inputs.cert_lifetime_days <= MAX_CERT_LIFETIME_DAYS
        ),
    }
    breakdown = {key: WEIGHTS[key] if ok else 0 for key, ok in earned.items()}
    points = sum(breakdown.values())
    return PqcScore(points=points, grade=grade_for(points), breakdown=breakdown)

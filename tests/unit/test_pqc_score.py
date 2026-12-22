from dataclasses import replace

import pytest

from webposture.scoring.pqc_score import WEIGHTS, Grade, PqcInputs, grade_for, score

PERFECT = PqcInputs(
    tls13=True,
    hybrid_supported=True,
    hybrid_preferred=True,
    legacy_tls_disabled=True,
    rsa_kex_disabled=True,
    weak_suites_disabled=True,
    cert_key_ok=True,
    cert_lifetime_days=90,
)


def test_weights_add_up_to_100_with_60_for_key_exchange() -> None:
    assert sum(WEIGHTS.values()) == 100
    assert WEIGHTS["tls13"] + WEIGHTS["hybrid_supported"] + WEIGHTS["hybrid_preferred"] == 60


def test_perfect_score() -> None:
    result = score(PERFECT)
    assert (result.points, result.grade) == (100, Grade.A)


def test_without_hybrid_the_best_possible_grade_is_c() -> None:
    result = score(replace(PERFECT, hybrid_supported=False))
    assert (result.points, result.grade) == (50, Grade.C)
    assert result.breakdown["hybrid_preferred"] == 0


def test_long_lived_or_unknown_certificate_gets_no_agility_points() -> None:
    assert score(replace(PERFECT, cert_lifetime_days=398)).points == 90
    assert score(replace(PERFECT, cert_lifetime_days=None)).points == 90
    assert score(replace(PERFECT, cert_lifetime_days=100)).points == 100


@pytest.mark.parametrize(
    ("points", "grade"),
    [
        (100, Grade.A),
        (85, Grade.A),
        (84, Grade.B),
        (70, Grade.B),
        (69, Grade.C),
        (50, Grade.C),
        (49, Grade.D),
        (0, Grade.D),
    ],
)
def test_grade_boundaries(points: int, grade: Grade) -> None:
    assert grade_for(points) is grade

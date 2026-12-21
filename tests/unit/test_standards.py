from importlib import resources

import yaml

from naecheck.checks import get_check, load_checks
from naecheck.probes.tls_hello import HYBRID_GROUPS
from naecheck.report.remediation import load_remediations
from naecheck.scan import HTTP_CHECKS


def _data(name: str) -> dict:  # type: ignore[type-arg]
    return yaml.safe_load(resources.files("naecheck.standards").joinpath(name).read_text("utf-8"))


def test_v01_has_18_checks_in_four_families() -> None:
    checks = load_checks()
    assert len(checks) == 18
    families = [check_id.split("-")[0] for check_id in checks]
    assert {family: families.count(family) for family in set(families)} == {
        "TLS": 7,
        "HDR": 6,
        "CKY": 3,
        "PQC": 2,
    }


def test_every_reference_points_at_a_known_item() -> None:
    kisa = _data("kisa_web.yaml")["items"]
    isms = _data("isms_p.yaml")["items"]
    for spec in load_checks().values():
        assert spec.isms_p, f"{spec.id} has no ISMS-P mapping"
        assert set(spec.isms_p) <= set(isms)
        assert set(spec.kisa_web) | set(spec.kisa_web_related) <= set(kisa)
        assert not set(spec.kisa_web) & set(spec.kisa_web_related)
        assert spec.remediation


def test_remediation_keys_are_unique() -> None:
    keys = [spec.remediation for spec in load_checks().values()]
    assert len(keys) == len(set(keys))


def test_get_check_is_case_insensitive() -> None:
    spec = get_check("pqc-01")
    assert spec is not None
    assert spec.title == "하이브리드 키 교환"
    assert get_check("NOPE-99") is None


def test_timeline_has_a_reference_date() -> None:
    timeline = _data("pqc_timeline.yaml")
    assert timeline["as_of"]
    assert len(timeline["milestones"]) == 3


def test_hybrid_group_code_points() -> None:
    assert HYBRID_GROUPS == {
        "X25519MLKEM768": 4588,
        "SecP256r1MLKEM768": 4587,
        "SecP384r1MLKEM1024": 4589,
    }


def test_every_implemented_check_has_a_remediation_text() -> None:
    remediations = load_remediations()
    checks = load_checks()
    for check_id in HTTP_CHECKS:
        key = checks[check_id].remediation
        assert key in remediations, f"{check_id} has no remediation text"
        assert remediations[key].action.strip()
    # No text may be left without a check that points at it.
    assert set(remediations) <= {spec.remediation for spec in checks.values()}

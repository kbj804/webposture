import re
from importlib import resources

import yaml

from webposture.checks import get_check, load_checks
from webposture.probes.tls_hello import HYBRID_GROUPS
from webposture.report.remediation import load_remediations
from webposture.scan import (
    ACTIVE_CHECKS,
    DNS_CHECKS,
    EXPOSURE_CHECKS,
    HTTP_CHECKS,
    TLS_CHECKS,
    TLS_ENABLED_CHECK,
    ZONE_TRANSFER_CHECK,
)


def _data(name: str) -> dict:  # type: ignore[type-arg]
    return yaml.safe_load(resources.files("webposture.standards").joinpath(name).read_text("utf-8"))


def test_there_are_39_checks_in_seven_families() -> None:
    checks = load_checks()
    assert len(checks) == 39
    prefixed = [check_id.split("-")[0] for check_id in checks if "-" in check_id]
    assert {family: prefixed.count(family) for family in set(prefixed)} == {
        "TLS": 9,
        "HDR": 8,
        "CKY": 3,
        "PQC": 2,
        "DNS": 4,
        "EXP": 8,
    }
    # The active checks are the KISA web-application items, named by their two-letter code.
    active = [check_id for check_id in checks if "-" not in check_id]
    assert sorted(active) == ["CI", "FD", "SF", "SI", "XS"]


def test_every_check_is_run_by_exactly_one_part_of_the_scan() -> None:
    run_by = [
        *HTTP_CHECKS,
        *TLS_CHECKS,
        TLS_ENABLED_CHECK,
        *DNS_CHECKS,
        ZONE_TRANSFER_CHECK,
        *EXPOSURE_CHECKS,
        *ACTIVE_CHECKS,
    ]
    assert sorted(run_by) == sorted(load_checks())
    # The active checks are the ones a scan only runs with --active, and they come last.
    assert len(ACTIVE_CHECKS) == 5
    assert list(load_checks())[-5:] == list(ACTIVE_CHECKS)
    # Before them come the exposure checks, asked for with --exposure.
    assert len(EXPOSURE_CHECKS) == 8
    assert list(load_checks())[-13:-5] == list(EXPOSURE_CHECKS)
    # Before those comes the zone transfer check, asked for with the same option.
    assert list(load_checks())[-17:-13] == [*DNS_CHECKS, ZONE_TRANSFER_CHECK]
    # "TLS enabled" rests on the HTTP probe and both TLS probes, so it has a place of its own.
    assert TLS_ENABLED_CHECK == "TLS-09"


def test_every_reference_points_at_a_known_item() -> None:
    kisa = _data("kisa_web.yaml")["items"]
    isms = _data("isms_p.yaml")["items"]
    for spec in load_checks().values():
        assert spec.isms_p, f"{spec.id} has no ISMS-P mapping"
        assert set(spec.isms_p) <= set(isms)
        assert set(spec.kisa_web) | set(spec.kisa_web_related) <= set(kisa)
        assert not set(spec.kisa_web) & set(spec.kisa_web_related)
        assert spec.remediation


def test_dns_checks_map_to_no_item_of_the_kisa_guide() -> None:
    # The guide's DNS items (U-49 to U-51, W-25, W-32) look inside a DNS server. Nothing in
    # it covers CAA or DNSSEC, so the mapping stays empty instead of pointing at a near miss.
    checks = load_checks()
    for check_id in DNS_CHECKS:
        assert checks[check_id].kisa_web == []
        assert checks[check_id].kisa_web_related == []
    assert [checks[check_id].isms_p for check_id in DNS_CHECKS] == [
        ["2.7.2"],
        ["2.10.3"],
        ["2.7.1"],
    ]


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
    assert len(timeline["milestones"]) == 7
    for milestone in timeline["milestones"]:
        # Every line says how it was checked, so a reader knows what to re-check.
        assert milestone["basis"] in {"원문", "보도"}
        assert milestone["source"] and milestone["published"] and milestone["summary"]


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


def test_kisa_codes_have_the_guide_s_two_forms() -> None:
    # Web application items use two-letter codes (SN, XS, ...), web service items WEB-01 to
    # WEB-26. Numbered codes such as CI-17 came from a blog, not from the guide.
    # The two zone transfer items of the server chapters (U-50, W-25) are the only others.
    for code in _data("kisa_web.yaml")["items"]:
        assert re.fullmatch(r"[A-Z]{2}|WEB-(0[1-9]|1\d|2[0-6])|U-50|W-25", code), code


def test_checks_point_at_the_web_service_items_they_judge() -> None:
    checks = load_checks()
    assert checks["TLS-01"].kisa_web == ["WEB-21", "SN"]
    assert checks["HDR-05"].kisa_web == ["WEB-16", "IL"]
    for check_id in ("TLS-02", "TLS-03", "TLS-04", "TLS-05"):
        assert checks[check_id].kisa_web_related == ["WEB-20", "SN"]
    assert checks["CKY-02"].kisa_web_related == ["XS", "CC"]
    assert checks["CKY-03"].kisa_web_related == ["CF", "CC"]


def test_server_examples_cover_nginx_apache_and_caddy() -> None:
    for key, remediation in load_remediations().items():
        servers = [example.server for example in remediation.examples()]
        # A fix is either a server setting (all three servers) or an application change (none).
        assert servers in ([], ["nginx", "apache", "caddy"]), key
        for example in remediation.examples():
            assert "```" not in example.code, key
            assert example.code == example.code.rstrip(), key


def test_examples_use_each_server_s_own_directives() -> None:
    remediations = load_remediations()
    hsts = {example.server: example.code for example in remediations["hsts"].examples()}
    assert hsts["nginx"].startswith("add_header Strict-Transport-Security")
    assert hsts["apache"].startswith("Header always set Strict-Transport-Security")
    assert hsts["caddy"].startswith("header Strict-Transport-Security")
    groups = {e.server: e.code for e in remediations["pqc_hybrid_groups"].examples()}
    assert "ssl_ecdh_curve X25519MLKEM768:" in groups["nginx"]
    assert "SSLOpenSSLConfCmd Groups X25519MLKEM768:" in groups["apache"]
    assert "curves x25519mlkem768 " in groups["caddy"]
    # nginx ends directives with a semicolon; Apache and Caddy do not.
    for remediation in remediations.values():
        for example in remediation.examples():
            lines = [
                line.strip()
                for line in example.code.splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
            if example.server == "nginx":
                assert all(line.endswith((";", "{", "}")) for line in lines), example.code
            else:
                assert not any(line.endswith(";") for line in lines), example.code

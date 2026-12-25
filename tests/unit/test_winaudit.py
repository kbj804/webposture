"""The Windows audit judges the account-management items from canned settings.

Every check runs against a :class:`FakeCollector`, so no Windows is needed. The tests cover
the judgeable pass/fail items, the review items, the "not built yet" items, and that no
secret value reaches the evidence.
"""

from __future__ import annotations

import json
import re

import pytest

from webposture.i18n import Language, set_language
from webposture.serverside.model import ItemStatus
from webposture.winaudit import account, log, patch, security, service
from webposture.winaudit.collector import Collector, FakeCollector, LocalUser, ShareInfo
from webposture.winaudit.model import AUDITED_CODES, TOTAL_GUIDE_ITEMS, WIN_ITEMS
from webposture.winaudit.run import CHECKS, render_windows_audit, run_windows_audit

ADMIN = LocalUser(name="Admin-7f3", sid="S-1-5-21-111-500", enabled=True)
GUEST_OFF = LocalUser(name="Guest", sid="S-1-5-21-111-501", enabled=False)
GUEST_ON = LocalUser(name="Guest", sid="S-1-5-21-111-501", enabled=True)
SVC = LocalUser(name="svc-app", sid="S-1-5-21-111-1007", enabled=True)

GOOD_POLICY = {
    "LockoutBadCount": "5",
    "ClearTextPassword": "0",
    "LockoutDuration": "60",
    "ResetLockoutCount": "60",
    "PasswordComplexity": "1",
    "MinimumPasswordLength": "8",
    "MaximumPasswordAge": "90",
    "MinimumPasswordAge": "1",
    "PasswordHistorySize": "4",
    "LSAAnonymousNameLookup": "0",
}
LSA = account.LSA
POL = account.POLICIES
GOOD_REGISTRY = {
    FakeCollector.registry_key(LSA, "EveryoneIncludesAnonymous"): 0,
    FakeCollector.registry_key(POL, "DontDisplayLastUserName"): 1,
    FakeCollector.registry_key(LSA, "LimitBlankPasswordUse"): 1,
}


def good() -> FakeCollector:
    return FakeCollector(
        policy=dict(GOOD_POLICY),
        registry=dict(GOOD_REGISTRY),
        privileges={"SeInteractiveLogonRight": ("S-1-5-32-544",)},
        users=(ADMIN, GUEST_OFF, SVC),
        groups={"S-1-5-32-544": ("Admin-7f3",), "S-1-5-32-555": ()},
    )


def status_of(collector: Collector, code: str) -> ItemStatus:
    return CHECKS[code](collector).status


# --- the shape of a run ----------------------------------------------------------------


def test_every_item_is_judged_once() -> None:
    audit = run_windows_audit(good())
    codes = [f.code for f in audit.findings]
    assert codes == list(AUDITED_CODES)
    assert len(codes) == TOTAL_GUIDE_ITEMS == 64


def test_the_whole_chapter_is_built() -> None:
    built = [c for c in AUDITED_CODES if c in CHECKS]
    assert built == list(AUDITED_CODES)
    assert len(built) == 64


def test_no_item_is_unknown_on_a_clean_host() -> None:
    # With the whole chapter built, every item gets a real verdict (no "not judged yet").
    audit = run_windows_audit(good())
    assert all(f.status is not ItemStatus.UNKNOWN for f in audit.findings)


def test_account_items_are_all_judged_on_a_clean_host() -> None:
    audit = run_windows_audit(good())
    account_codes = [f"W-{n:02d}" for n in range(1, 15)]
    judged = {f.code: f.status for f in audit.findings if f.code in account_codes}
    assert all(s is not ItemStatus.UNKNOWN for s in judged.values())
    passes = [c for c, s in judged.items() if s is ItemStatus.PASS]
    reviews = [c for c, s in judged.items() if s is ItemStatus.REVIEW]
    assert set(reviews) == {"W-01", "W-03", "W-06", "W-11", "W-14"}
    assert set(passes) == {"W-02", "W-04", "W-05", "W-07", "W-08", "W-09", "W-10", "W-12", "W-13"}


# --- individual checks -----------------------------------------------------------------


def test_guest_account(english: None) -> None:
    assert status_of(good(), "W-02") is ItemStatus.PASS
    on = FakeCollector(users=(GUEST_ON,))
    assert status_of(on, "W-02") is ItemStatus.FAIL


@pytest.mark.parametrize(
    ("value", "expected"),
    [("5", ItemStatus.PASS), ("1", ItemStatus.PASS), ("0", ItemStatus.FAIL),
     ("7", ItemStatus.FAIL), (None, ItemStatus.FAIL)],
)  # fmt: skip
def test_lockout_threshold(value: str | None, expected: ItemStatus) -> None:
    policy = {"LockoutBadCount": value} if value is not None else {}
    assert status_of(FakeCollector(policy=policy), "W-04") is expected


def test_reversible_encryption() -> None:
    assert status_of(FakeCollector(policy={"ClearTextPassword": "0"}), "W-05") is ItemStatus.PASS
    assert status_of(FakeCollector(policy={"ClearTextPassword": "1"}), "W-05") is ItemStatus.FAIL
    # Not read at all: not judged a pass.
    assert status_of(FakeCollector(), "W-05") is ItemStatus.UNKNOWN


def test_everyone_includes_anonymous_defaults_secure() -> None:
    assert status_of(FakeCollector(), "W-07") is ItemStatus.PASS
    on = FakeCollector(registry={FakeCollector.registry_key(LSA, "EveryoneIncludesAnonymous"): 1})
    assert status_of(on, "W-07") is ItemStatus.FAIL


def test_password_policy() -> None:
    assert status_of(good(), "W-09") is ItemStatus.PASS
    weak = dict(GOOD_POLICY, MinimumPasswordLength="6")
    assert status_of(FakeCollector(policy=weak), "W-09") is ItemStatus.FAIL
    never_expire = dict(GOOD_POLICY, MaximumPasswordAge="0")
    assert status_of(FakeCollector(policy=never_expire), "W-09") is ItemStatus.FAIL


def test_hide_last_user() -> None:
    assert status_of(good(), "W-10") is ItemStatus.PASS
    assert status_of(FakeCollector(), "W-10") is ItemStatus.FAIL


def test_blank_password_limit_defaults_secure() -> None:
    assert status_of(FakeCollector(), "W-13") is ItemStatus.PASS
    off = FakeCollector(registry={FakeCollector.registry_key(LSA, "LimitBlankPasswordUse"): 0})
    assert status_of(off, "W-13") is ItemStatus.FAIL


def test_rename_administrator_is_review_with_the_name_not_a_secret(english: None) -> None:
    found = CHECKS["W-01"](good())
    assert found.status is ItemStatus.REVIEW
    assert any("Admin-7f3" in line for line in found.evidence)


def test_local_user_rid() -> None:
    assert ADMIN.rid == 500
    assert LocalUser(name="x", sid="not-a-sid", enabled=True).rid is None


# --- service management ----------------------------------------------------------------


def test_force_key_protection() -> None:
    on = FakeCollector(
        registry={FakeCollector.registry_key(service.CRYPTO, "ForceKeyProtection"): 2}
    )
    assert service.w15(on).status is ItemStatus.PASS
    assert service.w15(FakeCollector()).status is ItemStatus.FAIL


def test_share_everyone() -> None:
    shares = (
        ShareInfo(name="data", path="D:\\data", allows_everyone=True),
        ShareInfo(name="IPC$", path="", allows_everyone=False),
    )
    assert service.w16(FakeCollector(shares=shares)).status is ItemStatus.FAIL
    clean = (ShareInfo(name="data", path="D:\\data", allows_everyone=False),)
    assert service.w16(FakeCollector(shares=clean)).status is ItemStatus.PASS


def test_default_shares() -> None:
    off = FakeCollector(registry={FakeCollector.registry_key(service.LANMAN, "AutoShareServer"): 0})
    assert service.w17(off).status is ItemStatus.PASS
    on = FakeCollector(
        registry={FakeCollector.registry_key(service.LANMAN, "AutoShareServer"): 1},
        shares=(ShareInfo(name="C$", path="C:\\", allows_everyone=False),),
    )
    assert service.w17(on).status is ItemStatus.FAIL


def test_netbios_unbinding() -> None:
    iface = f"{service.NETBT_IF}\\Tcpip_{{abc}}"
    good_nb = FakeCollector(
        subkeys={service.NETBT_IF: ("Tcpip_{abc}",)},
        registry={FakeCollector.registry_key(iface, "NetbiosOptions"): 2},
    )
    assert service.w20(good_nb).status is ItemStatus.PASS
    bad_nb = FakeCollector(
        subkeys={service.NETBT_IF: ("Tcpip_{abc}",)},
        registry={FakeCollector.registry_key(iface, "NetbiosOptions"): 0},
    )
    assert service.w20(bad_nb).status is ItemStatus.FAIL


def test_absent_network_services_pass() -> None:
    bare = FakeCollector()
    assert service.w19(bare).status is ItemStatus.PASS  # IIS
    assert service.w29(bare).status is ItemStatus.PASS  # SNMP
    assert service.w25(bare).status is ItemStatus.PASS  # DNS
    running = FakeCollector(services={"W3SVC": ("Running", "Auto")})
    assert service.w19(running).status is ItemStatus.REVIEW


def test_snmp_default_community_is_a_fail_without_naming_it() -> None:
    col = FakeCollector(
        services={"SNMP": ("Running", "Auto")},
        value_names={f"{service.SNMP}\\ValidCommunities": ("public", "s3cr3t-community")},
    )
    found = service.w30(col)
    assert found.status is ItemStatus.FAIL
    # The actual (custom) community string never appears in the output; the summary may name
    # the well-known defaults, which are not secret.
    blob = found.summary + " ".join(found.evidence)
    assert "s3cr3t-community" not in blob


def test_terminal_encryption_level() -> None:
    hi = FakeCollector(registry={FakeCollector.registry_key(service.RDP, "MinEncryptionLevel"): 3})
    assert service.w28(hi).status is ItemStatus.PASS
    lo = FakeCollector(registry={FakeCollector.registry_key(service.RDP, "MinEncryptionLevel"): 1})
    assert service.w28(lo).status is ItemStatus.FAIL
    assert service.w28(FakeCollector()).status is ItemStatus.REVIEW


def test_idle_timeout() -> None:
    ok = FakeCollector(registry={FakeCollector.registry_key(service.TSP, "MaxIdleTime"): 900_000})
    assert service.w36(ok).status is ItemStatus.PASS
    none_limit = FakeCollector(registry={FakeCollector.registry_key(service.TSP, "MaxIdleTime"): 0})
    assert service.w36(none_limit).status is ItemStatus.FAIL


# --- patch, log and security -----------------------------------------------------------


def test_time_sync_service() -> None:
    running = FakeCollector(services={"W32Time": ("Running", "Auto")})
    assert log.w41(running).status is ItemStatus.PASS
    assert log.w41(FakeCollector()).status is ItemStatus.FAIL


def test_remote_registry() -> None:
    assert security.w44(FakeCollector()).status is ItemStatus.PASS
    on = FakeCollector(services={"RemoteRegistry": ("Running", "Auto")})
    assert security.w44(on).status is ItemStatus.FAIL


def test_anonymous_enumeration() -> None:
    blocked = FakeCollector(
        registry={
            FakeCollector.registry_key(security.LSA, "RestrictAnonymous"): 1,
            FakeCollector.registry_key(security.LSA, "RestrictAnonymousSAM"): 1,
        }
    )
    assert security.w51(blocked).status is ItemStatus.PASS
    assert security.w51(FakeCollector()).status is ItemStatus.FAIL


def test_lan_manager_level() -> None:
    hi = FakeCollector(
        registry={FakeCollector.registry_key(security.LSA, "LmCompatibilityLevel"): 5}
    )
    assert security.w59(hi).status is ItemStatus.PASS
    lo = FakeCollector(
        registry={FakeCollector.registry_key(security.LSA, "LmCompatibilityLevel"): 2}
    )
    assert security.w59(lo).status is ItemStatus.FAIL
    assert security.w59(FakeCollector()).status is ItemStatus.REVIEW


def test_auto_logon_absent_is_a_pass() -> None:
    assert security.w52(FakeCollector()).status is ItemStatus.PASS
    on = FakeCollector(
        registry={FakeCollector.registry_key(security.WINLOGON, "AutoAdminLogon"): 1}
    )
    assert security.w52(on).status is ItemStatus.FAIL


def test_clock_skew() -> None:
    ok = FakeCollector(policy={"MaxClockSkew": "5"})
    assert security.w63(ok).status is ItemStatus.PASS
    bad = FakeCollector(policy={"MaxClockSkew": "30"})
    assert security.w63(bad).status is ItemStatus.FAIL
    assert security.w63(FakeCollector()).status is ItemStatus.REVIEW


def test_firewall_profiles() -> None:
    on = FakeCollector(
        registry={
            FakeCollector.registry_key(f"{security.FIREWALL}\\{p}", "EnableFirewall"): 1
            for p in ("DomainProfile", "StandardProfile", "PublicProfile")
        }
    )
    assert security.w64(on).status is ItemStatus.PASS
    off = FakeCollector(
        registry={
            FakeCollector.registry_key(f"{security.FIREWALL}\\PublicProfile", "EnableFirewall"): 0
        }
    )
    assert security.w64(off).status is ItemStatus.FAIL


def test_patch_items_are_review() -> None:
    assert patch.w38(FakeCollector()).status is ItemStatus.REVIEW
    assert patch.w39(FakeCollector()).status is ItemStatus.REVIEW


# --- rendering and language ------------------------------------------------------------


def test_render_is_valid_json() -> None:
    audit = run_windows_audit(good())
    text = render_windows_audit(audit)
    parsed = json.loads(text)
    assert parsed["kind"] == "webposture-windows-audit"
    assert parsed["tool_version"]
    assert len(parsed["findings"]) == 64


@pytest.mark.parametrize("language", ["ko", "en"])
def test_no_secret_reaches_the_evidence(language: Language) -> None:
    set_language(language)
    collector = good()
    bad = FakeCollector(
        policy={"LockoutBadCount": "0", "ClearTextPassword": "1", "LSAAnonymousNameLookup": "1"},
        registry={
            FakeCollector.registry_key(LSA, "EveryoneIncludesAnonymous"): 1,
            FakeCollector.registry_key(POL, "DontDisplayLastUserName"): 0,
            FakeCollector.registry_key(LSA, "LimitBlankPasswordUse"): 0,
        },
        users=(ADMIN, GUEST_ON),
    )
    hexrun = re.compile(r"[0-9a-fA-F]{16,}")
    for host in (collector, bad):
        for found in run_windows_audit(host).findings:
            for line in found.evidence:
                assert not hexrun.search(line), line
                assert "hash" not in line.lower()


def test_english_audit_has_no_korean(english: None) -> None:
    text = render_windows_audit(run_windows_audit(good()))
    assert not re.search(r"[\uac00-\ud7a3]", text)


def test_item_names_cover_every_code() -> None:
    assert set(WIN_ITEMS) == set(AUDITED_CODES)
    assert len(WIN_ITEMS) == 64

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
from webposture.winaudit import account
from webposture.winaudit.collector import Collector, FakeCollector, LocalUser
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


def test_unbuilt_categories_are_unknown() -> None:
    audit = run_windows_audit(good())
    by_code = {f.code: f for f in audit.findings}
    # W-15 onward (service/patch/log/security) are not built yet.
    assert by_code["W-15"].status is ItemStatus.UNKNOWN
    assert by_code["W-64"].status is ItemStatus.UNKNOWN
    built = [c for c in AUDITED_CODES if c in CHECKS]
    assert built == [f"W-{n:02d}" for n in range(1, 15)]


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

"""``webposture audit --root`` on a copied tree of settings.

A copy is not this host. Its operating system is read from its ``/etc/os-release`` where the
copy names one, so a Linux copy is judged on a computer that is not Linux. A pass that rests
on a file every host has, and the copy lacks, is held back to "could not check", because a
copy without that file holds only part of the settings. The host itself is judged as before.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from test_osaudit_files import build, fsecure

from webposture.osaudit.model import ItemStatus, OsFamily
from webposture.osaudit.run import copy_family, is_copy, run_audit

FAIL, PASS, UNKNOWN = ItemStatus.FAIL, ItemStatus.PASS, ItemStatus.UNKNOWN

UBUNTU = 'NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="24.04"\n'


def without(*names: str, **extra: str) -> dict[str, str]:
    files = fsecure(**extra)
    for name in names:
        del files[name]
    return files


# --- which tree is a copy ----------------------------------------------------------------


def test_the_root_of_this_host_is_not_a_copy(tmp_path: Path) -> None:
    assert not is_copy("/")
    assert not is_copy(Path("/"))
    assert is_copy(tmp_path)


# --- the operating system of a copy ------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "family"),
    [
        (UBUNTU, OsFamily.LINUX),
        ('ID="rhel"\n', OsFamily.LINUX),
        ("ID=solaris\n", OsFamily.SOLARIS),
        ("ID=freebsd\n", None),
        ("NAME=Something\n", None),
        ("", None),
    ],
)
def test_the_family_of_a_copy_comes_from_its_os_release(
    tmp_path: Path, text: str, family: OsFamily | None
) -> None:
    root = build(tmp_path, {"etc/os-release": text})
    assert copy_family(root) is family


def test_a_copy_without_os_release_names_no_family(tmp_path: Path) -> None:
    assert copy_family(build(tmp_path)) is None


def test_a_linux_copy_is_judged_on_a_computer_that_is_not_linux(tmp_path: Path) -> None:
    root = build(tmp_path, fsecure(**{"etc/os-release": UBUNTU}))
    result = run_audit(root, os_name="Darwin", copy=True)
    found = {f.code: f for f in result.findings}
    assert result.os_name == "Linux"
    assert found["U-16"].status is PASS, found["U-16"].summary
    assert found["U-18"].status is PASS, found["U-18"].summary
    assert any("/etc/os-release" in note for note in result.notes)
    assert UNKNOWN not in {found[code].status for code in ("U-04", "U-05", "U-19", "U-22")}


def test_a_copy_that_names_no_system_is_not_judged_on_another_system(tmp_path: Path) -> None:
    result = run_audit(build(tmp_path), os_name="Darwin", copy=True)
    assert result.os_name == "Darwin"
    assert {f.status for f in result.findings} == {UNKNOWN}
    assert any("/etc/os-release" in note for note in result.notes)


def test_the_host_itself_is_never_judged_by_an_os_release(tmp_path: Path) -> None:
    root = build(tmp_path, fsecure(**{"etc/os-release": UBUNTU}))
    result = run_audit(root, os_name="Darwin")
    assert result.os_name == "Darwin"
    assert {f.status for f in result.findings} == {UNKNOWN}


def test_a_solaris_copy_is_judged_as_solaris_on_linux(tmp_path: Path) -> None:
    root = build(tmp_path, fsecure(**{"etc/os-release": "ID=solaris\n"}))
    result = run_audit(root, os_name="Linux", copy=True)
    assert result.os_name == "SunOS"
    assert any("Solaris" in note for note in result.notes)


# --- a copy that holds only part of the settings -----------------------------------------


def test_a_copy_without_the_shadow_file_does_not_pass_the_shadow_item(tmp_path: Path) -> None:
    root = build(tmp_path, without("etc/shadow"))
    found = {f.code: f for f in run_audit(root, os_name="Linux", copy=True).findings}
    assert found["U-18"].status is UNKNOWN
    assert "/etc/shadow" in found["U-18"].summary
    # The sentence of the held-back pass is not repeated: it would read "not applicable".
    assert "해당 없음" not in found["U-18"].summary
    # Items that do not read the absent file are judged as before.
    assert found["U-16"].status is PASS, found["U-16"].summary
    assert found["U-19"].status is PASS, found["U-19"].summary


def test_the_same_tree_as_a_host_keeps_its_verdict(tmp_path: Path) -> None:
    root = build(tmp_path, without("etc/shadow"))
    found = {f.code: f for f in run_audit(root, os_name="Linux").findings}
    assert found["U-18"].status is PASS


def test_a_copy_without_the_account_file_passes_no_item_that_reads_it(tmp_path: Path) -> None:
    root = build(tmp_path, without("etc/passwd"))
    found = {f.code: f for f in run_audit(root, os_name="Linux", copy=True).findings}
    for code in ("U-04", "U-05", "U-10", "U-11", "U-16", "U-24", "U-27", "U-31", "U-32"):
        assert found[code].status is not PASS, (code, found[code].summary)
        assert found[code].status is not ItemStatus.NOT_APPLICABLE, code


def test_a_fail_on_a_partial_copy_stands(tmp_path: Path) -> None:
    files = without("etc/shadow")
    root = build(tmp_path, files, modes={"etc/passwd": 0o666})
    found = {f.code: f for f in run_audit(root, os_name="Linux", copy=True).findings}
    assert found["U-16"].status is FAIL
    assert found["U-18"].status is UNKNOWN


def test_a_whole_copy_passes_and_carries_the_note_on_copies(tmp_path: Path) -> None:
    result = run_audit(build(tmp_path), os_name="Linux", copy=True)
    found = {f.code: f for f in result.findings}
    assert found["U-18"].status is PASS, found["U-18"].summary
    assert any("설정 사본을 점검했습니다" in note for note in result.notes)
    host = run_audit(tmp_path, os_name="Linux")
    assert all("설정 사본을 점검했습니다" not in note for note in host.notes)


def test_the_result_of_a_copy_does_not_name_this_computer(tmp_path: Path) -> None:
    root = build(tmp_path)
    assert run_audit(root, os_name="Linux", copy=True).hostname == ""
    assert run_audit(root, os_name="Linux").hostname != ""

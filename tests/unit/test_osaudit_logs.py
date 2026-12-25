"""``webposture audit`` on Linux: the patch (U-64) and log (U-65 to U-67) items.

U-67 reads file owners, so — as in the other osaudit tests — the running user is named
``root`` in the test `/etc/passwd`, which works at any UID.
"""

from __future__ import annotations

import itertools
import os
from pathlib import Path

from webposture.osaudit.model import AUDITED_CODES, ItemStatus, OsFinding
from webposture.osaudit.run import run_audit

FAIL, PASS, REVIEW = ItemStatus.FAIL, ItemStatus.PASS, ItemStatus.REVIEW

ME = os.getuid()
_counter = itertools.count()


def build(tmp_path: Path, files: dict[str, str], modes: dict[str, int] | None = None) -> Path:
    modes = modes or {}
    root = tmp_path / f"r{next(_counter)}"
    root.mkdir()
    base = {"etc/passwd": f"root:x:{ME}:{ME}:root:/root:/bin/sh\n", "etc/group": f"root:x:{ME}:\n"}
    base.update(files)
    for rel, text in base.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        p.chmod(modes.get(rel, 0o644))
    return root


def findings_of(root: Path) -> dict[str, OsFinding]:
    return {f.code: f for f in run_audit(root, os_name="Linux").findings}


def test_u64_patch_is_a_review_with_os_version(tmp_path: Path) -> None:
    found = findings_of(build(tmp_path, {"etc/os-release": 'PRETTY_NAME="Ubuntu 22.04"\n'}))
    assert found["U-64"].status is REVIEW
    assert "Ubuntu" in " ".join(found["U-64"].evidence)


def test_u65_time_sync_configured_passes_and_absent_fails(tmp_path: Path) -> None:
    chrony = findings_of(build(tmp_path, {"etc/chrony.conf": "pool 2.pool.ntp.org iburst\n"}))
    assert chrony["U-65"].status is PASS
    ntp = findings_of(build(tmp_path, {"etc/ntp.conf": "server time.example.com\n"}))
    assert ntp["U-65"].status is PASS
    assert findings_of(build(tmp_path, {}))["U-65"].status is FAIL


def test_u66_logging_is_a_review(tmp_path: Path) -> None:
    assert (
        findings_of(build(tmp_path, {"etc/rsyslog.conf": "*.info /var/log/messages\n"}))[
            "U-66"
        ].status
        is REVIEW
    )


def test_u67_log_file_permissions(tmp_path: Path) -> None:
    good = build(tmp_path, {"var/log/messages": "log\n"}, {"var/log/messages": 0o640})
    assert findings_of(good)["U-67"].status is PASS
    loose = build(tmp_path, {"var/log/world.log": "log\n"}, {"var/log/world.log": 0o646})
    found = findings_of(loose)["U-67"]
    assert found.status is FAIL
    assert "world.log" in " ".join(found.evidence)


def test_u67_absent_log_dir_passes(tmp_path: Path) -> None:
    assert findings_of(build(tmp_path, {}))["U-67"].status is PASS


def test_the_whole_unix_chapter_is_covered(tmp_path: Path) -> None:
    # All 67 items are now judged; the run has a finding for each.
    result = run_audit(build(tmp_path, {}), os_name="Linux")
    assert len(result.findings) == 67
    assert {f.code for f in result.findings} == set(AUDITED_CODES)

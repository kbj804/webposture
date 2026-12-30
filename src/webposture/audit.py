"""Local scan log (``~/.webposture/audit.log``): when which domain was scanned.

One JSON object per line. The log stays on the user's machine. A scan that cannot be
logged does not run, so the record of what this tool touched is never incomplete.
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any

from webposture.i18n import tr
from webposture.ownership.store import default_home


class AuditLogError(Exception):
    """The log could not be written."""


def audit_path() -> Path:
    return default_home() / "audit.log"


def record(event: str, when: datetime, **fields: Any) -> None:
    """Append one line to the log. Raises :class:`AuditLogError` if that fails."""
    path = audit_path()
    entry = {"time": when.isoformat(), "event": event, **fields}
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        # A file name need not be valid UTF-8. It is logged with escapes, not refused.
        with os.fdopen(fd, "a", encoding="utf-8", errors="backslashreplace") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError as exc:
        raise AuditLogError(
            tr(
                f"점검 기록({path})을 쓸 수 없습니다: {exc}",
                f"Cannot write the scan log ({path}): {exc}",
            )
        ) from exc

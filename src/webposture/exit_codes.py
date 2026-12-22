"""Process exit codes. These are part of the public CLI contract (CI relies on them)."""

from enum import IntEnum


class ExitCode(IntEnum):
    OK = 0
    """Scan finished and met the threshold."""

    BELOW_THRESHOLD = 1
    """Scan finished but the result is below ``--fail-under``."""

    NOT_VERIFIED = 2
    """Ownership is not verified (or the input is not a verifiable domain). Nothing was scanned."""

    SCAN_FAILED = 3
    """The scan could not run, e.g. because of a network error."""

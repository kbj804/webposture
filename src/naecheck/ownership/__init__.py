"""Domain ownership verification.

Nothing in naecheck may send a probe to a host unless that host has passed
:func:`naecheck.ownership.guard.require_verified`. There is no option to skip it.
"""

from naecheck.ownership.guard import (
    NotVerifiedError,
    TargetAddressError,
    VerificationUnavailableError,
    VerifiedTarget,
    require_verified,
)

__all__ = [
    "NotVerifiedError",
    "TargetAddressError",
    "VerificationUnavailableError",
    "VerifiedTarget",
    "require_verified",
]

"""Domain ownership verification.

Nothing in webposture may send a probe to a host unless that host has passed
:func:`webposture.ownership.guard.require_verified`. There is no option to skip it.
"""

from webposture.ownership.guard import (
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

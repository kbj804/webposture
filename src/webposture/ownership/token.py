"""Verification token and the DNS TXT record that proves it.

The token stays in the local store. DNS carries only its SHA-256 digest, so reading a
domain's public TXT record does not give anyone what they would need to write a matching
entry into their own store.
"""

from __future__ import annotations

import hashlib
import secrets

RECORD_LABEL = "_webposture"
VALUE_PREFIX = "webposture-verify="
TOKEN_BYTES = 32


def new_token() -> str:
    """Return a fresh token with 32 bytes of randomness. It never leaves this machine."""
    return secrets.token_urlsafe(TOKEN_BYTES)


def record_name(domain: str) -> str:
    """Name of the TXT record, e.g. ``_webposture.example.com``."""
    return f"{RECORD_LABEL}.{domain}"


def token_digest(token: str) -> str:
    """Hex SHA-256 of the token. This, not the token, is what goes into DNS."""
    return hashlib.sha256(token.encode()).hexdigest()


def record_value(token: str) -> str:
    """Value of the TXT record, e.g. ``webposture-verify=<sha256 of the token>``."""
    return f"{VALUE_PREFIX}{token_digest(token)}"

"""Verification token and the DNS TXT record that carries it."""

from __future__ import annotations

import secrets

RECORD_LABEL = "_naecheck"
VALUE_PREFIX = "naecheck-verify="
TOKEN_BYTES = 32


def new_token() -> str:
    """Return a fresh token with 32 bytes of randomness. It never leaves this machine."""
    return secrets.token_urlsafe(TOKEN_BYTES)


def record_name(domain: str) -> str:
    """Name of the TXT record, e.g. ``_naecheck.example.com``."""
    return f"{RECORD_LABEL}.{domain}"


def record_value(token: str) -> str:
    """Value of the TXT record, e.g. ``naecheck-verify=<token>``."""
    return f"{VALUE_PREFIX}{token}"

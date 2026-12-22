"""Probes collect raw facts from a host. They only ever see a verified target.

A probe sends read-only traffic: a TLS handshake, or a GET/HEAD request. It never submits
forms, logs in or sends attack payloads. Verdicts are made later, in :mod:`webposture.checks`.
"""

from __future__ import annotations

from typing import Protocol

from webposture.models import Observation
from webposture.ownership.guard import VerifiedTarget


class Probe(Protocol):
    @property
    def name(self) -> str: ...

    def run(self, target: VerifiedTarget) -> Observation: ...


def run_probe(probe: Probe, target: VerifiedTarget) -> Observation:
    """Run ``probe`` against ``target``. This is the only way probes are started.

    The runtime check is deliberate: type hints alone do not stop a caller from passing a
    plain host name, and an unverified host must never reach the network.
    """
    if not isinstance(target, VerifiedTarget):
        raise TypeError(
            "probes only accept a VerifiedTarget from ownership.guard.require_verified()"
        )
    return probe.run(target)


__all__ = ["Probe", "run_probe"]

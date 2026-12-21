"""The TLS probe against the Docker nginx servers. Run by hand: see README.md.

Skipped when the servers are not up, so `pytest tests/lab` is harmless without Docker.
"""

from __future__ import annotations

import socket

import pytest
import unit_helpers
from tls_servers import local_connect

from naecheck.ownership.guard import VerifiedTarget
from naecheck.ownership.store import DomainStore
from naecheck.probes import run_probe
from naecheck.probes.limits import RequestBudget
from naecheck.probes.tls_hello import TlsHelloObservation, TlsHelloProbe

HYBRID = "X25519MLKEM768"

# service: (port, old versions accepted, RSA key exchange accepted, hybrid, preferred group)
EXPECTED = {
    "modern": (8441, False, False, True, HYBRID),
    "no-hybrid": (8442, False, False, False, None),
    "hybrid-last": (8443, False, False, True, "x25519"),
    "legacy": (8444, True, True, None, None),
}


def _target(store: DomainStore) -> VerifiedTarget:
    target: VerifiedTarget = unit_helpers.verified_target(store)
    return target


@pytest.mark.parametrize("service", list(EXPECTED))
def test_lab_server(store: DomainStore, service: str) -> None:
    port, old, rsa_kex, hybrid, preferred = EXPECTED[service]
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
    except OSError:
        pytest.skip(f"lab server {service!r} is not running on port {port}")

    probe = TlsHelloProbe(budget=RequestBudget(min_interval=0), connect=local_connect(port))
    observed = TlsHelloObservation.from_observation(run_probe(probe, _target(store)))
    for record in observed.requests:
        print(f"{service}: {record.url} -> {record.result}")

    assert observed.versions["TLS 1.3"] is True
    assert observed.versions["TLS 1.2"] is True
    assert observed.versions["TLS 1.0"] is old
    assert observed.versions["TLS 1.1"] is old
    assert bool(observed.rsa_key_exchange) is rsa_kex
    if hybrid is not None:
        assert observed.groups[HYBRID] is hybrid
        assert observed.preferred_group == preferred

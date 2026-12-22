"""The TLS probe against the Docker nginx servers. Run by hand: see README.md.

Skipped when the servers are not up, so `pytest tests/lab` is harmless without Docker.
"""

from __future__ import annotations

import socket

import pytest
import unit_helpers
from tls_servers import local_connect

from webposture.ownership.guard import VerifiedTarget
from webposture.ownership.store import DomainStore
from webposture.probes import run_probe
from webposture.probes.limits import RequestBudget
from webposture.probes.tls_hello import TlsHelloObservation, TlsHelloProbe

HYBRID = "X25519MLKEM768"

# service: (port, old versions accepted, RSA key exchange accepted, hybrid, preferred group)
# Only "modern" sets ssl_ciphers. The others keep nginx's default list, which accepts RSA
# key exchange on TLS 1.2 (openssl s_client -cipher AES128-GCM-SHA256 agrees).
EXPECTED = {
    "modern": (8441, False, False, True, HYBRID),
    "no-hybrid": (8442, False, True, False, None),
    "hybrid-last": (8443, False, True, True, "x25519"),
    "legacy": (8444, True, True, None, None),
    # The configuration that the PQC-01 fix tells nginx users to apply.
    "hybrid-example": (8445, False, True, True, HYBRID),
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

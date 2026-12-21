"""TLS ClientHello probe: protocol versions, cipher suites and key exchange groups (M2).

Hybrid post-quantum support is detected without implementing ML-KEM: offer a single group
in ``supported_groups`` with an empty ``key_share`` and see whether the server answers with
a HelloRetryRequest selecting that group, or with a handshake failure alert.
"""

from __future__ import annotations

from naecheck.models import Observation
from naecheck.ownership.guard import VerifiedTarget

# Hybrid ECDHE-MLKEM groups for TLS 1.3 and their code points in the
# IANA "TLS Supported Groups" registry.
HYBRID_GROUPS: dict[str, int] = {
    "X25519MLKEM768": 0x11EC,  # 4588
    "SecP256r1MLKEM768": 0x11EB,  # 4587
    "SecP384r1MLKEM1024": 0x11ED,  # 4589
}


class TlsHelloProbe:
    name = "tls_hello"

    def run(self, target: VerifiedTarget) -> Observation:
        raise NotImplementedError("TLS ClientHello probe arrives in milestone M2")

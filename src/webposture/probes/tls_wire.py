"""TLS wire format: build a ClientHello and read the server's first answer.

Only the first flight is ever exchanged. The probe sends a ClientHello, reads until it has
a ServerHello, a HelloRetryRequest or an alert, and hangs up. No keys are derived, and no
application data is sent, so none of this needs a cryptography library.

References: RFC 8446 (TLS 1.3) section 4.1 and 4.2, RFC 5246 (TLS 1.2) section 7.4.1.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from enum import StrEnum

from webposture.i18n import tr

# --- Protocol versions ---------------------------------------------------------------

TLS10, TLS11, TLS12, TLS13 = 0x0301, 0x0302, 0x0303, 0x0304
VERSION_NAMES: dict[int, str] = {
    0x0300: "SSL 3.0",
    TLS10: "TLS 1.0",
    TLS11: "TLS 1.1",
    TLS12: "TLS 1.2",
    TLS13: "TLS 1.3",
}

# --- Named groups (IANA "TLS Supported Groups") ---------------------------------------

CLASSIC_GROUPS: dict[str, int] = {
    "x25519": 0x001D,
    "secp256r1": 0x0017,
    "secp384r1": 0x0018,
}
# Hybrid ECDHE-MLKEM groups for TLS 1.3, standardised in RFC 10024. The checks PQC-01 and
# PQC-02 and the readiness score are about these three.
HYBRID_GROUPS: dict[str, int] = {
    "X25519MLKEM768": 0x11EC,  # 4588, IANA "Recommended: Y"
    "SecP256r1MLKEM768": 0x11EB,  # 4587
    "SecP384r1MLKEM1024": 0x11ED,  # 4589
}
# ML-KEM on its own, without a classical exchange next to it (draft-ietf-tls-mlkem).
PURE_MLKEM_GROUPS: dict[str, int] = {
    "MLKEM512": 0x0200,  # 512
    "MLKEM768": 0x0201,  # 513
    "MLKEM1024": 0x0202,  # 514
}
# Other hybrid groups in the IANA registry. Each comes from an individual draft.
OTHER_HYBRID_GROUPS: dict[str, int] = {
    "SecP256r1MLKEM512": 0x11E9,  # 4585
    "MLKEM512X25519": 0x11EA,  # 4586
    "curveSM2MLKEM768": 0x11EE,  # 4590
    "MLKEM1024X448": 0x11EF,  # 4591
}
# Pre-standard Kyber hybrids. RFC 10024 obsoletes both, and the registry marks them
# OBSOLETE ("Recommended: D").
OBSOLETE_GROUPS: dict[str, int] = {
    "X25519Kyber768Draft00": 0x6399,  # 25497
    "SecP256r1Kyber768Draft00": 0x639A,  # 25498
}
# Groups that are only listed in the report. They change no verdict and no score.
INVENTORY_GROUPS: dict[str, int] = {
    **PURE_MLKEM_GROUPS,
    **OTHER_HYBRID_GROUPS,
    **OBSOLETE_GROUPS,
}
PROBED_GROUPS: dict[str, int] = {**CLASSIC_GROUPS, **HYBRID_GROUPS, **INVENTORY_GROUPS}
"""Every group the probe asks about, one ClientHello each."""

DEFAULT_GROUPS: tuple[int, ...] = tuple(CLASSIC_GROUPS.values())
# Offered when the question is only "do you speak TLS 1.3 at all?": the hybrid, ML-KEM
# and classical groups above plus the remaining common ones, so that a server with an
# unusual group list still answers. A server that only has hybrid groups would otherwise
# look like it has no TLS 1.3.
DETECTION_GROUPS: tuple[int, ...] = (
    *HYBRID_GROUPS.values(),
    *CLASSIC_GROUPS.values(),
    0x001E,  # x448
    0x0019,  # secp521r1
    0x0100,  # ffdhe2048
    0x0101,  # ffdhe3072
    *PURE_MLKEM_GROUPS.values(),
)
GROUP_NAMES: dict[int, str] = {code: name for name, code in PROBED_GROUPS.items()}

# --- Cipher suites (IANA "TLS Cipher Suites") ----------------------------------------

TLS13_SUITES: dict[int, str] = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
}

# Suites the check TLS-03 calls weak: no encryption, export grade, RC4, DES and 3DES.
WEAK_SUITES: dict[int, str] = {
    0x0001: "TLS_RSA_WITH_NULL_MD5",
    0x0002: "TLS_RSA_WITH_NULL_SHA",
    0x003B: "TLS_RSA_WITH_NULL_SHA256",
    0xC006: "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
    0xC010: "TLS_ECDHE_RSA_WITH_NULL_SHA",
    0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
    0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
    0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0011: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
    0x0014: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
    0x0015: "TLS_DHE_RSA_WITH_DES_CBC_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0013: "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
}

# Suites whose key exchange is plain RSA (no forward secrecy), weak ones excluded.
# ARIA and SEED are included because Korean servers sometimes enable them.
RSA_KEX_SUITES: dict[int, str] = {
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0xC09C: "TLS_RSA_WITH_AES_128_CCM",
    0xC09D: "TLS_RSA_WITH_AES_256_CCM",
    0x0041: "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
    0x0084: "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
    0xC050: "TLS_RSA_WITH_ARIA_128_GCM_SHA256",
    0xC051: "TLS_RSA_WITH_ARIA_256_GCM_SHA384",
    0x0096: "TLS_RSA_WITH_SEED_CBC_SHA",
}

FORWARD_SECRET_SUITES: dict[int, str] = {
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
}

# What a version test offers: everything above, strongest first. A very old server may
# only speak a weak suite, and the question here is the protocol version, not the suite.
ANY_LEGACY_SUITE: tuple[int, ...] = (*FORWARD_SECRET_SUITES, *RSA_KEX_SUITES, *WEAK_SUITES)

SUITE_NAMES: dict[int, str] = {
    **TLS13_SUITES,
    **FORWARD_SECRET_SUITES,
    **RSA_KEX_SUITES,
    **WEAK_SUITES,
}

# --- Alerts (RFC 8446 section 6) -------------------------------------------------------

ALERT_NAMES: dict[int, str] = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    40: "handshake_failure",
    42: "bad_certificate",
    47: "illegal_parameter",
    50: "decode_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    86: "inappropriate_fallback",
    109: "missing_extension",
    110: "unsupported_extension",
    112: "unrecognized_name",
    120: "no_application_protocol",
}

# The fixed ServerHello.random that marks a HelloRetryRequest (RFC 8446 section 4.1.3).
HELLO_RETRY_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

_RECORD_HANDSHAKE = 22
_RECORD_ALERT = 21
_HANDSHAKE_CLIENT_HELLO = 1
_HANDSHAKE_SERVER_HELLO = 2

_EXT_SERVER_NAME = 0
_EXT_SUPPORTED_GROUPS = 10
_EXT_EC_POINT_FORMATS = 11
_EXT_SIGNATURE_ALGORITHMS = 13
_EXT_SUPPORTED_VERSIONS = 43
_EXT_KEY_SHARE = 51
_EXT_RENEGOTIATION_INFO = 0xFF01

_SIGNATURE_ALGORITHMS = (
    0x0403,  # ecdsa_secp256r1_sha256
    0x0503,  # ecdsa_secp384r1_sha384
    0x0603,  # ecdsa_secp521r1_sha512
    0x0807,  # ed25519
    0x0804,  # rsa_pss_rsae_sha256
    0x0805,  # rsa_pss_rsae_sha384
    0x0806,  # rsa_pss_rsae_sha512
    0x0401,  # rsa_pkcs1_sha256
    0x0501,  # rsa_pkcs1_sha384
    0x0601,  # rsa_pkcs1_sha512
    0x0203,  # ecdsa_sha1
    0x0201,  # rsa_pkcs1_sha1
)

CLOSE_NOTIFY = bytes([_RECORD_ALERT, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00])
"""A warning-level close_notify record, sent before hanging up."""


def suite_name(code: int) -> str:
    return SUITE_NAMES.get(code, f"0x{code:04X}")


def group_name(code: int) -> str:
    return GROUP_NAMES.get(code, f"0x{code:04X}")


def alert_name(code: int) -> str:
    return ALERT_NAMES.get(code, f"alert {code}")


def _u16_list(values: tuple[int, ...] | list[int]) -> bytes:
    return b"".join(struct.pack("!H", value) for value in values)


def _extension(kind: int, body: bytes) -> bytes:
    return struct.pack("!HH", kind, len(body)) + body


def build_client_hello(
    host: str,
    *,
    version: int,
    suites: tuple[int, ...] | list[int],
    groups: tuple[int, ...] | list[int] = DEFAULT_GROUPS,
    random: bytes | None = None,
) -> bytes:
    """One TLS record holding a ClientHello.

    ``version`` is the highest version offered. For TLS 1.3 the hello carries
    ``supported_versions`` with 1.3 alone and an **empty** ``key_share``, which RFC 8446
    section 4.2.8 allows when the client wants a HelloRetryRequest. A server that speaks
    TLS 1.3 and one of ``groups`` answers with a HelloRetryRequest naming the group it
    picked. That reveals group support without computing any key share.
    """
    is_tls13 = version == TLS13
    legacy_version = TLS12 if is_tls13 else version
    client_random = random if random is not None else os.urandom(32)
    # TLS 1.3 middlebox compatibility mode sends a 32-byte legacy session id.
    session_id = os.urandom(32) if is_tls13 else b""

    name = host.encode("ascii")
    server_name = struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    group_list = _u16_list(groups)
    extensions = [
        _extension(_EXT_SERVER_NAME, server_name),
        _extension(_EXT_SUPPORTED_GROUPS, struct.pack("!H", len(group_list)) + group_list),
        _extension(_EXT_EC_POINT_FORMATS, b"\x01\x00"),
        _extension(
            _EXT_SIGNATURE_ALGORITHMS,
            struct.pack("!H", 2 * len(_SIGNATURE_ALGORITHMS)) + _u16_list(_SIGNATURE_ALGORITHMS),
        ),
    ]
    if is_tls13:
        extensions.append(_extension(_EXT_SUPPORTED_VERSIONS, b"\x02" + struct.pack("!H", TLS13)))
        extensions.append(_extension(_EXT_KEY_SHARE, b"\x00\x00"))
    else:
        extensions.append(_extension(_EXT_RENEGOTIATION_INFO, b"\x00"))
    extension_block = b"".join(extensions)

    suite_list = _u16_list(suites)
    body = (
        struct.pack("!H", legacy_version)
        + client_random
        + bytes([len(session_id)])
        + session_id
        + struct.pack("!H", len(suite_list))
        + suite_list
        + b"\x01\x00"  # compression methods: null only
        + struct.pack("!H", len(extension_block))
        + extension_block
    )
    handshake = bytes([_HANDSHAKE_CLIENT_HELLO]) + len(body).to_bytes(3, "big") + body
    # Record version 0x0301 is what every stack sends for a first ClientHello.
    return struct.pack("!BHH", _RECORD_HANDSHAKE, TLS10, len(handshake)) + handshake


class AnswerKind(StrEnum):
    SERVER_HELLO = "server_hello"
    HELLO_RETRY = "hello_retry_request"
    ALERT = "alert"
    CLOSED = "closed"
    """The server hung up without a TLS answer."""

    TIMEOUT = "timeout"
    GARBAGE = "garbage"
    """The bytes that came back were not TLS."""


@dataclass(frozen=True)
class Answer:
    """The server's reply to one ClientHello."""

    kind: AnswerKind
    version: int | None = None
    """Negotiated version: ``supported_versions`` if present, else ``server_version``."""

    suite: int | None = None
    group: int | None = None
    alert: int | None = None

    @property
    def accepted(self) -> bool:
        return self.kind in {AnswerKind.SERVER_HELLO, AnswerKind.HELLO_RETRY}

    @property
    def refused(self) -> bool:
        """The server clearly said no (an alert, or it simply hung up)."""
        return self.kind in {AnswerKind.ALERT, AnswerKind.CLOSED}

    def describe(self) -> str:
        if self.kind is AnswerKind.ALERT:
            return f"alert {alert_name(self.alert or 0)}"
        if self.accepted:
            label = "HelloRetryRequest" if self.kind is AnswerKind.HELLO_RETRY else "ServerHello"
            parts = [VERSION_NAMES.get(self.version or 0, "?")]
            if self.suite is not None:
                parts.append(suite_name(self.suite))
            if self.group is not None:
                parts.append(group_name(self.group))
            return f"{label} ({', '.join(parts)})"
        return {
            AnswerKind.CLOSED: tr("연결을 끊음", "connection closed"),
            AnswerKind.TIMEOUT: tr("응답 없음(시간 초과)", "no response (timed out)"),
            AnswerKind.GARBAGE: tr("TLS가 아닌 응답", "non-TLS response"),
        }[self.kind]


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def take(self, count: int) -> bytes:
        if self.offset + count > len(self.data):
            raise ValueError("truncated")
        chunk = self.data[self.offset : self.offset + count]
        self.offset += count
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    @property
    def remaining(self) -> int:
        return len(self.data) - self.offset


def parse_server_hello(body: bytes) -> Answer:
    """Parse the body of a ServerHello handshake message (or a HelloRetryRequest)."""
    reader = _Reader(body)
    version = reader.u16()
    random = reader.take(32)
    reader.take(reader.u8())  # legacy_session_id_echo
    suite = reader.u16()
    reader.u8()  # legacy_compression_method
    group: int | None = None
    is_retry = random == HELLO_RETRY_RANDOM

    if reader.remaining >= 2:
        extensions = _Reader(reader.take(reader.u16()))
        while extensions.remaining >= 4:
            kind = extensions.u16()
            data = _Reader(extensions.take(extensions.u16()))
            if kind == _EXT_SUPPORTED_VERSIONS and data.remaining >= 2:
                version = data.u16()
            elif kind == _EXT_KEY_SHARE and data.remaining >= 2:
                # HelloRetryRequest: selected_group. ServerHello: group, then the share.
                group = data.u16()
    return Answer(
        kind=AnswerKind.HELLO_RETRY if is_retry else AnswerKind.SERVER_HELLO,
        version=version,
        suite=suite,
        group=group,
    )


class AnswerParser:
    """Feed it bytes from the socket until :attr:`answer` is set."""

    MAX_BYTES = 64 * 1024
    MAX_SERVER_HELLO = 8 * 1024
    """The largest real ServerHello carries an ML-KEM-1024 share, under 2 KB."""

    def __init__(self) -> None:
        self._buffer = b""
        self._handshake = b""
        self._seen = 0
        self.answer: Answer | None = None

    def feed(self, data: bytes) -> Answer | None:
        self._buffer += data
        self._seen += len(data)
        try:
            self._consume()
        except ValueError:
            self.answer = Answer(AnswerKind.GARBAGE)
        if self.answer is None and self._seen > self.MAX_BYTES:
            self.answer = Answer(AnswerKind.GARBAGE)
        return self.answer

    def _consume(self) -> None:
        while self.answer is None and len(self._buffer) >= 5:
            kind, major, _minor, length = struct.unpack("!BBBH", self._buffer[:5])
            if major != 3 or kind not in {20, _RECORD_ALERT, _RECORD_HANDSHAKE, 23}:
                raise ValueError("not a TLS record")
            if len(self._buffer) < 5 + length:
                return
            payload, self._buffer = self._buffer[5 : 5 + length], self._buffer[5 + length :]
            if kind == _RECORD_ALERT:
                if len(payload) < 2:
                    raise ValueError("short alert")
                self.answer = Answer(AnswerKind.ALERT, alert=payload[1])
            elif kind == _RECORD_HANDSHAKE:
                self._handshake += payload
                self._parse_handshake()
            else:
                raise ValueError("unexpected record before ServerHello")

    def _parse_handshake(self) -> None:
        if len(self._handshake) < 4:
            return
        kind = self._handshake[0]
        length = int.from_bytes(self._handshake[1:4], "big")
        if kind != _HANDSHAKE_SERVER_HELLO:
            raise ValueError("first handshake message is not a ServerHello")
        if length > self.MAX_SERVER_HELLO:
            raise ValueError("ServerHello too large to be real")
        if len(self._handshake) < 4 + length:
            return
        self.answer = parse_server_hello(self._handshake[4 : 4 + length])

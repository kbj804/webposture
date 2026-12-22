"""ClientHello building and answer parsing, byte by byte."""

from __future__ import annotations

import ssl
import struct

import pytest

from webposture.probes.tls_wire import (
    ANY_LEGACY_SUITE,
    HELLO_RETRY_RANDOM,
    HYBRID_GROUPS,
    INVENTORY_GROUPS,
    OBSOLETE_GROUPS,
    OTHER_HYBRID_GROUPS,
    PROBED_GROUPS,
    PURE_MLKEM_GROUPS,
    RSA_KEX_SUITES,
    SUITE_NAMES,
    TLS10,
    TLS12,
    TLS13,
    TLS13_SUITES,
    WEAK_SUITES,
    Answer,
    AnswerKind,
    AnswerParser,
    build_client_hello,
)


def parse_client_hello(record: bytes) -> dict[str, object]:
    """A small independent ClientHello parser, used only to check the builder."""
    kind, record_version, length = struct.unpack("!BHH", record[:5])
    body = record[5:]
    assert kind == 22 and len(body) == length
    assert body[0] == 1 and int.from_bytes(body[1:4], "big") == len(body) - 4
    offset = 4
    version = int.from_bytes(body[offset : offset + 2], "big")
    offset += 2 + 32
    session_length = body[offset]
    offset += 1 + session_length
    suite_bytes = int.from_bytes(body[offset : offset + 2], "big")
    offset += 2
    suites = [
        int.from_bytes(body[offset + i : offset + i + 2], "big") for i in range(0, suite_bytes, 2)
    ]
    offset += suite_bytes
    assert body[offset : offset + 2] == b"\x01\x00"
    offset += 2
    extension_bytes = int.from_bytes(body[offset : offset + 2], "big")
    offset += 2
    assert offset + extension_bytes == len(body)
    extensions: dict[int, bytes] = {}
    while offset < len(body):
        ext, size = struct.unpack("!HH", body[offset : offset + 4])
        extensions[ext] = body[offset + 4 : offset + 4 + size]
        offset += 4 + size
    return {
        "record_version": record_version,
        "version": version,
        "session_length": session_length,
        "suites": suites,
        "extensions": extensions,
    }


def test_tls13_hello_asks_for_a_hello_retry_request() -> None:
    hello = parse_client_hello(
        build_client_hello(
            "example.com",
            version=TLS13,
            suites=tuple(TLS13_SUITES),
            groups=[HYBRID_GROUPS["X25519MLKEM768"]],
        )
    )
    extensions = hello["extensions"]
    assert isinstance(extensions, dict)
    assert hello["record_version"] == TLS10
    assert hello["version"] == TLS12  # legacy_version stays 1.2 in TLS 1.3
    assert hello["session_length"] == 32
    assert hello["suites"] == [0x1301, 0x1302, 0x1303]
    assert extensions[43] == b"\x02\x03\x04"  # supported_versions: TLS 1.3 only
    assert extensions[51] == b"\x00\x00"  # key_share: empty list of shares
    assert extensions[10] == b"\x00\x02\x11\xec"  # supported_groups: X25519MLKEM768
    assert extensions[0] == b"\x00\x0e\x00\x00\x0bexample.com"


def test_legacy_hello_has_no_tls13_extensions() -> None:
    hello = parse_client_hello(
        build_client_hello("example.com", version=TLS10, suites=ANY_LEGACY_SUITE)
    )
    extensions = hello["extensions"]
    assert isinstance(extensions, dict)
    assert hello["version"] == TLS10
    assert hello["session_length"] == 0
    assert 43 not in extensions and 51 not in extensions
    assert extensions[0xFF01] == b"\x00"
    assert hello["suites"] == list(ANY_LEGACY_SUITE)


def test_hybrid_group_code_points() -> None:
    assert HYBRID_GROUPS == {
        "X25519MLKEM768": 4588,
        "SecP256r1MLKEM768": 4587,
        "SecP384r1MLKEM1024": 4589,
    }


def test_inventory_group_code_points() -> None:
    """Decimal values as printed in the IANA "TLS Supported Groups" registry."""
    assert PURE_MLKEM_GROUPS == {"MLKEM512": 512, "MLKEM768": 513, "MLKEM1024": 514}
    assert OTHER_HYBRID_GROUPS == {
        "SecP256r1MLKEM512": 4585,
        "MLKEM512X25519": 4586,
        "curveSM2MLKEM768": 4590,
        "MLKEM1024X448": 4591,
    }
    assert OBSOLETE_GROUPS == {
        "X25519Kyber768Draft00": 25497,
        "SecP256r1Kyber768Draft00": 25498,
    }
    codes = list(PROBED_GROUPS.values())
    assert len(codes) == len(set(codes))
    # The readiness checks stay about the RFC 10024 groups.
    assert not set(INVENTORY_GROUPS) & set(HYBRID_GROUPS)


def test_suite_tables_do_not_overlap() -> None:
    assert not set(WEAK_SUITES) & set(RSA_KEX_SUITES)
    assert len(ANY_LEGACY_SUITE) == len(set(ANY_LEGACY_SUITE))
    for code, name in WEAK_SUITES.items():
        assert any(word in name for word in ("NULL", "EXPORT", "RC4", "DES")), hex(code)
    for name in RSA_KEX_SUITES.values():
        assert name.startswith("TLS_RSA_WITH_")


def test_suite_code_points_agree_with_openssl() -> None:
    """Every suite OpenSSL knows under the same code must be the same suite."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    openssl = {cipher["id"] & 0xFFFF: cipher for cipher in context.get_ciphers()}
    compared = 0
    for code, name in SUITE_NAMES.items():
        if code not in openssl or code in TLS13_SUITES:
            continue
        compared += 1
        ours = name.removeprefix("TLS_").replace("_WITH_", "_").split("_")
        description = openssl[code]["description"]
        if "NULL" in name:
            assert "Enc=None" in description, name
        if name.startswith("TLS_RSA_WITH_"):
            assert openssl[code]["kea"] == "kx-rsa", name
        if ours[0] == "ECDHE":
            assert openssl[code]["kea"] == "kx-ecdhe", name
        if "GCM" in name:
            assert "GCM" in openssl[code]["name"], name
    assert compared >= 20


# --- answers --------------------------------------------------------------------------


def server_hello(
    *,
    version: int = TLS12,
    suite: int = 0xC02F,
    random: bytes = b"\x11" * 32,
    extensions: bytes = b"",
) -> bytes:
    body = struct.pack("!H", version) + random + b"\x00" + struct.pack("!H", suite) + b"\x00"
    if extensions:
        body += struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, TLS12, len(handshake)) + handshake


def extension(kind: int, body: bytes) -> bytes:
    return struct.pack("!HH", kind, len(body)) + body


def parse(data: bytes) -> Answer | None:
    return AnswerParser().feed(data)


def test_tls12_server_hello() -> None:
    answer = parse(server_hello())
    assert answer == Answer(AnswerKind.SERVER_HELLO, version=TLS12, suite=0xC02F)
    assert answer.accepted and not answer.refused
    assert answer.describe() == "ServerHello (TLS 1.2, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)"


def test_tls10_server_hello_without_extensions() -> None:
    answer = parse(server_hello(version=TLS10, suite=0x000A))
    assert answer is not None and answer.version == TLS10 and answer.suite == 0x000A


def test_hello_retry_request_names_the_group() -> None:
    extensions = extension(43, b"\x03\x04") + extension(51, b"\x11\xec")
    answer = parse(server_hello(suite=0x1301, random=HELLO_RETRY_RANDOM, extensions=extensions))
    assert answer == Answer(AnswerKind.HELLO_RETRY, version=TLS13, suite=0x1301, group=0x11EC)
    assert (
        answer.describe() == "HelloRetryRequest (TLS 1.3, TLS_AES_128_GCM_SHA256, X25519MLKEM768)"
    )


def test_tls13_server_hello_with_a_key_share() -> None:
    share = b"\x00\x1d\x00\x20" + b"\x22" * 32
    answer = parse(
        server_hello(suite=0x1302, extensions=extension(51, share) + extension(43, b"\x03\x04"))
    )
    assert answer == Answer(AnswerKind.SERVER_HELLO, version=TLS13, suite=0x1302, group=0x001D)


@pytest.mark.parametrize(
    ("code", "text"), [(40, "handshake_failure"), (70, "protocol_version"), (199, "alert 199")]
)
def test_alert(code: int, text: str) -> None:
    answer = parse(bytes([21, 3, 3, 0, 2, 2, code]))
    assert answer == Answer(AnswerKind.ALERT, alert=code)
    assert answer.refused and not answer.accepted
    assert answer.describe() == f"alert {text}"


def test_answer_split_across_reads_and_records() -> None:
    data = server_hello()
    # Same handshake message, cut into two TLS records, delivered one byte at a time.
    handshake = data[5:]
    first, second = handshake[:10], handshake[10:]
    stream = (
        struct.pack("!BHH", 22, TLS12, len(first))
        + first
        + struct.pack("!BHH", 22, TLS12, len(second))
        + second
    )
    parser = AnswerParser()
    result = None
    for index in range(len(stream)):
        result = parser.feed(stream[index : index + 1])
        if index < len(stream) - 1:
            assert result is None
    assert result == Answer(AnswerKind.SERVER_HELLO, version=TLS12, suite=0xC02F)


def test_data_after_the_server_hello_is_ignored() -> None:
    answer = parse(server_hello() + b"\x16\x03\x03\x00\x04\x0b\x00\x00\x00")
    assert answer is not None and answer.kind is AnswerKind.SERVER_HELLO


@pytest.mark.parametrize(
    "data",
    [
        b"HTTP/1.1 400 Bad Request\r\n\r\n",
        b"SSH-2.0-OpenSSH_9.6\r\n",
        bytes([22, 3, 3, 0, 4, 11, 0, 0, 0]),  # a Certificate message first
        bytes([21, 3, 3, 0, 1, 2]),  # an alert that is too short
        bytes([23, 3, 3, 0, 1, 0]),  # application data before any hello
        struct.pack("!BHH", 22, TLS12, 6) + b"\x02\x00\x00\x02\x03\x03",  # truncated hello
    ],
)
def test_garbage(data: bytes) -> None:
    answer = parse(data)
    assert answer == Answer(AnswerKind.GARBAGE)
    assert not answer.accepted and not answer.refused


def test_an_oversized_server_hello_is_not_believed() -> None:
    # A ServerHello that claims to be 65535 bytes long: no real one comes close.
    answer = parse(struct.pack("!BHH", 22, TLS12, 4) + b"\x02\x00\xff\xff")
    assert answer == Answer(AnswerKind.GARBAGE)

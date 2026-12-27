"""Tests for the network-device audit (KISA network chapter N-01 to N-38, Cisco IOS)."""

from __future__ import annotations

from webposture.netaudit.model import AUDITED_CODES, NET_ITEMS, Vendor
from webposture.netaudit.run import run_net_audit
from webposture.serverside.model import ItemStatus

HARDENED = """\
hostname R1
service password-encryption
enable secret 5 $1$abc$xyz
security passwords min-length 8
login block-for 120 attempts 3 within 60
no ip source-route
no cdp run
no service pad
no ip domain-lookup
no ip bootp server
service tcp-keepalives-in
service tcp-keepalives-out
service timestamps log datetime msec
ntp server 10.0.0.9
logging host 10.0.0.8
banner motd ^Authorized access only^
snmp-server community Str0ng!Key RO 20
access-list 20 permit 10.0.0.0 0.0.0.255
access-list 150 deny ip 10.0.0.0 0.255.255.255 any
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 no ip proxy-arp
 no ip redirects
 no ip unreachables
 ip access-group 150 in
interface GigabitEthernet0/1
 shutdown
line con 0
 exec-timeout 5 0
line vty 0 4
 access-class 20 in
 exec-timeout 5 0
 transport input ssh
 login local
line aux 0
 no exec
 transport input none
 exec-timeout 5 0
"""

WEAK = """\
hostname R1
enable password cleartextpw
ip http server
service tcp-small-servers
tftp-server flash:ios.bin
snmp-server community public RW
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 ip proxy-arp
 ip directed-broadcast
 ip mask-reply
line con 0
 exec-timeout 0 0
line vty 0 4
 transport input telnet
 login
"""


def _by_code(config: str) -> dict[str, ItemStatus]:
    audit = run_net_audit(config)
    return {f.code: f.status for f in audit.findings}


def test_all_38_items_are_judged() -> None:
    audit = run_net_audit(HARDENED)
    assert len(audit.findings) == 38
    assert {f.code for f in audit.findings} == set(AUDITED_CODES)
    assert len(NET_ITEMS) == 38


def test_hardened_config_has_no_fails() -> None:
    statuses = _by_code(HARDENED)
    assert not [c for c, s in statuses.items() if s is ItemStatus.FAIL]
    # The policy, topology and version items stay review even on a clean config.
    review = {c for c, s in statuses.items() if s is ItemStatus.REVIEW}
    assert review == {"N-01", "N-02", "N-05", "N-09", "N-12", "N-13", "N-14", "N-17",
                      "N-22", "N-23", "N-24"}  # fmt: skip


def test_weak_config_flags_the_expected_items() -> None:
    s = _by_code(WEAK)
    assert s["N-03"] is ItemStatus.FAIL  # cleartext enable password, no encryption
    assert s["N-06"] is ItemStatus.FAIL  # no access-class on vty
    assert s["N-07"] is ItemStatus.FAIL  # exec-timeout 0 0 is unlimited
    assert s["N-08"] is ItemStatus.FAIL  # telnet allowed
    assert s["N-10"] is ItemStatus.FAIL  # no banner
    assert s["N-15"] is ItemStatus.FAIL  # no ntp
    assert s["N-18"] is ItemStatus.FAIL  # community "public"
    assert s["N-20"] is ItemStatus.FAIL  # RW community
    assert s["N-21"] is ItemStatus.FAIL  # tftp-server present
    assert s["N-25"] is ItemStatus.FAIL  # no keepalive
    assert s["N-27"] is ItemStatus.FAIL  # ip http server
    assert s["N-28"] is ItemStatus.FAIL  # small servers
    assert s["N-30"] is ItemStatus.FAIL  # no cdp block (default on)
    assert s["N-32"] is ItemStatus.FAIL  # no source-route block
    assert s["N-33"] is ItemStatus.FAIL  # proxy-arp left on
    assert s["N-34"] is ItemStatus.FAIL  # unreachable/redirect left on
    assert s["N-36"] is ItemStatus.FAIL  # no domain-lookup block
    assert s["N-38"] is ItemStatus.FAIL  # mask-reply enabled


def test_lockout_threshold_boundary() -> None:
    over = "login block-for 60 attempts 9 within 60\n"
    ok = "login block-for 60 attempts 5 within 60\n"
    assert _by_code(over)["N-04"] is ItemStatus.FAIL
    assert _by_code(ok)["N-04"] is ItemStatus.PASS


def test_default_off_services_pass_when_absent() -> None:
    # finger, small servers, identd, mask-reply, directed-broadcast are off by default.
    s = _by_code("hostname R1\ninterface Gi0/0\n ip address 10.0.0.1 255.255.255.0\n")
    assert s["N-26"] is ItemStatus.PASS
    assert s["N-28"] is ItemStatus.PASS
    assert s["N-35"] is ItemStatus.PASS
    assert s["N-38"] is ItemStatus.PASS
    assert s["N-31"] is ItemStatus.PASS
    # but default-on features are a fail when their disabling line is absent.
    assert s["N-30"] is ItemStatus.FAIL
    assert s["N-32"] is ItemStatus.FAIL
    assert s["N-37"] is ItemStatus.FAIL


def test_snmp_off_passes_the_snmp_items() -> None:
    s = _by_code("hostname R1\n")
    assert s["N-17"] is ItemStatus.PASS
    assert s["N-18"] is ItemStatus.PASS
    assert s["N-19"] is ItemStatus.PASS
    assert s["N-20"] is ItemStatus.PASS


def test_secrets_are_masked_in_evidence() -> None:
    config = (
        "enable password SuperSecret123\n"
        "username admin privilege 15 password 0 UserPassXYZ\n"
        "snmp-server community TopSecretComm RW\n"
        "snmp-server host 10.0.0.9 version 2c HostCommStr\n"
        "snmp-server host 10.0.0.8 HostCommPlain config bgp\n"
        "snmp-server host 10.0.0.7 vrf MGMT HostCommVrf\n"
        "snmp-server host nms.example.com HostCommName\n"
        "snmp-server user bob grp auth sha AuthKeySha99 priv aes 128 PrivKeyAes88\n"
    )
    audit = run_net_audit(config)
    blob = "\n".join(line for f in audit.findings for line in f.evidence)
    for secret in [
        "SuperSecret123",
        "UserPassXYZ",
        "TopSecretComm",
        "HostCommStr",
        "HostCommPlain",
        "HostCommVrf",
        "HostCommName",
        "AuthKeySha99",
        "PrivKeyAes88",
    ]:
        assert secret not in blob, f"leaked {secret}"
    assert "<redacted>" in blob


def test_snmp_host_masking_fails_closed() -> None:
    from webposture.netaudit.config import mask_secret

    # The community on an snmp-server host line is positional, and its grammar varies, so the
    # masker must fail closed: an unrecognised clause before the community must not leak it.
    forms = [
        "snmp-server host 10.0.0.1 S3CR3TCOMM",
        "snmp-server host 10.0.0.1 S3CR3TCOMM config bgp",
        "snmp-server host 10.0.0.2 vrf MGMT S3CR3TCOMM",
        "snmp-server host host.example.com S3CR3TCOMM",
        "snmp-server host 10.0.0.3 traps version 2c S3CR3TCOMM bgp",
        "snmp-server host 10.0.0.4 version 3 auth S3CR3TCOMM",
        "snmp-server host 10.0.0.5 udp-port 1234 S3CR3TCOMM",
        "snmp-server host 10.0.0.6 unknownclause S3CR3TCOMM",
        "snmp-server host 10.0.0.7 vrf M a b c S3CR3TCOMM trailing",
    ]
    for line in forms:
        masked = mask_secret(line)
        assert "S3CR3TCOMM" not in masked, line
        assert "<redacted>" in masked, line


def test_snmp_user_keys_masking_fails_closed() -> None:
    from webposture.netaudit.config import mask_secret

    # The SNMPv3 auth/priv secrets on an snmp-server user line follow an algorithm whose
    # spelling varies (sha, sha-2 256, aes 128, des56, ...), so the masker must fail closed:
    # an algorithm spelling it does not know must not leave the key exposed.
    forms = [
        "snmp-server user u grp v3 auth sha AUTHK3Y priv aes 128 PRIVK3Y",
        "snmp-server user u grp v3 auth sha-2 256 AUTHK3Y priv des56 PRIVK3Y",
        "snmp-server user u grp v3 auth sha-384 AUTHK3Y priv aes256 PRIVK3Y access MYACL",
        "snmp-server user u grp v3 encrypted auth md5 AUTHK3Y priv 3des PRIVK3Y",
        "snmp-server user u grp v3 auth weird two AUTHK3Y priv odd spelling PRIVK3Y",
    ]
    for line in forms:
        masked = mask_secret(line)
        assert "AUTHK3Y" not in masked, line
        assert "PRIVK3Y" not in masked, line
        assert "<redacted>" in masked, line


def test_strong_community_passes_complexity() -> None:
    s = _by_code("snmp-server community Aa1!Aa1! RO 10\naccess-list 10 permit 10.0.0.0 0.0.0.255\n")
    assert s["N-18"] is ItemStatus.PASS


def test_other_vendor_is_not_judged_yet() -> None:
    audit = run_net_audit("set system services ssh\n", vendor=Vendor.JUNIPER)
    assert all(f.status is ItemStatus.UNKNOWN for f in audit.findings)
    assert any("Juniper" in n for n in audit.notes)


def test_patch_item_is_always_review() -> None:
    assert _by_code(HARDENED)["N-12"] is ItemStatus.REVIEW
    assert _by_code(WEAK)["N-12"] is ItemStatus.REVIEW


def test_empty_config_does_not_crash() -> None:
    audit = run_net_audit("")
    assert len(audit.findings) == 38

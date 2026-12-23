"""TLS ClientHello probe: protocol versions, cipher suites and key exchange groups.

Each test is one short connection: send a ClientHello shaped to ask a single question,
read the server's first answer, hang up. No handshake is completed here, so the result
does not depend on what the local OpenSSL can do. That matters for the hybrid
post-quantum groups, which many installed OpenSSL versions cannot negotiate.

Hybrid group support is found without implementing ML-KEM: offer one group in
``supported_groups`` with an empty ``key_share``. A TLS 1.3 server that supports the
group answers with a HelloRetryRequest naming it; one that does not answers with an
alert.

A scan makes between twenty and thirty of these connections. They all go to one of the addresses the
ownership gate checked, and each one is counted against the request budget.
"""

from __future__ import annotations

import contextlib
import socket
from collections.abc import Callable
from dataclasses import dataclass, field

from pydantic import BaseModel, Field

from webposture.i18n import tr
from webposture.models import Observation, RequestRecord
from webposture.ownership.guard import VerifiedTarget
from webposture.probes.limits import RequestBudget, RequestBudgetExceededError
from webposture.probes.tls_wire import (
    ANY_LEGACY_SUITE,
    CLASSIC_GROUPS,
    CLOSE_NOTIFY,
    DEFAULT_GROUPS,
    DETECTION_GROUPS,
    HYBRID_GROUPS,
    INVENTORY_GROUPS,
    OBSOLETE_GROUPS,
    PROBED_GROUPS,
    PURE_MLKEM_GROUPS,
    RSA_KEX_SUITES,
    TLS10,
    TLS11,
    TLS12,
    TLS13,
    TLS13_SUITES,
    VERSION_NAMES,
    WEAK_SUITES,
    Answer,
    AnswerKind,
    AnswerParser,
    build_client_hello,
    group_name,
    suite_name,
)

MAX_ADDRESSES = 3
MAX_WEAK_ROUNDS = 4
"""How many accepted weak suites are listed before the probe stops asking."""

LEGACY_VERSIONS = (TLS12, TLS11, TLS10)

Connect = Callable[[str, int, float], socket.socket]


def direct_connect(address: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((address, port), timeout=timeout)


class TlsHelloObservation(BaseModel):
    """What the ClientHello tests found. ``None`` always means "could not tell"."""

    host: str
    address: str | None = None
    error: str | None = None
    """Set when port 443 could not be reached at all."""

    refused: bool = False
    """True when every address refused the connection on port 443."""

    versions: dict[str, bool | None] = Field(default_factory=dict)
    """``"TLS 1.0"`` ... ``"TLS 1.3"``: does the server accept it?"""

    weak_suites: list[str] | None = None
    """Weak suites the server accepted. Empty list: none."""

    rsa_key_exchange: list[str] | None = None
    """RSA key exchange suites the server accepted. Empty list: none."""

    retry_works: bool | None = None
    """Did the server answer the empty-key-share hello with a HelloRetryRequest?"""

    groups: dict[str, bool | None] = Field(default_factory=dict)
    preferred_group: str | None = None
    """The group the server picked when hybrid and classic groups were offered together."""

    preference_offered: list[str] = Field(default_factory=list)
    control_failed: bool = False
    """The server stopped answering a hello it had answered before (rate limiting?)."""

    requests: list[RequestRecord] = Field(default_factory=list)

    @property
    def hybrid_groups(self) -> dict[str, bool | None]:
        return {name: self.groups.get(name) for name in HYBRID_GROUPS}

    @property
    def pure_mlkem_supported(self) -> list[str]:
        """ML-KEM groups without a classical exchange that the server accepts."""
        return [name for name in PURE_MLKEM_GROUPS if self.groups.get(name)]

    @property
    def obsolete_supported(self) -> list[str]:
        """Pre-standard Kyber groups that the server still accepts."""
        return [name for name in OBSOLETE_GROUPS if self.groups.get(name)]

    @classmethod
    def from_observation(cls, observation: Observation) -> TlsHelloObservation:
        return cls.model_validate(observation.data)


class _UnreachableError(Exception):
    pass


@dataclass
class _Run:
    """State of one probe run: the address in use and where each verdict came from."""

    target: VerifiedTarget
    budget: RequestBudget
    connect: Connect
    connect_timeout: float
    read_timeout: float
    observed: TlsHelloObservation
    address: str | None = None
    # Verdicts that rest on "the server hung up". They are withdrawn if the control fails.
    closed_evidence: list[Callable[[], None]] = field(default_factory=list)

    def hello(
        self,
        label: str,
        *,
        version: int,
        suites: tuple[int, ...] | list[int],
        groups: tuple[int, ...] | list[int] = DEFAULT_GROUPS,
    ) -> Answer:
        payload = build_client_hello(
            self.target.host, version=version, suites=suites, groups=groups
        )
        sock = self._open()
        if sock is None:
            answer = Answer(AnswerKind.TIMEOUT)
        else:
            with sock:
                answer = self._exchange(sock, payload)
        self.observed.requests.append(
            RequestRecord(
                method="TLS",
                url=f"{self.target.host}:443 ClientHello ({label})",
                address=self.address or "-",
                result=answer.describe(),
            )
        )
        return answer

    def _open(self) -> socket.socket | None:
        """Connect to the address in use. The first call picks the address."""
        if self.address is not None:
            self.budget.spend()
            try:
                return self.connect(self.address, 443, self.connect_timeout)
            except OSError:
                return None
        last: OSError | None = None
        addresses = self.target.addresses[:MAX_ADDRESSES]
        refused = 0
        for address in addresses:
            self.budget.spend()
            try:
                sock = self.connect(address, 443, self.connect_timeout)
            except OSError as exc:
                last = exc
                refused += int(isinstance(exc, ConnectionRefusedError))
                continue
            self.address = address
            self.observed.address = address
            return sock
        self.observed.refused = bool(addresses) and refused == len(addresses)
        raise _UnreachableError(describe_os_error(last))

    def _exchange(self, sock: socket.socket, payload: bytes) -> Answer:
        parser = AnswerParser()
        try:
            sock.settimeout(self.read_timeout)
            sock.sendall(payload)
            while True:
                data = sock.recv(16384)
                if not data:
                    return Answer(AnswerKind.CLOSED)
                answer = parser.feed(data)
                if answer is not None:
                    break
        except TimeoutError:
            return Answer(AnswerKind.TIMEOUT)
        except OSError:
            return Answer(AnswerKind.CLOSED)
        with contextlib.suppress(OSError):
            sock.sendall(CLOSE_NOTIFY)
        return answer


def describe_os_error(exc: OSError | None) -> str:
    if isinstance(exc, ConnectionRefusedError):
        return tr("연결을 거부했습니다", "the connection was refused")
    if isinstance(exc, TimeoutError):
        return tr("연결 시간이 초과되었습니다", "the connection timed out")
    return tr("연결하지 못했습니다", "could not connect")


def _verdict(answer: Answer, accepted: bool) -> bool | None:
    """Three-valued result of one question: yes, a clear no, or unknown."""
    if accepted:
        return True
    if answer.accepted or answer.refused:
        return False
    return None


@dataclass
class TlsHelloProbe:
    name = "tls_hello"

    budget: RequestBudget = field(default_factory=RequestBudget)
    connect_timeout: float = 5.0
    read_timeout: float = 5.0
    connect: Connect = direct_connect
    """Only tests replace this. Production code connects straight to the address."""

    def run(self, target: VerifiedTarget) -> Observation:
        observed = TlsHelloObservation(host=target.host)
        run = _Run(
            target=target,
            budget=self.budget,
            connect=self.connect,
            connect_timeout=self.connect_timeout,
            read_timeout=self.read_timeout,
            observed=observed,
        )
        error: str | None = None
        try:
            self._versions(run)
            self._weak_suites(run)
            self._rsa_key_exchange(run)
            self._groups(run)
            self._preference(run)
            self._control(run)
        except _UnreachableError as exc:
            observed.error = str(exc)
        except RequestBudgetExceededError as exc:
            error = str(exc)
        return Observation(probe=self.name, data=observed.model_dump(mode="json"), error=error)

    # --- protocol versions ---------------------------------------------------------

    def _versions(self, run: _Run) -> None:
        versions = run.observed.versions
        answer = run.hello(
            "TLS 1.3", version=TLS13, suites=tuple(TLS13_SUITES), groups=DETECTION_GROUPS
        )
        tls13 = answer.accepted and answer.version == TLS13
        self._set(run, versions, "TLS 1.3", answer, tls13)
        run.observed.retry_works = tls13 and answer.kind is AnswerKind.HELLO_RETRY

        for version in LEGACY_VERSIONS:
            name = VERSION_NAMES[version]
            if versions.get(name) is not None:
                continue
            answer = run.hello(name, version=version, suites=ANY_LEGACY_SUITE)
            negotiated = answer.version if answer.accepted else None
            if negotiated is not None and negotiated <= version and negotiated in VERSION_NAMES:
                # Includes SSL 3.0, should a server still answer with it.
                versions[VERSION_NAMES[negotiated]] = True
                if negotiated < version:
                    # The server had the chance to pick `version` and picked lower.
                    versions[name] = False
            else:
                self._set(run, versions, name, answer, False)

    # --- cipher suites -------------------------------------------------------------

    def _highest_legacy(self, run: _Run) -> tuple[int | None, bool]:
        """Highest version up to TLS 1.2 the server accepts, and whether that is certain."""
        versions = run.observed.versions
        for version in LEGACY_VERSIONS:
            if versions.get(VERSION_NAMES[version]):
                return version, True
        certain = all(versions.get(VERSION_NAMES[v]) is False for v in LEGACY_VERSIONS)
        return None, certain

    def _weak_suites(self, run: _Run) -> None:
        highest, certain = self._highest_legacy(run)
        if highest is None:
            # Only TLS 1.3 (or nothing) is on offer, and TLS 1.3 has no weak suites.
            run.observed.weak_suites = [] if certain else None
            return

        accepted: list[str] = []
        ask_at = [highest]
        if highest != TLS10 and run.observed.versions.get("TLS 1.0"):
            ask_at.append(TLS10)  # Export suites only exist up to TLS 1.0.
        for version in ask_at:
            remaining = [code for code in WEAK_SUITES if suite_name(code) not in accepted]
            for _ in range(MAX_WEAK_ROUNDS):
                label = tr(
                    f"약한 스위트만, {VERSION_NAMES[version]}",
                    f"weak suites only, {VERSION_NAMES[version]}",
                )
                answer = run.hello(label, version=version, suites=remaining)
                if answer.accepted and answer.suite in remaining:
                    accepted.append(suite_name(answer.suite))
                    remaining.remove(answer.suite)
                    continue
                if not (answer.accepted or answer.refused):
                    run.observed.weak_suites = accepted or None
                    return
                if answer.kind is AnswerKind.CLOSED:
                    run.closed_evidence.append(lambda: setattr(run.observed, "weak_suites", None))
                break
        run.observed.weak_suites = accepted

    def _rsa_key_exchange(self, run: _Run) -> None:
        highest, certain = self._highest_legacy(run)
        if highest is None:
            run.observed.rsa_key_exchange = [] if certain else None
            return
        answer = run.hello(
            tr("RSA 키 교환 스위트만", "RSA key exchange suites only"),
            version=highest,
            suites=tuple(RSA_KEX_SUITES),
        )
        if answer.accepted and answer.suite is not None:
            run.observed.rsa_key_exchange = [suite_name(answer.suite)]
        elif answer.refused:
            run.observed.rsa_key_exchange = []
            if answer.kind is AnswerKind.CLOSED:
                run.closed_evidence.append(lambda: setattr(run.observed, "rsa_key_exchange", None))

    # --- key exchange groups -------------------------------------------------------

    def _groups(self, run: _Run) -> None:
        groups = run.observed.groups
        tls13 = run.observed.versions.get("TLS 1.3")
        if tls13 is False:
            # Named groups for key shares, post-quantum ones included, only exist in TLS 1.3.
            groups.update(dict.fromkeys(HYBRID_GROUPS, False))
            groups.update(dict.fromkeys(INVENTORY_GROUPS, False))
            return
        if not (tls13 and run.observed.retry_works):
            groups.update(dict.fromkeys(PROBED_GROUPS, None))
            return
        for name, code in PROBED_GROUPS.items():
            answer = run.hello(
                tr(f"그룹 {name}만", f"group {name} only"),
                version=TLS13,
                suites=tuple(TLS13_SUITES),
                groups=[code],
            )
            supported = answer.kind is AnswerKind.HELLO_RETRY and answer.group == code
            self._set(run, groups, name, answer, supported)

    def _preference(self, run: _Run) -> None:
        hybrids = [name for name in HYBRID_GROUPS if run.observed.groups.get(name)]
        if not hybrids:
            return
        # Hybrid first, then classic: the order current browsers send.
        offered = [*hybrids, *CLASSIC_GROUPS]
        every = PROBED_GROUPS
        answer = run.hello(
            tr("하이브리드와 기존 그룹 함께", "hybrid and classic groups together"),
            version=TLS13,
            suites=tuple(TLS13_SUITES),
            groups=[every[name] for name in offered],
        )
        run.observed.preference_offered = offered
        if answer.kind is AnswerKind.HELLO_RETRY and answer.group is not None:
            run.observed.preferred_group = group_name(answer.group)

    # --- control -------------------------------------------------------------------

    def _control(self, run: _Run) -> None:
        """Ask again something the server answered before.

        A firewall that starts dropping a client after a burst of handshakes makes "the
        server hung up" look like "the server refused". If the control no longer gets its
        answer, every verdict that rests on a dropped connection is withdrawn.
        """
        if not run.closed_evidence:
            return
        if run.observed.versions.get("TLS 1.3"):
            answer = run.hello(
                tr("대조 확인", "control check"),
                version=TLS13,
                suites=tuple(TLS13_SUITES),
                groups=DETECTION_GROUPS,
            )
        else:
            highest, _ = self._highest_legacy(run)
            if highest is None:
                return
            answer = run.hello(
                tr("대조 확인", "control check"), version=highest, suites=ANY_LEGACY_SUITE
            )
        if not answer.accepted:
            run.observed.control_failed = True
            for withdraw in run.closed_evidence:
                withdraw()
            if run.observed.versions.get("TLS 1.3") is None:
                # "No TLS 1.3" was read from a dropped connection and is now unknown, so
                # "no group" that followed from it is unknown too.
                groups = run.observed.groups
                for name in PROBED_GROUPS:
                    if groups.get(name) is not True:
                        groups[name] = None

    @staticmethod
    def _set(
        run: _Run, table: dict[str, bool | None], key: str, answer: Answer, accepted: bool
    ) -> None:
        table[key] = _verdict(answer, accepted)
        if not accepted and answer.kind is AnswerKind.CLOSED:
            run.closed_evidence.append(lambda: table.__setitem__(key, None))


__all__ = ["HYBRID_GROUPS", "TlsHelloObservation", "TlsHelloProbe", "direct_connect"]

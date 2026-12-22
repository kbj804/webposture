"""Turn user input into a host and the registrable domain that must be verified."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

import tldextract

from webposture.i18n import tr
from webposture.models import Target

# Use the public suffix list snapshot bundled with tldextract: no network call, no cache
# directory, and the same answer on every machine. Private suffixes (github.io, ...) are
# treated as suffixes too, so the unit of verification is always something one party registers.
_extract = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    include_psl_private_domains=True,
)

_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_HOSTNAME = re.compile(rf"^{_LABEL}(\.{_LABEL})+$")


class InvalidDomainError(ValueError):
    """The input is not a host name whose ownership can be verified."""


def _unreadable(raw: str) -> str:
    return tr(
        f"도메인 이름으로 읽을 수 없습니다: {raw!r}",
        f"The input cannot be read as a domain name: {raw!r}",
    )


def parse_target(raw: str) -> Target:
    """Normalise ``raw`` and find its registrable domain.

    Accepts ``example.com``, ``www.example.co.kr`` or a URL such as ``https://example.com/``.
    Rejects IP addresses, bare public suffixes (``co.kr``) and anything that is not a host name.
    """
    text = raw.strip()
    host = (urlsplit(text).hostname or "") if "://" in text else text
    host = host.rstrip(".").lower()
    if not host:
        raise InvalidDomainError(tr("도메인이 비어 있습니다.", "The domain is empty."))

    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        raise InvalidDomainError(
            tr(
                "IP 주소는 점검할 수 없습니다. 도메인 이름을 넣어 주십시오.",
                "An IP address cannot be scanned. Enter a domain name.",
            )
        )

    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidDomainError(_unreadable(raw)) from exc

    if len(host) > 253 or not _HOSTNAME.match(host):
        raise InvalidDomainError(_unreadable(raw))

    parts = _extract(host)
    if not parts.suffix or not parts.domain:
        raise InvalidDomainError(
            tr(
                f"{host}은(는) 등록할 수 있는 도메인이 아닙니다. "
                "co.kr 같은 공개 접미사 자체는 인증할 수 없습니다.",
                f"{host} is not a registrable domain. "
                "A public suffix by itself, such as co.kr, cannot be verified.",
            )
        )
    return Target(host=host, domain=f"{parts.domain}.{parts.suffix}")

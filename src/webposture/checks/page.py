"""Shared view of "the first page" for the header and cookie checks.

A missing header only counts as a weakness when the page answered normally. Servers often
leave their security headers off error pages (nginx ``add_header`` without ``always``),
and a redirect to another host says nothing about that host's pages. In those cases the
honest verdict is 점검 불가, not 취약.
"""

from __future__ import annotations

from dataclasses import dataclass

from webposture.checks import quote
from webposture.i18n import tr
from webposture.probes.http import HttpExchange, HttpObservation


@dataclass(frozen=True)
class Page:
    exchange: HttpExchange
    reliable: bool
    """True when the final response was 2xx, so a missing header is really missing."""

    caveat: str
    """Why a missing header proves nothing. Empty when ``reliable``."""

    def values(self, name: str) -> list[str]:
        return self.exchange.values(name)

    def first(self, name: str) -> str | None:
        return self.exchange.first(name)


def no_https_summary(observed: HttpObservation) -> str:
    reason = observed.secure_error or tr("응답이 없습니다", "no response")
    return tr(
        f"HTTPS로 접속하지 못해 확인하지 못했습니다. 이유: {reason}.",
        f"Could not check because the connection over HTTPS failed. Reason: {reason}.",
    )


def page_of(observed: HttpObservation) -> Page | None:
    """The response the header checks judge, or ``None`` when HTTPS did not answer."""
    exchange = observed.page
    if exchange is None:
        return None
    if 200 <= exchange.status < 300:
        return Page(exchange, reliable=True, caveat="")
    if 300 <= exchange.status < 400:
        if observed.external_redirect:
            where = quote(observed.external_redirect)
            caveat = tr(
                f"첫 응답이 다른 호스트({where})로 넘어가서 이 호스트의 페이지를 보지 못했습니다.",
                f"The first response goes to another host ({where}), "
                "so no page of this host was seen.",
            )
        else:
            caveat = tr(
                "리다이렉트가 이어져서 마지막 페이지까지 가지 못했습니다.",
                "The redirects continued, so the final page was not reached.",
            )
        return Page(exchange, reliable=False, caveat=caveat)
    caveat = tr(
        f"첫 페이지가 {exchange.status} 응답이라 정상 페이지의 헤더를 보지 못했습니다.",
        f"The first page answered {exchange.status}, "
        "so the headers of a normal page were not seen.",
    )
    return Page(exchange, reliable=False, caveat=caveat)

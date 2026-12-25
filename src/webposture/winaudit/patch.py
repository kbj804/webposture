"""KISA Windows patch-management checks (W-38 to W-39).

Both items turn on an operational procedure (a patch cadence, an up-to-date antivirus engine)
that a connection cannot judge on its own, so they are left "needs review" with what can be
read. The antivirus item passes when Microsoft Defender's service is running.
"""

from __future__ import annotations

from webposture.i18n import tr
from webposture.serverside.model import ItemStatus
from webposture.winaudit.collector import Collector
from webposture.winaudit.model import WinFinding, finding, review


def w38(c: Collector) -> WinFinding:
    return review(
        "W-38",
        tr(
            "보안 패치를 주기적으로 적용하는 절차가 있는지 확인하세요.",
            "Review that there is a procedure to apply security patches regularly.",
        ),
    )


def w39(c: Collector) -> WinFinding:
    state = c.service_state("WinDefend")
    if state is not None and state[0].lower() == "running":
        return finding(
            "W-39",
            ItemStatus.REVIEW,
            tr(
                "Defender가 실행 중입니다. 엔진·시그니처가 최신인지 확인하세요.",
                "Defender is running; confirm its engine and signatures are current.",
            ),
        )
    return review(
        "W-39",
        tr(
            "백신 엔진이 최신이거나 망분리 환경용 절차가 있는지 확인하세요.",
            "Review that the antivirus engine is current, or has an offline-update procedure.",
        ),
    )


CHECKS = {"W-38": w38, "W-39": w39}

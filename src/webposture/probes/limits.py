"""Request budget shared by every probe in one scan.

A scan may open at most 100 connections and at most 5 per second. The numbers are a
promise to the site owner (and to whoever runs the server), so they are constants, not
options.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field

from webposture.i18n import tr

MAX_REQUESTS_PER_SCAN = 100
MAX_REQUESTS_PER_SECOND = 5


class RequestBudgetExceededError(Exception):
    """The scan tried to open more connections than it is allowed to."""


@dataclass
class RequestBudget:
    max_requests: int = MAX_REQUESTS_PER_SCAN
    min_interval: float = 1.0 / MAX_REQUESTS_PER_SECOND
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    used: int = 0
    _last: float | None = field(default=None, repr=False)

    def spend(self) -> None:
        """Account for one connection. Waits if the previous one was too recent."""
        if self.used >= self.max_requests:
            raise RequestBudgetExceededError(
                tr(
                    f"점검 한 번에 보낼 수 있는 연결 {self.max_requests}회를 다 썼습니다.",
                    f"All {self.max_requests} connections that one scan may open have been used.",
                )
            )
        if self._last is not None:
            wait = self.min_interval - (self.clock() - self._last)
            if wait > 0:
                self.sleep(wait)
        self._last = self.clock()
        self.used += 1

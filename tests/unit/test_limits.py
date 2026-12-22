import pytest

from webposture.probes.limits import (
    MAX_REQUESTS_PER_SCAN,
    MAX_REQUESTS_PER_SECOND,
    RequestBudget,
    RequestBudgetExceededError,
)


class FakeTime:
    def __init__(self) -> None:
        self.now = 100.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def test_defaults_match_the_published_limits() -> None:
    budget = RequestBudget()
    assert (MAX_REQUESTS_PER_SCAN, MAX_REQUESTS_PER_SECOND) == (100, 5)
    assert budget.max_requests == 100
    assert budget.min_interval == pytest.approx(0.2)


def test_spend_waits_so_that_at_most_five_requests_go_out_per_second() -> None:
    time = FakeTime()
    budget = RequestBudget(clock=time.clock, sleep=time.sleep)
    for _ in range(6):
        budget.spend()
    # Six requests need five gaps of 0.2 s: the sixth starts one second after the first.
    assert time.now == pytest.approx(101.0)
    assert len(time.slept) == 5


def test_spend_does_not_wait_when_enough_time_has_passed() -> None:
    time = FakeTime()
    budget = RequestBudget(clock=time.clock, sleep=time.sleep)
    budget.spend()
    time.now += 0.5
    budget.spend()
    assert time.slept == []


def test_budget_runs_out() -> None:
    budget = RequestBudget(max_requests=3, min_interval=0)
    for _ in range(3):
        budget.spend()
    with pytest.raises(RequestBudgetExceededError):
        budget.spend()
    assert budget.used == 3

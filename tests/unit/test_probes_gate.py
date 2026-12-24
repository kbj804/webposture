"""Every probe must go through the ownership gate."""

import importlib
import inspect
import pkgutil

import pytest
from conftest import NOW, FakeResolver

import webposture.probes
from webposture.models import Observation
from webposture.ownership.guard import VerifiedTarget, require_verified
from webposture.ownership.store import DomainStore
from webposture.ownership.token import record_value
from webposture.probes import run_probe


class RecordingProbe:
    name = "recording"

    def __init__(self) -> None:
        self.seen: list[VerifiedTarget] = []

    def run(self, target: VerifiedTarget) -> Observation:
        self.seen.append(target)
        return Observation(probe=self.name, data={"host": target.host})


@pytest.mark.parametrize("not_a_target", ["example.com", None, object()])
def test_run_probe_rejects_anything_but_a_verified_target(not_a_target: object) -> None:
    probe = RecordingProbe()
    with pytest.raises(TypeError):
        run_probe(probe, not_a_target)  # type: ignore[arg-type]
    assert probe.seen == []


def test_run_probe_accepts_a_verified_target(store: DomainStore) -> None:
    record = store.start("example.com", NOW)
    store.mark_verified("example.com", NOW)
    records = {"_webposture.example.com": [record_value(record.token)]}
    target = require_verified(
        "example.com",
        store=store,
        resolvers=[FakeResolver("a", records), FakeResolver("b", records)],
        lookup=lambda host: ["93.184.216.34"],
    )
    probe = RecordingProbe()
    assert run_probe(probe, target).data == {"host": "example.com"}
    assert probe.seen == [target]


def test_every_probe_takes_a_verified_target() -> None:
    """A probe whose ``run`` accepts a bare host name would be a way around the gate."""
    probe_classes = []
    for module_info in pkgutil.iter_modules(webposture.probes.__path__):
        module = importlib.import_module(f"webposture.probes.{module_info.name}")
        for _, cls in inspect.getmembers(module, inspect.isclass):
            if cls.__module__ == module.__name__ and hasattr(cls, "run"):
                probe_classes.append(cls)

    assert {cls.name for cls in probe_classes} == {
        "http",
        "tls_hello",
        "tls_cert",
        "dns",
        "zone_transfer",
        "exposure",
        "active",
    }
    for cls in probe_classes:
        hints = inspect.get_annotations(cls.run, eval_str=True)
        assert hints["target"] is VerifiedTarget, f"{cls.__name__}.run must take a VerifiedTarget"

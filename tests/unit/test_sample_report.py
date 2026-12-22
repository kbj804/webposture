import os

from sample import SAMPLE_PATH, build_sample

from webposture.ownership.store import DomainStore


def test_sample_report_is_up_to_date(store: DomainStore) -> None:
    text = build_sample(store)
    if os.environ.get("WEBPOSTURE_UPDATE_SAMPLE"):
        SAMPLE_PATH.write_text(text, encoding="utf-8")
    assert SAMPLE_PATH.read_text(encoding="utf-8") == text, (
        "docs/sample-report.md is stale. Run with WEBPOSTURE_UPDATE_SAMPLE=1 to refresh it."
    )

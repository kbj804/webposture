import os

import pytest
from sample import SAMPLE_PATHS, build_sample

from webposture.i18n import Language, set_language
from webposture.ownership.store import DomainStore


@pytest.mark.parametrize("language", ["ko", "en"])
def test_sample_report_is_up_to_date(store: DomainStore, language: Language) -> None:
    set_language(language)
    path = SAMPLE_PATHS[language]
    text = build_sample(store)
    if os.environ.get("WEBPOSTURE_UPDATE_SAMPLE"):
        path.write_text(text, encoding="utf-8")
    assert path.read_text(encoding="utf-8") == text, (
        f"docs/{path.name} is stale. Run with WEBPOSTURE_UPDATE_SAMPLE=1 to refresh it."
    )

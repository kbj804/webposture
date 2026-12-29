import os
import re
from pathlib import Path

import pytest
from sample import DEMO_PATHS, SAMPLE_PATHS, build_demo, build_sample, sample_report
from sample_image import IMAGE_PATHS, build_image

from webposture.cli import _summary_line
from webposture.demo import demo_report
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


@pytest.mark.parametrize("language", ["ko", "en"])
def test_demo_report_is_up_to_date(store: DomainStore, language: Language) -> None:
    # `webposture demo` ships this result and renders it, so it must be the same report as
    # the sample above. A stale file would show the wrong example without a domain.
    path = DEMO_PATHS[language]
    text = build_demo(store, language)
    if os.environ.get("WEBPOSTURE_UPDATE_SAMPLE"):
        path.parent.mkdir(exist_ok=True)
        path.write_text(text, encoding="utf-8")
    assert path.read_text(encoding="utf-8") == text, (
        f"src/webposture/demo_data/{path.name} is stale. "
        "Run with WEBPOSTURE_UPDATE_SAMPLE=1 to refresh it."
    )
    loaded = demo_report(language)
    assert loaded.language == language
    assert loaded.host and loaded.findings


@pytest.mark.parametrize("language", ["ko", "en"])
def test_readme_picture_is_up_to_date(store: DomainStore, language: Language) -> None:
    set_language(language)
    path = IMAGE_PATHS[language]
    text = build_image(sample_report(store))
    if os.environ.get("WEBPOSTURE_UPDATE_SAMPLE"):
        path.parent.mkdir(exist_ok=True)
        path.write_text(text, encoding="utf-8")
    assert path.read_text(encoding="utf-8") == text, (
        f"docs/assets/{path.name} is stale. Run with WEBPOSTURE_UPDATE_SAMPLE=1 to refresh it."
    )


ROOT = Path(__file__).resolve().parents[2]
EXCERPT = re.compile(r"<!-- sample-report:begin -->\n(.*?)<!-- sample-report:end -->", re.DOTALL)


@pytest.mark.parametrize(("readme", "language"), [("README.md", "en"), ("README.ko.md", "ko")])
def test_readme_excerpts_come_from_the_sample_report(readme: str, language: Language) -> None:
    # The README quotes the sample report. A quoted line that the report no longer
    # contains means the README shows output the tool does not produce.
    sample = set(SAMPLE_PATHS[language].read_text(encoding="utf-8").splitlines())
    excerpts = EXCERPT.findall((ROOT / readme).read_text(encoding="utf-8"))
    assert len(excerpts) == 4
    quoted = [line for excerpt in excerpts for line in excerpt.splitlines() if line.strip()]
    assert quoted
    assert [line for line in quoted if line not in sample] == []


@pytest.mark.parametrize(("readme", "language"), [("README.md", "en"), ("README.ko.md", "ko")])
def test_readme_shows_the_summary_line_of_the_sample(
    store: DomainStore, readme: str, language: Language
) -> None:
    set_language(language)
    line = _summary_line(sample_report(store))
    assert line in (ROOT / readme).read_text(encoding="utf-8").splitlines()

"""The built-in example report for ``webposture demo``.

So that anyone can see what webposture produces before they have a domain to scan, a full
report is shipped with the package and shown with no setup. The example is generated
offline from fixed mock responses by the sample-report test (``tests/unit/sample.py``),
which writes the JSON results in :mod:`webposture.demo_data`. It is the same report as
``docs/sample-report.md`` and the picture at the top of the README, not the result of
scanning a real site.
"""

from __future__ import annotations

from importlib.resources import files
from pathlib import Path

from webposture.i18n import Language, tr
from webposture.models import Report
from webposture.report.load import load_result

_FILES: dict[Language, str] = {"ko": "report.ko.json", "en": "report.en.json"}


def demo_path(language: Language) -> Path:
    """The bundled example result for ``language``."""
    resource = files("webposture.demo_data") / _FILES[language]
    return Path(str(resource))


def demo_report(language: Language) -> Report:
    """The example report in ``language``, loaded from the bundled JSON result."""
    return load_result(demo_path(language))


def demo_notice() -> str:
    """The line that marks the demo report as an example, not a real scan."""
    return tr(
        "> 이 리포트는 테스트용 모의 응답으로 만든 예시이며, 실제 사이트를 점검한 결과가 아닙니다.",
        "> This report is an example built from mock responses. It is not the result of "
        "scanning a real site.",
    )

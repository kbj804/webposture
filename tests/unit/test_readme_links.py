"""README.md is the long description on PyPI, where relative links do not resolve."""

import re
from pathlib import Path

README = Path(__file__).resolve().parents[2] / "README.md"
LINK = re.compile(r"\]\(([^)\s]+)\)")


def test_readme_has_no_relative_links() -> None:
    targets = LINK.findall(README.read_text(encoding="utf-8"))
    assert targets
    relative = [t for t in targets if not t.startswith(("https://", "#"))]
    assert relative == []

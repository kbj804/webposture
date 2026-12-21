"""Reuse the unit tests' helpers (in-memory ownership gate) for the Docker lab."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_UNIT = Path(__file__).resolve().parents[1] / "unit"
sys.path.insert(0, str(_UNIT))

# Both directories have a conftest.py, so the unit one is loaded under another name.
_spec = importlib.util.spec_from_file_location("unit_helpers", _UNIT / "conftest.py")
assert _spec is not None and _spec.loader is not None
unit_helpers = importlib.util.module_from_spec(_spec)
sys.modules["unit_helpers"] = unit_helpers
_spec.loader.exec_module(unit_helpers)

home = unit_helpers.home
store = unit_helpers.store

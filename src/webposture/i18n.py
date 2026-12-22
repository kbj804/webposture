"""Language of the report and the command output: Korean or English.

Every sentence a person reads is written in both languages where it is produced, as
``tr("한국어 문장", "English sentence")``, so the two cannot drift apart unnoticed. Data
files carry the English text under a second key with an ``_en`` suffix (see
:func:`localize`).

The language is chosen, in this order, by ``--lang``, by the ``WEBPOSTURE_LANG``
environment variable, and by the system locale: Korean for a Korean locale, English for
anything else.

The MCP server answers several callers from one process, so it does not fix the language
for the process. Each call names its language with :func:`use_language`.
"""

from __future__ import annotations

import locale
import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Final, Literal

Language = Literal["ko", "en"]

LANGUAGES: Final[tuple[Language, ...]] = ("ko", "en")
ENV_VAR: Final = "WEBPOSTURE_LANG"
ENGLISH_SUFFIX: Final = "_en"
_LOCALE_VARIABLES: Final = ("LC_ALL", "LC_MESSAGES", "LANG")

_current: Language | None = None
_override: ContextVar[Language | None] = ContextVar("webposture_language", default=None)


def parse_language(value: str) -> Language | None:
    """``ko`` or ``en`` for a language name such as ``ko``, ``ko_KR.UTF-8`` or ``en-US``."""
    name = value.strip().lower()
    if name.startswith(("ko", "korean")):
        return "ko"
    if name.startswith(("en", "english")):
        return "en"
    return None


def detect_language(environ: Mapping[str, str] | None = None) -> Language:
    """The language to use when none was chosen on the command line."""
    env = os.environ if environ is None else environ
    chosen = parse_language(env.get(ENV_VAR, ""))
    if chosen is not None:
        return chosen
    for variable in _LOCALE_VARIABLES:
        value = env.get(variable, "")
        if value:
            return "ko" if parse_language(value) == "ko" else "en"
    if environ is None:
        try:
            system = locale.getlocale()[0] or ""
        except ValueError:
            system = ""
        if parse_language(system) == "ko":
            return "ko"
    return "en"


def set_language(language: Language | None) -> None:
    """Fix the language for this process. ``None`` goes back to detection."""
    global _current
    _current = language


@contextmanager
def use_language(language: Language | None) -> Iterator[None]:
    """Use ``language`` inside the block, in the current thread or task only.

    Unlike :func:`set_language`, the choice does not reach other threads or tasks, so two
    calls that overlap can each be answered in their own language. ``None`` changes nothing.
    """
    if language is None:
        yield
        return
    token = _override.set(language)
    try:
        yield
    finally:
        _override.reset(token)


def get_language() -> Language:
    override = _override.get()
    if override is not None:
        return override
    return _current if _current is not None else detect_language()


def tr(korean: str, english: str) -> str:
    """The sentence in the current language."""
    return korean if get_language() == "ko" else english


def localize(data: Any, language: Language) -> Any:
    """A copy of loaded YAML with every ``name_en`` key folded into ``name``.

    For English the value of ``name_en`` replaces the value of ``name``. For Korean the
    ``name_en`` keys are dropped. Keys without an English twin are kept as they are.
    """
    if isinstance(data, list):
        return [localize(item, language) for item in data]
    if not isinstance(data, dict):
        return data
    result: dict[Any, Any] = {}
    for key, value in data.items():
        if isinstance(key, str) and key.endswith(ENGLISH_SUFFIX):
            continue
        english_key = f"{key}{ENGLISH_SUFFIX}" if isinstance(key, str) else None
        if language == "en" and english_key is not None and english_key in data:
            value = data[english_key]
        result[key] = localize(value, language)
    return result

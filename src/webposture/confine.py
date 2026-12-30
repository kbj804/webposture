"""Keep the files a local check reads inside chosen directories.

On the command line a person names the configuration to read, and what that configuration
includes is read wherever it is. Through the MCP server a model names it, so the server
confines the check: while :func:`confined` is active in the current context, a file or
directory outside the given directories is treated as one that may not be read. The
modules that read configuration call :func:`check` (or :func:`inside`) where they open a
file or list a directory, and report a refusal the way they report a permission error: as
a gap that keeps an item from being judged a pass.

Nothing is confined unless :func:`confined` was entered, so the command line reads as it
always did.
"""

from __future__ import annotations

import errno
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from webposture.i18n import tr

_roots: ContextVar[tuple[Path, ...] | None] = ContextVar("webposture_confine", default=None)


@contextmanager
def confined(directories: Iterable[Path]) -> Iterator[None]:
    """Confine the reads of this context to ``directories`` (resolved paths)."""
    token = _roots.set(tuple(directories))
    try:
        yield
    finally:
        _roots.reset(token)


def active() -> bool:
    return _roots.get() is not None


def inside(path: Path | str) -> bool:
    """Whether ``path`` may be read: always when nothing is confined, otherwise only when
    the path, with symbolic links and ``..`` resolved, is in a chosen directory."""
    roots = _roots.get()
    if roots is None:
        return True
    try:
        resolved = Path(path).resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    return any(resolved == root or root in resolved.parents for root in roots)


def refusal() -> str:
    """Why a confined read was refused, in the words of a permission error."""
    return tr(
        "허용된 디렉터리 밖에 있어 읽지 않았습니다",
        "outside the allowed directories, not read",
    )


def check(path: Path | str) -> None:
    """Raise :class:`PermissionError` when ``path`` may not be read."""
    if not inside(path):
        raise PermissionError(errno.EACCES, refusal(), str(path))


def walk(
    base: Path | str, *, topdown: bool = True, followlinks: bool = False
) -> Iterator[tuple[str, list[str], list[str]]]:
    """``os.walk``, except that a ``base`` that may not be read is not walked at all.

    ``os.walk`` does not follow links below ``base``, so checking ``base`` is enough.
    """
    import os

    if not inside(base):
        return
    yield from os.walk(base, topdown=topdown, followlinks=followlinks)

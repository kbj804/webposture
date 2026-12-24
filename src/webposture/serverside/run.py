"""Find the servers on this machine, inspect each and collect the verdicts."""

from __future__ import annotations

import json
import socket
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from webposture import __version__
from webposture.i18n import get_language, tr
from webposture.serverside import apache, iis, nginx, tomcat
from webposture.serverside.model import (
    GUIDE_TARGETS,
    INSPECTION_KIND,
    SERVER_NAMES,
    Inspection,
    ItemStatus,
    ServerInfo,
    ServerKind,
    Verdict,
    combine,
    redact,
    targets,
)
from webposture.serverside.processes import PROC, processes

MAX_INSPECTION_BYTES = 5_000_000


class InspectionFileError(Exception):
    """The file is not an inspection this version can read. The message says why."""


def detect() -> dict[ServerKind, Path]:
    """The servers whose configuration is in a usual place on this machine."""
    found: dict[ServerKind, Path] = {}
    for candidate in nginx.DEFAULT_CONFIGS:
        if Path(candidate).is_file():
            found[ServerKind.NGINX] = Path(candidate)
            break
    for candidate in apache.DEFAULT_CONFIGS:
        if Path(candidate).is_file():
            found[ServerKind.APACHE] = Path(candidate)
            break
    base = tomcat.find_base()
    if base is not None:
        found[ServerKind.TOMCAT] = base
    iis_config = iis.find_config()
    if iis_config is not None:
        found[ServerKind.IIS] = iis_config
    return found


def _not_targeted(kind: ServerKind) -> list[Verdict]:
    return [
        Verdict(
            code=code,
            server=kind,
            status=ItemStatus.NOT_APPLICABLE,
            summary=tr(
                f"가이드가 이 항목의 점검 대상으로 두는 서버는 {', '.join(names)}입니다. "
                f"{SERVER_NAMES[kind]}는 대상이 아닙니다.",
                f"The guide applies this item to {', '.join(names)}. {SERVER_NAMES[kind]} "
                "is not a target.",
            ),
        )
        for code, names in GUIDE_TARGETS.items()
        if not targets(code, kind)
    ]


def _unreadable(kind: ServerKind, problem: str) -> list[Verdict]:
    return [
        Verdict(
            code=code,
            server=kind,
            status=ItemStatus.UNKNOWN,
            summary=tr(
                f"설정을 읽지 못해 판정하지 못했습니다: {problem}",
                f"The configuration could not be read, so the item was not judged: {problem}",
            ),
        )
        for code in GUIDE_TARGETS
        if targets(code, kind)
    ]


def run_inspection(
    *,
    nginx_config: Path | None = None,
    apache_config: Path | None = None,
    tomcat_base: Path | None = None,
    iis_config: Path | None = None,
    auto: bool = True,
    run_binary: bool = True,
    proc: Path = PROC,
) -> Inspection:
    """Inspect the servers named, and with ``auto`` the ones found in the usual places."""
    chosen: dict[ServerKind, Path] = detect() if auto else {}
    if nginx_config is not None:
        chosen[ServerKind.NGINX] = nginx_config
    if apache_config is not None:
        chosen[ServerKind.APACHE] = apache_config
    if tomcat_base is not None:
        chosen[ServerKind.TOMCAT] = tomcat_base
    if iis_config is not None:
        chosen[ServerKind.IIS] = iis_config

    running = processes(proc)
    servers: list[ServerInfo] = []
    verdicts: list[Verdict] = []
    notes: list[str] = []
    for kind in ServerKind:
        if kind not in chosen:
            continue
        path = chosen[kind]
        try:
            if kind is ServerKind.NGINX:
                info, found, problems = nginx.inspect(path, running=running, run_binary=run_binary)
            elif kind is ServerKind.APACHE:
                info, found, problems = apache.inspect(path, running=running, run_binary=run_binary)
            elif kind is ServerKind.IIS:
                info, found, problems = iis.inspect(path, running=running)
            else:
                info, found, problems = tomcat.inspect(path, running=running)
            notes += [
                tr(
                    f"{SERVER_NAMES[kind]}: 읽지 못한 부분이 있습니다: {problem}",
                    f"{SERVER_NAMES[kind]}: part of it was not read: {problem}",
                )
                for problem in map(redact, problems)
            ]
        except Exception as exc:
            # Configuration files are read as they are found, and a file nobody foresaw
            # must cost the verdicts of its own server only, never a pass or the whole run.
            info = ServerInfo(kind=kind, config=str(path))
            found = _unreadable(kind, str(exc))
            notes.append(
                tr(
                    f"{SERVER_NAMES[kind]} 설정을 읽지 못했습니다: {exc}",
                    f"The {SERVER_NAMES[kind]} configuration could not be read: {exc}",
                )
            )
        servers.append(info)
        verdicts += found + _not_targeted(kind)

    order = list(GUIDE_TARGETS)
    kinds = list(ServerKind)
    verdicts.sort(key=lambda verdict: (order.index(verdict.code), kinds.index(verdict.server)))
    return Inspection(
        tool_version=__version__,
        inspected_at=datetime.now(UTC),
        language=get_language(),
        hostname=socket.gethostname(),
        servers=tuple(servers),
        verdicts=tuple(verdicts),
        notes=tuple(notes),
    )


def item_statuses(inspection: Inspection) -> dict[str, ItemStatus]:
    """One status per guide item, over the servers inspected."""
    by_code: dict[str, list[ItemStatus]] = {}
    for verdict in inspection.verdicts:
        by_code.setdefault(verdict.code, []).append(verdict.status)
    return {code: combine(statuses) for code, statuses in by_code.items()}


def render_inspection(inspection: Inspection) -> str:
    """The inspection as the JSON document ``webposture inspect`` writes."""
    return inspection.model_dump_json(indent=2) + "\n"


def load_inspection(path: Path) -> Inspection:
    """The inspection stored in ``path``, or :class:`InspectionFileError`."""
    try:
        if path.stat().st_size > MAX_INSPECTION_BYTES:
            raise InspectionFileError(
                tr(
                    f"{path}은(는) 서버 설정 점검 결과로 보기에는 너무 큽니다.",
                    f"{path} is too large to be an inspection result.",
                )
            )
        data = json.loads(path.read_text(encoding="utf-8"))
        json.dumps(data, ensure_ascii=False).encode("utf-8")  # no lone surrogates
    except json.JSONDecodeError as exc:
        raise InspectionFileError(
            tr(
                f"{path}은(는) JSON 파일이 아닙니다. `webposture inspect`로 저장한 결과가 "
                "필요합니다.",
                f"{path} is not a JSON file. A result saved with `webposture inspect` is needed.",
            )
        ) from exc
    except (OSError, ValueError, RecursionError) as exc:
        # ValueError covers text that is not UTF-8, text that cannot be written back as
        # UTF-8 and numbers too long to be read.
        raise InspectionFileError(
            tr(f"{path}을(를) 읽지 못했습니다: {exc}", f"Could not read {path}: {exc}")
        ) from exc
    if not isinstance(data, dict) or data.get("kind") != INSPECTION_KIND:
        raise InspectionFileError(
            tr(
                f"{path}은(는) 서버 설정 점검 결과가 아닙니다. `webposture inspect`로 "
                "저장한 결과가 필요합니다.",
                f"{path} is not an inspection result. A result saved with `webposture "
                "inspect` is needed.",
            )
        )
    try:
        return Inspection.model_validate(data)
    except ValidationError as exc:
        raise InspectionFileError(
            tr(
                f"{path}의 형식을 읽을 수 없습니다(맞지 않는 값 {exc.error_count()}개).",
                f"The format of {path} could not be read ({exc.error_count()} values do not fit).",
            )
        ) from exc

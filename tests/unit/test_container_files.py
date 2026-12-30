"""The Dockerfile and the directory metadata kept at the root of the repository.

A server directory builds the image from the Dockerfile on its own machines, where a
mistake shows only as a listing that fails to build. CI builds the image as well (the
``container`` job); these tests hold the properties that can be read without building.
"""

from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = (ROOT / "Dockerfile").read_text(encoding="utf-8")


def instructions(name: str) -> list[str]:
    joined = re.sub(r"\\\n\s*", " ", DOCKERFILE)
    return [line.split(None, 1)[1] for line in joined.splitlines() if line.startswith(f"{name} ")]


def context_sources() -> list[str]:
    sources: list[str] = []
    for copy in instructions("COPY"):
        if copy.startswith("--from="):
            continue
        *paths, _destination = copy.split()
        sources += paths
    return sources


def test_every_file_the_image_copies_is_in_the_repository_and_in_the_build_context() -> None:
    rules = [
        line
        for line in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    ]
    kept = {rule[1:] for rule in rules if rule.startswith("!")}
    sources = context_sources()
    assert sources, "the Dockerfile copies nothing from the build context"
    for source in sources:
        assert (ROOT / source).exists(), source
        # .dockerignore excludes everything and lists what the build may read.
        assert rules[0] == "*" and source in kept, source
    # The package build reads these: the readme and the licence are named in pyproject.toml.
    assert {"pyproject.toml", "uv.lock", "README.md", "LICENSE", "src"} <= set(sources)
    assert not any(fnmatch.fnmatch("tests", rule[1:]) for rule in rules if rule.startswith("!"))


def test_the_image_installs_the_locked_versions_with_the_mcp_extra() -> None:
    (sync,) = [run for run in instructions("RUN") if run.startswith("uv sync")]
    assert {"--frozen", "--no-dev", "--no-editable"} <= set(sync.split())
    assert "--extra mcp" in sync
    # The installer itself is pinned, so a rebuild resolves nothing anew.
    assert any(re.search(r"pip install .*uv==\d+\.\d+\.\d+", run) for run in instructions("RUN"))


def test_the_image_starts_the_mcp_server_without_root_rights() -> None:
    assert instructions("ENTRYPOINT") == ['["webposture", "mcp"]']
    assert instructions("USER") == ["webposture"]
    # No port: the server communicates over standard input and output only.
    assert not instructions("EXPOSE")


def test_glama_json_names_the_maintainer() -> None:
    document = json.loads((ROOT / "glama.json").read_text(encoding="utf-8"))
    assert document == {
        "$schema": "https://glama.ai/mcp/schemas/server.json",
        "maintainers": ["kbj804"],
    }

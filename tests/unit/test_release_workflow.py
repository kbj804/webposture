"""The release workflow and the registration on the MCP Registry that it sets off.

A tag is pushed once and cannot be pushed again, so a mistake in these files shows only
when a release is already under way. These tests hold the properties the release relies on.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


def workflow(name: str) -> dict[str, Any]:
    document = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    # YAML 1.1 reads the key ``on`` as the boolean true.
    document["on"] = document.pop(True)
    return document


def scripts(job: dict[str, Any]) -> list[str]:
    return [step.get("run", "") for step in job["steps"]]


def test_the_release_registers_only_after_pypi_has_the_package() -> None:
    jobs = workflow("release.yml")["jobs"]
    assert jobs["publish"]["needs"] == "build"
    registration = jobs["mcp-registry"]
    assert registration["needs"] == "publish"
    assert registration["uses"] == "./.github/workflows/mcp-registry.yml"
    # The called workflow can use no more than the calling job grants.
    assert registration["permissions"] == {"id-token": "write", "contents": "read"}


def test_a_failed_registration_does_not_hold_back_the_release() -> None:
    jobs = workflow("release.yml")["jobs"]
    assert jobs["github-release"]["needs"] == "publish"


def test_the_registration_starts_only_from_a_release_or_by_hand() -> None:
    document = workflow("mcp-registry.yml")
    assert set(document["on"]) == {"workflow_call", "workflow_dispatch"}
    assert document["permissions"] == {"contents": "read"}
    (job,) = document["jobs"].values()
    assert job["permissions"] == {"id-token": "write", "contents": "read"}
    assert "environment" not in job and "secrets" not in json.dumps(document)


def test_the_registration_checks_before_it_logs_in() -> None:
    (job,) = workflow("mcp-registry.yml")["jobs"].values()
    run = scripts(job)

    def position(text: str) -> int:
        (found,) = [index for index, script in enumerate(run) if text in script]
        return found

    entry = position("server.json")
    waiting = position("https://pypi.org/pypi/")
    verifying = position("cosign verify-blob")
    login = position("./mcp-publisher login github-oidc")
    publishing = position("./mcp-publisher publish")
    assert entry < waiting < verifying < login < publishing
    assert publishing == len(run) - 1
    # On a tag, the entry must name the version of that tag.
    assert 'test "$REF_NAME" = "v${version}"' in run[entry]
    # The line the Registry reads to confirm the owner, checked where the Registry reads it.
    assert "mcp-name: ${NAME}" in run[waiting]
    # The tool runs only after the signature of the downloaded file was verified.
    assert run[verifying].index("cosign verify-blob") < run[verifying].index("tar xzf")
    assert "refs/tags/${MCP_PUBLISHER_VERSION}" in run[verifying]


def test_the_registration_tool_is_pinned() -> None:
    text = (WORKFLOWS / "mcp-registry.yml").read_text(encoding="utf-8")
    (job,) = workflow("mcp-registry.yml")["jobs"].values()
    assert re.fullmatch(r"v\d+\.\d+\.\d+", job["env"]["MCP_PUBLISHER_VERSION"])
    assert "releases/latest" not in text
    assert "releases/download/${MCP_PUBLISHER_VERSION}" in text


def test_every_action_is_pinned_to_a_commit() -> None:
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for job in workflow(path.name)["jobs"].values():
            used = [job["uses"]] if "uses" in job else []
            used += [step["uses"] for step in job.get("steps", []) if "uses" in step]
            for reference in used:
                assert reference.startswith("./") or PINNED.match(reference), (path.name, reference)

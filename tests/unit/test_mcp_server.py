"""The MCP server: the same gate, log and report as the CLI, and no way around them."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import anyio
import httpx
import pytest
from conftest import (
    NOW,
    FakeResolver,
    StaticProbe,
    good_cert,
    good_dns,
    good_hello,
    verified_target,
)
from mcp import Client, StdioServerParameters, stdio_client
from mcp.types import CallToolResult, TextContent
from test_scan_report import probe_set, weak_site
from typer.testing import CliRunner

import webposture.mcp_server
import webposture.ownership.guard
import webposture.scan
from webposture import __version__
from webposture.audit import audit_path
from webposture.checks import load_checks
from webposture.cli import app
from webposture.exit_codes import ExitCode
from webposture.i18n import ENV_VAR, get_language
from webposture.mcp_server import INSTRUCTIONS, SCAN_STEPS, build_server
from webposture.models import SCHEMA_VERSION, Observation
from webposture.ownership.dns_verify import TxtCheck, check_txt
from webposture.ownership.guard import VerifiedTarget
from webposture.ownership.store import HOME_ENV, DomainStore
from webposture.ownership.token import record_value
from webposture.scan import ProbeSet

ROOT = Path(__file__).resolve().parents[2]
HANGUL = re.compile(r"[\uac00-\ud7a3]")
SCAN_TOOLS = {
    "list_domains",
    "start_verification",
    "check_verification",
    "scan",
    "list_checks",
    "explain_check",
}
LOCAL_TOOLS = {
    "demo",
    "inspect",
    "audit",
    "windows_audit",
    "db_audit",
    "net_audit",
    "assess_init",
    "report",
}
TOOLS = SCAN_TOOLS | LOCAL_TOOLS
runner = CliRunner()


def session(work: Callable[[Client], Awaitable[Any]]) -> Any:
    """Run ``work`` against the server through a real MCP client, in this process."""

    async def main() -> Any:
        async with Client(build_server()) as client:
            return await work(client)

    return anyio.run(main)


def call(name: str, arguments: dict[str, Any] | None = None) -> CallToolResult:
    result: CallToolResult = session(lambda client: client.call_tool(name, arguments or {}))
    return result


def text(result: CallToolResult) -> str:
    block = result.content[0]
    assert isinstance(block, TextContent)
    return block.text


def data(result: CallToolResult) -> dict[str, Any]:
    assert not result.is_error, text(result)
    assert result.structured_content is not None
    return result.structured_content


@pytest.fixture
def verified(store: DomainStore, monkeypatch: pytest.MonkeyPatch) -> list[httpx.Request]:
    """Make ``scan`` of example.com run against ``weak_site`` with in-memory DNS."""
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return weak_site(request)

    def fake_require_verified(host: str, *, store: DomainStore) -> VerifiedTarget:
        return verified_target(store, host)

    monkeypatch.setattr(webposture.mcp_server, "require_verified", fake_require_verified)
    monkeypatch.setattr(webposture.scan, "default_probes", lambda: probe_set(handler))
    return sent


# --- what the server offers ------------------------------------------------------------


def test_server_describes_itself() -> None:
    async def work(client: Client) -> tuple[str, str, str | None]:
        return client.server_info.name, client.server_info.version, client.instructions

    name, version, instructions = session(work)
    assert (name, version) == ("webposture", __version__)
    assert instructions == INSTRUCTIONS
    assert "No tool and no argument skips this" in INSTRUCTIONS
    assert "untrusted data" in INSTRUCTIONS


def test_the_tools() -> None:
    tools = session(lambda client: client.list_tools()).tools
    assert {tool.name for tool in tools} == TOOLS
    for tool in tools:
        assert tool.title and tool.description
        assert tool.annotations is not None
        assert tool.annotations.destructive_hint is False
        assert "lang" in tool.input_schema["properties"]
        assert not HANGUL.search(tool.description)
    read_only = {tool.name for tool in tools if tool.annotations.read_only_hint}
    assert read_only & SCAN_TOOLS == {"list_domains", "list_checks", "explain_check"}
    # Every local tool but report only reads (tests/unit/test_mcp_local.py has the rest).
    assert read_only & LOCAL_TOOLS == LOCAL_TOOLS - {"report"}


def test_scan_has_no_way_to_skip_verification() -> None:
    tools = {tool.name: tool for tool in session(lambda client: client.list_tools()).tools}
    assert set(tools["scan"].input_schema["properties"]) == {"host", "format", "exposure", "lang"}
    assert tools["scan"].input_schema["required"] == ["host"]
    for tool in tools.values():
        for name in tool.input_schema["properties"]:
            assert not re.search(r"skip|force|verify|insecure|resolver|token|address", name)


def test_the_documents_list_the_same_tools() -> None:
    for name in ("docs/mcp.md", "docs/mcp.ko.md"):
        document = (ROOT / name).read_text(encoding="utf-8")
        # The first section after the introduction is the table of tools.
        tools_section = document.split("\n## ")[1]
        rows = set(re.findall(r"^\| `([a-z_]+)` \|", tools_section, flags=re.MULTILINE))
        assert rows == TOOLS, name


# --- ownership verification ------------------------------------------------------------


def test_list_domains(home: Path) -> None:
    empty = data(call("list_domains"))
    assert empty["domains"] == []
    assert "start_verification" in empty["message"]

    store = DomainStore()
    store.start("pending.example", NOW)
    done = store.start("done.example", NOW)
    store.mark_verified("done.example", NOW)

    result = call("list_domains", {"lang": "en"})
    listed = {entry["domain"]: entry for entry in data(result)["domains"]}
    assert listed["pending.example"]["state"] == "pending"
    assert listed["pending.example"]["verified_at"] is None
    assert listed["done.example"]["state"] == "verified"
    assert listed["done.example"]["record_name"] == "_webposture.done.example"
    assert data(result)["message"] == "1 verified, 1 pending."
    assert done.token not in text(result)


def test_start_verification_gives_the_txt_record(home: Path) -> None:
    result = call("start_verification", {"domain": "https://www.example.co.kr/login"})
    record = DomainStore().get("example.co.kr")
    assert record is not None and not record.verified
    started = data(result)
    assert started["domain"] == "example.co.kr"
    assert started["record_type"] == "TXT"
    assert started["record_name"] == "_webposture.example.co.kr"
    assert started["record_value"] == record_value(record.token)
    assert started["already_verified"] is False
    assert "check_verification" in started["message"]
    # The token stays on this machine. Only its digest is shown.
    assert record.token not in text(result)
    assert record.token not in json.dumps(started)

    again = data(call("start_verification", {"domain": "example.co.kr"}))
    assert again["record_value"] == started["record_value"]


def test_start_verification_on_a_verified_domain_keeps_the_record(store: DomainStore) -> None:
    record = store.start("example.com", NOW)
    store.mark_verified("example.com", NOW)
    started = data(call("start_verification", {"domain": "example.com", "lang": "en"}))
    assert started["already_verified"] is True
    assert started["record_value"] == record_value(record.token)
    assert "already verified" in started["message"]
    kept = DomainStore().get("example.com")
    assert kept is not None and kept.verified


@pytest.mark.parametrize("domain", ["co.kr", "192.0.2.1", "not a domain", ""])
def test_start_verification_rejects_what_cannot_be_verified(home: Path, domain: str) -> None:
    result = call("start_verification", {"domain": domain})
    assert result.is_error
    assert DomainStore().all() == []


def _dns(monkeypatch: pytest.MonkeyPatch, resolvers: list[FakeResolver]) -> None:
    def fake_check_txt(domain: str, token: str) -> TxtCheck:
        return check_txt(domain, token, resolvers=resolvers)

    monkeypatch.setattr(webposture.mcp_server, "check_txt", fake_check_txt)


def test_check_verification_needs_start_first(home: Path) -> None:
    result = call("check_verification", {"domain": "example.com"})
    assert result.is_error
    assert "start_verification" in text(result)


def test_check_verification_records_a_confirmed_domain(
    store: DomainStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = store.start("example.com", NOW)
    records = {"_webposture.example.com": [record_value(record.token)]}
    _dns(monkeypatch, [FakeResolver("a", records), FakeResolver("b", records)])

    checked = data(call("check_verification", {"domain": "www.example.com"}))
    assert checked["outcome"] == "verified" and checked["verified"] is True
    assert [answer["matched"] for answer in checked["resolvers"]] == [True, True]
    assert checked["message"] == "example.com 소유 인증을 마쳤습니다."
    saved = DomainStore().get("example.com")
    assert saved is not None and saved.verified


def test_check_verification_needs_every_resolver(
    store: DomainStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = store.start("example.com", NOW)
    records = {"_webposture.example.com": [record_value(record.token)]}
    _dns(monkeypatch, [FakeResolver("a", records), FakeResolver("b")])

    checked = data(call("check_verification", {"domain": "example.com", "lang": "en"}))
    assert checked["outcome"] == "not_confirmed" and checked["verified"] is False
    assert "not confirmed yet" in checked["message"]
    saved = DomainStore().get("example.com")
    assert saved is not None and not saved.verified


def test_check_verification_says_when_dns_could_not_be_asked(
    store: DomainStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    store.start("example.com", NOW)
    _dns(monkeypatch, [FakeResolver("a", fail=True), FakeResolver("b", fail=True)])

    checked = data(call("check_verification", {"domain": "example.com"}))
    assert checked["outcome"] == "lookup_failed" and checked["verified"] is False
    assert checked["resolvers"][0]["error"]
    saved = DomainStore().get("example.com")
    assert saved is not None and not saved.verified


# --- scan ------------------------------------------------------------------------------


def _no_probes() -> ProbeSet:
    raise AssertionError("a refused scan must not build a probe")


def test_scan_refuses_an_unverified_domain(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(webposture.scan, "default_probes", _no_probes)
    result = call("scan", {"host": "example.com"})
    assert result.is_error
    assert "점검하지 않았습니다" in text(result)
    assert "인증을 건너뛰는 방법은 없습니다" in text(result)
    assert not audit_path().exists()


def test_scan_refuses_a_domain_whose_verification_only_started(
    store: DomainStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(webposture.scan, "default_probes", _no_probes)
    store.start("example.com", NOW)
    result = call("scan", {"host": "www.example.com", "format": "json", "lang": "en"})
    assert result.is_error
    assert "Nothing was scanned." in text(result)
    assert "start_verification" in text(result)
    assert not HANGUL.search(text(result))


def test_scan_checks_the_txt_record_again(
    store: DomainStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A domain that was verified once is refused as soon as its record is gone."""
    store.start("example.com", NOW)
    store.mark_verified("example.com", NOW)
    asked: list[str] = []

    def record_removed(domain: str, token: str, **kwargs: object) -> TxtCheck:
        asked.append(domain)
        return check_txt(domain, token, resolvers=[FakeResolver("a"), FakeResolver("b")])

    monkeypatch.setattr(webposture.ownership.guard, "check_txt", record_removed)
    monkeypatch.setattr(webposture.scan, "default_probes", _no_probes)

    result = call("scan", {"host": "example.com", "lang": "en"})
    assert asked == ["example.com"]
    assert result.is_error
    assert "can no longer be confirmed" in text(result)
    assert not audit_path().exists()


@pytest.mark.parametrize("host", ["192.0.2.1", "co.kr", "localhost"])
def test_scan_refuses_what_is_not_a_domain(home: Path, host: str) -> None:
    assert call("scan", {"host": host}).is_error


def test_scan_returns_the_markdown_report(verified: list[httpx.Request]) -> None:
    result = call("scan", {"host": "example.com"})
    assert not result.is_error, text(result)
    assert result.structured_content is None
    report = text(result)
    assert report.startswith("# example.com 보안 점검 결과")
    assert "| 취약 | 11 (상 1, 중 5, 하 5) |" in report
    assert "## 조치 방법" in report
    assert len(verified) == 3


def test_scan_returns_json_like_the_cli(verified: list[httpx.Request]) -> None:
    result = call("scan", {"host": "example.com", "format": "json", "lang": "en"})
    report = json.loads(text(result))
    assert report["schema_version"] == SCHEMA_VERSION
    assert report["language"] == "en"
    assert report["host"] == "example.com"
    assert len(report["findings"]) + len(report["skipped"]) == len(load_checks())
    assert [item["id"] for item in report["skipped"]] == [
        "DNS-04",
        "EXP-01",
        "EXP-02",
        "EXP-03",
        "EXP-04",
        "EXP-05",
        "EXP-06",
        "EXP-07",
        "EXP-08",
        "SI",
        "XS",
        "FD",
        "SF",
        "CI",
    ]
    assert report["pqc_score"] == 100
    assert not HANGUL.search(text(result))
    assert "never-shown-anywhere" not in text(result)


def test_scan_is_written_to_the_audit_log(verified: list[httpx.Request]) -> None:
    call("scan", {"host": "example.com"})
    lines = [json.loads(line) for line in audit_path().read_text(encoding="utf-8").splitlines()]
    assert [line["event"] for line in lines] == ["scan", "scan_done"]
    assert lines[0]["host"] == "example.com"
    assert lines[0]["addresses"] == ["93.184.216.34"]
    assert lines[0]["via"] == "mcp"
    assert lines[1]["requests"] == 4


def test_a_scan_that_cannot_be_logged_does_not_run(
    verified: list[httpx.Request], home: Path
) -> None:
    audit_path().mkdir(parents=True)
    result = call("scan", {"host": "example.com"})
    assert result.is_error
    assert "점검하지 않았습니다" in text(result)
    assert verified == []


def test_scan_reports_progress(verified: list[httpx.Request]) -> None:
    seen: list[tuple[float, float | None, str | None]] = []

    async def on_progress(progress: float, total: float | None, message: str | None) -> None:
        seen.append((progress, total, message))

    async def work(client: Client) -> CallToolResult:
        return await client.call_tool(
            "scan", {"host": "example.com", "lang": "en"}, progress_callback=on_progress
        )

    assert not session(work).is_error
    assert [step for step, _, _ in seen] == [0, 1, 2, 3, SCAN_STEPS]
    assert {total for _, total, _ in seen} == {SCAN_STEPS}
    assert seen[0][2] == "Checking ownership verification."
    assert seen[-1][2] == "The scan is finished."


def test_scan_that_reaches_nothing_is_an_error(
    store: DomainStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unreachable(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("slow", request=request)

    def fake_require_verified(host: str, *, store: DomainStore) -> VerifiedTarget:
        return verified_target(store, host)

    silent_hello = good_hello(
        error="timeout",
        versions={},
        weak_suites=None,
        rsa_key_exchange=None,
        groups={},
        preferred_group=None,
        requests=[],
    )
    silent_cert = good_cert(address=None, verified=None, key_type=None, error="timeout")
    monkeypatch.setattr(webposture.mcp_server, "require_verified", fake_require_verified)
    monkeypatch.setattr(
        webposture.scan,
        "default_probes",
        lambda: probe_set(unreachable, silent_hello, silent_cert),
    )
    result = call("scan", {"host": "example.com", "lang": "en"})
    assert result.is_error
    assert "Could not connect to example.com" in text(result)


def test_only_one_scan_runs_at_a_time(store: DomainStore, monkeypatch: pytest.MonkeyPatch) -> None:
    """Two scans side by side would send more than five connections a second."""
    running = 0
    most = 0
    guard = threading.Lock()

    class SlowProbe:
        name = "http"

        def __init__(self) -> None:
            self._inner = probe_set(weak_site).http

        def run(self, target: VerifiedTarget) -> Observation:
            nonlocal running, most
            with guard:
                running += 1
                most = max(most, running)
            time.sleep(0.05)
            with guard:
                running -= 1
            return self._inner.run(target)

    def probes() -> ProbeSet:
        return ProbeSet(
            http=SlowProbe(),
            tls_hello=StaticProbe("tls_hello", good_hello()),
            tls_cert=StaticProbe("tls_cert", good_cert()),
            dns=StaticProbe("dns", good_dns()),
        )

    issue = threading.Lock()

    def fake_require_verified(host: str, *, store: DomainStore) -> VerifiedTarget:
        with issue:
            return verified_target(store, host)

    monkeypatch.setattr(webposture.mcp_server, "require_verified", fake_require_verified)
    monkeypatch.setattr(webposture.scan, "default_probes", probes)

    async def work(client: Client) -> list[CallToolResult]:
        results: list[CallToolResult] = []

        async def one() -> None:
            results.append(await client.call_tool("scan", {"host": "example.com"}))

        async with anyio.create_task_group() as group:
            for _ in range(3):
                group.start_soon(one)
        return results

    results = session(work)
    assert len(results) == 3 and not any(result.is_error for result in results)
    assert most == 1


# --- checks ----------------------------------------------------------------------------


def test_list_checks() -> None:
    korean = data(call("list_checks"))
    english = data(call("list_checks", {"lang": "en"}))
    assert [check["id"] for check in korean["checks"]] == list(load_checks())
    assert (korean["language"], english["language"]) == ("ko", "en")
    assert [c["severity"] for c in korean["checks"]] == [c["severity"] for c in english["checks"]]
    assert HANGUL.search(json.dumps(korean, ensure_ascii=False))
    assert not HANGUL.search(json.dumps(english, ensure_ascii=False))


def test_explain_check() -> None:
    explained = data(call("explain_check", {"check_id": "tls-07", "lang": "en"}))
    assert explained["id"] == "TLS-07"
    assert explained["severity"] == "medium" and explained["severity_label"] == "Medium"
    assert explained["isms_p"]
    assert "Strict-Transport-Security" in explained["fix"]
    assert [example["server"] for example in explained["fix_examples"]] == [
        "nginx",
        "apache",
        "caddy",
    ]
    assert not HANGUL.search(json.dumps(explained, ensure_ascii=False))

    korean = data(call("explain_check", {"check_id": "PQC-01"}))
    assert korean["title"] == "하이브리드 키 교환"
    assert korean["severity_label"] == "상"


def test_explain_unknown_check() -> None:
    result = call("explain_check", {"check_id": "NOPE-1"})
    assert result.is_error
    assert "TLS-01" in text(result)


# --- language and failures -------------------------------------------------------------


def test_each_call_is_answered_in_its_own_language(home: Path) -> None:
    async def work(client: Client) -> dict[str, str]:
        answers: dict[str, str] = {}

        async def ask(lang: str) -> None:
            for _ in range(5):
                result = await client.call_tool("list_domains", {"lang": lang})
                assert result.structured_content is not None
                answers.setdefault(lang, result.structured_content["message"])
                assert result.structured_content["message"] == answers[lang]

        async with anyio.create_task_group() as group:
            group.start_soon(ask, "ko")
            group.start_soon(ask, "en")
        return answers

    answers = session(work)
    assert HANGUL.search(answers["ko"])
    assert not HANGUL.search(answers["en"])
    # A call's language is its own. The process keeps the one it started with.
    assert get_language() == "ko"


@pytest.mark.parametrize("content", ["{not json", "[]", "{}"])
def test_broken_store_is_an_error_result_not_a_crash(home: Path, content: str) -> None:
    home.mkdir(parents=True, exist_ok=True)
    (home / "domains.json").write_text(content)
    for name, arguments in (
        ("list_domains", {}),
        ("start_verification", {"domain": "example.com"}),
        ("check_verification", {"domain": "example.com"}),
        ("scan", {"host": "example.com"}),
    ):
        result = call(name, arguments)
        assert result.is_error
        assert "인증 기록 파일" in text(result), name


def test_unexpected_error_gives_no_scan_result(
    verified: list[httpx.Request], monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(webposture.scan, "run_scan", boom)
    result = call("scan", {"host": "example.com"})
    assert result.is_error
    assert "#" not in text(result)


# --- the command -----------------------------------------------------------------------


def test_help_lists_the_mcp_command() -> None:
    assert "mcp" in runner.invoke(app, ["--help"]).output
    result = runner.invoke(app, ["mcp", "--help"])
    assert result.exit_code == 0
    assert "MCP" in result.output


def test_mcp_command_says_how_to_install_the_package(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without the ``mcp`` extra (or with mcp 1.x), the command explains instead of crashing."""
    monkeypatch.delitem(sys.modules, "webposture.mcp_server", raising=False)
    monkeypatch.setitem(sys.modules, "mcp.server.mcpserver", None)
    result = runner.invoke(app, ["mcp"])
    assert result.exit_code == ExitCode.SCAN_FAILED
    assert 'pip install "webposture[mcp]"' in result.output
    assert "Traceback" not in result.output


def test_the_cli_does_not_need_the_mcp_package() -> None:
    code = (
        "import sys, webposture.cli; "
        "sys.exit(int(any(name.split('.')[0] == 'mcp' for name in sys.modules)))"
    )
    assert subprocess.run([sys.executable, "-c", code], check=False).returncode == 0


def test_round_trip_over_standard_input_and_output(tmp_path: Path) -> None:
    """Start ``webposture mcp`` the way a client does and talk to it."""
    environment = {**os.environ, HOME_ENV: str(tmp_path), ENV_VAR: "en"}
    server = StdioServerParameters(
        command=sys.executable, args=["-m", "webposture", "mcp"], env=environment
    )

    async def main() -> tuple[set[str], CallToolResult, CallToolResult, CallToolResult]:
        # stdio_client() is the form every 2.x release of the SDK accepts.
        async with Client(stdio_client(server)) as client:
            names = {tool.name for tool in (await client.list_tools()).tools}
            started = await client.call_tool("start_verification", {"domain": "example.com"})
            listed = await client.call_tool("list_domains", {"lang": "ko"})
            refused = await client.call_tool("scan", {"host": "example.com"})
            return names, started, listed, refused

    names, started, listed, refused = anyio.run(main)
    assert names == TOOLS
    assert data(started)["record_name"] == "_webposture.example.com"
    assert "Ownership verification for example.com has started" in data(started)["message"]
    assert data(listed)["message"] == "인증된 도메인 0개, 인증 대기 1개입니다."
    assert refused.is_error
    assert "Nothing was scanned." in text(refused)
    assert DomainStore(tmp_path / "domains.json").get("example.com") is not None


def test_the_exposure_numbers_match_the_probe() -> None:
    """The scan tool and its documents give the numbers the probe and the command line give."""
    from webposture.probes.exposure import PATHS

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    found = re.search(
        r"the \[exposure checks\]\(#exposure-checks\) add at most (\d+) requests", readme
    )
    assert found is not None
    ceiling = int(found.group(1))
    # Help text is built when the CLI is imported, in one language, so its source is read.
    cli_source = (ROOT / "src/webposture/cli.py").read_text(encoding="utf-8")
    assert f"with at most {ceiling} requests" in cli_source

    tools = {tool.name: tool for tool in session(lambda client: client.list_tools()).tools}
    described = tools["scan"].input_schema["properties"]["exposure"]["description"]
    assert f"at most {ceiling} more requests" in described
    assert "the nine checks" in described
    english = (ROOT / "docs/mcp.md").read_text(encoding="utf-8")
    korean = (ROOT / "docs/mcp.ko.md").read_text(encoding="utf-8")
    assert f"at most {ceiling} more requests are sent" in english
    assert f"a fixed list of {len(PATHS)} paths" in english
    assert f"요청이 최대 {ceiling}회 추가됩니다" in korean
    assert f"정해진 경로 {len(PATHS)}개" in korean


def test_the_registry_entry_matches_the_package() -> None:
    """``server.json`` is what the MCP Registry is given. It must describe this release."""
    from webposture import mcp_local
    from webposture.ownership.store import HOME_ENV as home_variable

    entry = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    (package,) = entry["packages"]
    assert entry["version"] == package["version"] == __version__
    assert (package["registryType"], package["identifier"]) == ("pypi", "webposture")
    assert package["transport"] == {"type": "stdio"}
    assert len(entry["description"]) <= 100  # the Registry refuses a longer one
    # The Registry looks for this line in the README that PyPI shows, to confirm the owner.
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"mcp-name: {entry['name']}" in readme
    # The command a client builds from the entry: uvx --with "mcp..." webposture mcp
    assert package["runtimeHint"] == "uvx"
    assert [argument["value"] for argument in package["packageArguments"]] == ["mcp"]
    (extra,) = package["runtimeArguments"]
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert extra["name"] == "--with" and f'mcp = ["{extra["value"]}"]' in pyproject
    variables = {variable["name"]: variable for variable in package["environmentVariables"]}
    assert set(variables) == {
        ENV_VAR,
        home_variable,
        mcp_local.PATHS_ENV,
        mcp_local.DB_HOSTS_ENV,
        mcp_local.DB_PASSWORD_ENV,
    }
    assert variables[mcp_local.DB_PASSWORD_ENV]["isSecret"] is True
    assert not any(variable.get("isRequired") for variable in variables.values())

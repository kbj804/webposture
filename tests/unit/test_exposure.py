"""The exposure probe and checks EXP-01 to EXP-04, driven by an in-memory transport."""

from __future__ import annotations

import gzip
import json
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from conftest import (
    PUBLIC_ADDRESS,
    StaticProbe,
    good_cert,
    good_dns,
    good_hello,
    refused_zone_transfer,
    verified_target,
)
from typer.testing import CliRunner

import webposture.cli
import webposture.scan
from webposture import USER_AGENT, audit
from webposture.checks import exposure as checks
from webposture.checks import load_checks
from webposture.cli import app
from webposture.exit_codes import ExitCode
from webposture.models import Report, Status
from webposture.ownership.guard import VerifiedTarget
from webposture.ownership.store import DomainStore
from webposture.probes import exposure as probe_module
from webposture.probes import run_probe
from webposture.probes.exposure import (
    ADMIN,
    DEFAULTS,
    FILE_BYTES,
    FILES,
    GROUPS,
    LISTING,
    MARKS,
    MAX_SILENT,
    PATHS,
    ExposureObservation,
    ExposureProbe,
    PathObservation,
    fingerprint,
    paths_of,
)
from webposture.probes.http import HttpProbe, read_prefix
from webposture.probes.limits import RequestBudget
from webposture.report.html import render_html
from webposture.report.render import render_json, render_markdown
from webposture.scan import EXPOSURE_CHECKS, ProbeSet, evaluate_exposure, run_scan

ROOT = Path(__file__).resolve().parents[2]

Handler = Callable[[httpx.Request], httpx.Response]

NOT_FOUND = "<html><head><title>404 Not Found</title></head><body>nginx</body></html>"
NGINX_LISTING = (
    "<html>\r\n<head><title>Index of /images/</title></head>\r\n<body>\r\n"
    '<h1>Index of /images/</h1><hr><pre><a href="../">../</a>\r\n'
    '<a href="backup.sql">backup.sql</a></pre><hr></body>\r\n</html>\r\n'
)
LOGIN_PAGE = (
    "<html><head><title>Log in | Site administration</title></head><body>"
    '<form method="post"><input type="text" name="username">'
    '<input type="password" name="password"></form></body></html>'
)
SECRET = "DB_PASSWORD=correct-horse-battery-staple"


class Recorder:
    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)

    @property
    def paths(self) -> list[str]:
        return [request.url.path for request in self.requests]


def site(pages: dict[str, httpx.Response] | None = None, *, missing: int = 404) -> Handler:
    """A site over HTTPS that serves ``pages`` and answers ``missing`` for anything else."""
    known = pages or {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme != "https":
            return httpx.Response(
                301, headers={"location": f"https://example.com{request.url.path}"}
            )
        if request.url.path in known:
            return known[request.url.path]
        return httpx.Response(missing, text=NOT_FOUND)

    return handler


class Body(httpx.SyncByteStream):
    """A body that is only produced when it is read, as over a real connection.

    A response built from ``content=`` is read the moment it is created, so nothing would
    show how much of it the probe takes.
    """

    def __init__(self, data: bytes, chunk: int = 1024) -> None:
        self.data = data
        self.chunk = chunk
        self.sent = 0

    def __iter__(self) -> Iterator[bytes]:
        for start in range(0, len(self.data), self.chunk):
            piece = self.data[start : start + self.chunk]
            self.sent += len(piece)
            yield piece


def raw(content: bytes, status: int = 200, headers: dict[str, str] | None = None) -> httpx.Response:
    return httpx.Response(status, headers=headers or {}, stream=Body(content))


def html(text: str, status: int = 200) -> httpx.Response:
    return raw(text.encode(), status, {"content-type": "text/html"})


def observe(
    store: DomainStore, handler: Handler, budget: RequestBudget | None = None
) -> tuple[ExposureObservation, Recorder]:
    recorder = Recorder(handler)
    probe = ExposureProbe(
        budget=budget or RequestBudget(sleep=lambda _seconds: None),
        transport=httpx.MockTransport(recorder),
    )
    observation = run_probe(probe, verified_target(store))
    return ExposureObservation.from_observation(observation), recorder


def verdicts(observed: ExposureObservation) -> dict[str, Status]:
    return {finding.id: finding.status for finding in evaluate_exposure(observed)}


ALL_PASS = {check_id: Status.PASS for check_id in EXPOSURE_CHECKS}


# --- what the probe sends ---------------------------------------------------------------


def test_the_list_is_fixed_and_small() -> None:
    assert len(PATHS) == 25
    assert [len(paths_of(group)) for group in GROUPS] == [6, 4, 7, 8]
    assert len({item.path for item in PATHS}) == len(PATHS)
    for item in PATHS:
        assert item.path.startswith("/")
        assert "?" not in item.path
        assert set(item.marks) <= set(MARKS)
        # A path judged by its body needs at least one mark to look for.
        assert bool(item.marks) == (item.group != ADMIN)
    # The worst case: every path once, a redirect followed for each administrator path,
    # and the page that does not exist with its own redirect.
    assert len(PATHS) + len(paths_of(ADMIN)) + 2 <= probe_module.MAX_REQUESTS


def test_a_clean_site_gets_each_path_once_and_passes(store: DomainStore) -> None:
    observed, recorder = observe(store, site())

    assert re.fullmatch(r"/webposture-[0-9a-f]{16}/", recorder.paths[0])
    assert recorder.paths[1:] == [item.path for item in PATHS]
    for request in recorder.requests:
        assert request.method == "GET"
        assert str(request.url).startswith(f"https://{PUBLIC_ADDRESS}/")
        assert request.headers["host"] == "example.com"
        assert request.headers["user-agent"] == USER_AGENT
        assert request.extensions["sni_hostname"] == "example.com"
        assert request.url.query == b""
        assert request.content == b""

    assert observed.scheme == "https"
    assert observed.missing_status == 404
    assert observed.stopped is None
    assert all(item.sent and item.status == 404 for item in observed.paths)
    assert [record.url for record in observed.requests[1:]] == [
        f"https://example.com{item.path}" for item in PATHS
    ]
    assert verdicts(observed) == ALL_PASS


def test_the_missing_page_path_changes_between_scans(store: DomainStore) -> None:
    _, first = observe(store, site())
    _, second = observe(store, site())
    assert first.paths[0] != second.paths[0]


def test_requests_come_out_of_the_shared_budget(store: DomainStore) -> None:
    budget = RequestBudget(sleep=lambda _seconds: None)
    observe(store, site(), budget)
    assert budget.used == len(PATHS) + 1


# --- EXP-01 directory listing -----------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        NGINX_LISTING,
        '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">\n<html>\n <head>\n'
        "  <title>Index of /images</title>\n </head>\n <body>\n<h1>Index of /images</h1>",
        "<html><head><title>Directory Listing For [/images/]</title></head>",
        '<!DOCTYPE HTML>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        "<title>Directory listing for /images/</title>\n</head>",
        "<html><head><title>example.com - /images/</title></head><body><H1>example.com - "
        '/images/</H1><hr>\n<pre><A HREF="/">[To Parent Directory]</A><br><br>',
        "<html><head><title>images</title></head><body><table><thead><tr><th>"
        '<a href="?sort=namedirfirst&order=desc" class="icon"></a>'
        '<a href="?sort=name&order=asc">Name</a></th></tr></thead></table>',
    ],
    ids=["nginx", "apache", "tomcat", "python", "iis", "caddy"],
)
def test_a_directory_listing_fails(store: DomainStore, body: str) -> None:
    observed, _ = observe(store, site({"/images/": html(body)}))
    finding = checks.check_directory_listing(observed)
    assert finding.status is Status.FAIL
    assert "`/images/`" in finding.summary
    assert "/css/" not in finding.summary
    shown = {entry["path"]: entry for entry in finding.observed["paths"]}
    assert shown["/images/"]["result"] == "exposed"
    assert shown["/css/"] == {"path": "/css/", "status": 404, "result": "absent"}
    assert verdicts(observed) == {**ALL_PASS, "EXP-01": Status.FAIL}


def test_a_directory_with_an_index_page_passes(store: DomainStore) -> None:
    page = html("<html><head><title>Gallery</title></head><body>Index of our work</body></html>")
    observed, _ = observe(store, site({"/images/": page, "/uploads/": html("", 403)}))
    finding = checks.check_directory_listing(observed)
    assert finding.status is Status.PASS
    assert "6" in finding.summary


# --- EXP-02 repository and environment files --------------------------------------------


@pytest.mark.parametrize(
    ("path", "content"),
    [
        ("/.git/HEAD", b"ref: refs/heads/main\n"),
        ("/.git/HEAD", b"4b825dc642cb6eb9a060e54bf8d69288fbee4904\n"),
        ("/.svn/wc.db", b"SQLite format 3\x00\x10\x00\x01\x01"),
        ("/.env", f"# production\nAPP_ENV=production\n{SECRET}\n".encode()),
        ("/.env", f"export {SECRET}\n".encode()),
        ("/.DS_Store", b"\x00\x00\x00\x01Bud1\x00\x00\x10\x00"),
    ],
)
def test_an_open_repository_or_environment_file_fails(
    store: DomainStore, path: str, content: bytes
) -> None:
    observed, _ = observe(store, site({path: raw(content)}))
    finding = checks.check_repository_files(observed)
    assert finding.status is Status.FAIL
    assert f"`{path}`" in finding.summary
    assert verdicts(observed) == {**ALL_PASS, "EXP-02": Status.FAIL}


@pytest.mark.parametrize(
    ("path", "content"),
    [
        ("/.git/HEAD", NOT_FOUND.encode()),
        ("/.env", b"<!DOCTYPE html>\n<html><head><title>Home</title></head></html>"),
        ("/.env", b'{"error": "not found"}'),
        ("/.env", b""),
        ("/.svn/wc.db", b"not a database"),
        ("/.DS_Store", b"Bud1"),
    ],
)
def test_a_page_served_in_place_of_the_file_is_not_the_file(
    store: DomainStore, path: str, content: bytes
) -> None:
    """A site that answers 200 for everything does not thereby expose its repository."""
    observed, _ = observe(store, site({path: raw(content)}))
    assert checks.check_repository_files(observed).status is Status.PASS


def test_the_contents_of_an_exposed_file_go_nowhere(store: DomainStore) -> None:
    body = f"APP_KEY=base64:abc\n{SECRET}\n".encode()
    handler = site({"/.env": raw(body)})
    recorder = Recorder(handler)
    probes = ProbeSet(
        http=HttpProbe(
            budget=RequestBudget(sleep=lambda _s: None), transport=httpx.MockTransport(handler)
        ),
        tls_hello=StaticProbe("tls_hello", good_hello()),
        tls_cert=StaticProbe("tls_cert", good_cert()),
        dns=StaticProbe("dns", good_dns()),
        exposure=ExposureProbe(
            budget=RequestBudget(sleep=lambda _s: None), transport=httpx.MockTransport(recorder)
        ),
    )
    report = run_scan(verified_target(store), probes=probes, exposure_checks=True)

    by_id = {finding.id: finding for finding in report.findings}
    assert by_id["EXP-02"].status is Status.FAIL
    for text in (render_json(report), render_markdown(report), render_html(report)):
        assert "correct-horse" not in text
        assert "DB_PASSWORD" not in text
        assert "APP_KEY" not in text
    assert "env-assignment" in render_json(report)


def test_only_the_start_of_a_file_is_read(store: DomainStore) -> None:
    filler = b"# comment\n" * 200
    body = filler + b"LATE_SECRET=1\n"
    assert len(filler) > FILE_BYTES
    stream = Body(body)
    observed, _ = observe(store, site({"/.env": httpx.Response(200, stream=stream)}))
    # The first line that counts lies beyond what is read, so nothing is concluded from it.
    record = next(item for item in observed.paths if item.path == "/.env")
    assert record.body_read
    assert record.mark is None
    # The rest of the file was never taken off the connection.
    assert stream.sent == 1024 < len(body)


def test_read_prefix_caps_what_a_compressed_body_unfolds_to() -> None:
    packed = gzip.compress(b"A" * 5_000_000)
    assert len(packed) < 10_000
    response = raw(packed, headers={"content-encoding": "gzip"})
    assert read_prefix(response, 100) == b"A" * 100


def test_read_prefix_leaves_other_codings_and_broken_bodies_unread() -> None:
    brotli = raw(b"\x0b\x02\x80abc\x03", headers={"content-encoding": "br"})
    assert read_prefix(brotli, 100) is None
    broken = raw(b"not gzip at all", headers={"content-encoding": "gzip"})
    assert read_prefix(broken, 100) is None


def test_a_body_that_cannot_be_read_is_not_a_pass(store: DomainStore) -> None:
    packed = raw(b"\x0b\x02\x80abc\x03", headers={"content-encoding": "br"})
    observed, _ = observe(store, site({"/.git/HEAD": packed}))
    finding = checks.check_repository_files(observed)
    assert finding.status is Status.UNKNOWN
    assert "`/.git/HEAD`" in finding.summary


def test_a_gzip_body_is_still_matched(store: DomainStore) -> None:
    packed = raw(gzip.compress(NGINX_LISTING.encode()), headers={"content-encoding": "gzip"})
    observed, _ = observe(store, site({"/images/": packed}))
    assert checks.check_directory_listing(observed).status is Status.FAIL


# --- EXP-03 default and status pages ----------------------------------------------------


@pytest.mark.parametrize(
    ("path", "body"),
    [
        (
            "/server-status",
            "<html><head>\n<title>Apache Status</title>\n</head><body>\n"
            "<h1>Apache Server Status for example.com (via 93.184.216.34)</h1>",
        ),
        (
            "/server-info",
            "<head>\n  <title>Server Information</title>\n</head>\n"
            '<body><h1 style="text-align: center">Apache Server Information</h1>',
        ),
        (
            "/phpinfo.php",
            '<html><head>\n<style type="text/css">\nbody {background-color: #fff;}\n</style>\n'
            '<title>PHP 8.3.6 - phpinfo()</title><meta name="ROBOTS" content="NOINDEX">',
        ),
        ("/info.php", "<html><head><title>phpinfo()</title></head>"),
        (
            "/manual/",
            "<head>\n<title>Apache HTTP Server Version 2.4\nDocumentation - Apache HTTP Server "
            "Version 2.4</title>",
        ),
        ("/examples/", "<HTML><HEAD>\n<TITLE>Apache Tomcat Examples</TITLE>\n</HEAD>"),
        (
            "/docs/",
            '<html lang="en"><head><title>Apache Tomcat 10 (10.1.24) - Documentation Index</title>',
        ),
    ],
)
def test_a_default_page_fails(store: DomainStore, path: str, body: str) -> None:
    observed, _ = observe(store, site({path: html(body)}))
    finding = checks.check_default_pages(observed)
    assert finding.status is Status.FAIL
    assert f"`{path}`" in finding.summary
    assert verdicts(observed) == {**ALL_PASS, "EXP-03": Status.FAIL}


def test_a_site_with_its_own_docs_passes(store: DomainStore) -> None:
    own = "<html><head><title>Product documentation</title></head></html>"
    pages = {path: html(own) for path in ("/docs/", "/manual/", "/examples/")}
    observed, _ = observe(store, site(pages))
    assert checks.check_default_pages(observed).status is Status.PASS


# --- EXP-04 administrator pages ---------------------------------------------------------


def test_a_login_form_behind_a_redirect_fails(store: DomainStore) -> None:
    pages = {
        "/admin/": httpx.Response(302, headers={"location": "/admin/login/?next=/admin/"}),
        "/admin/login/": html(LOGIN_PAGE),
    }
    observed, recorder = observe(store, site(pages))
    finding = checks.check_admin_pages(observed)

    assert finding.status is Status.FAIL
    assert "`/admin/`" in finding.summary
    assert "`/admin/login/`" in finding.summary
    assert "next=" not in finding.summary
    # The redirect is followed once, with its query string, straight after the path itself.
    position = recorder.paths.index("/admin/")
    assert recorder.paths[position + 1] == "/admin/login/"
    assert recorder.requests[position + 1].url.query == b"next=/admin/"
    shown = {entry["path"]: entry for entry in finding.observed["paths"]}
    assert shown["/admin/"] == {
        "path": "/admin/",
        "status": 302,
        "final_path": "/admin/login/",
        "final_status": 200,
        "result": "exposed",
        "reason": "login_form",
    }
    assert shown["/adm/"]["reason"] == "not_found"
    assert verdicts(observed) == {**ALL_PASS, "EXP-04": Status.FAIL}


def test_an_authentication_prompt_fails(store: DomainStore) -> None:
    prompt = httpx.Response(
        401, headers={"www-authenticate": 'Basic realm="Tomcat Manager Application"'}
    )
    observed, _ = observe(store, site({"/manager/html": prompt}))
    finding = checks.check_admin_pages(observed)
    assert finding.status is Status.FAIL
    assert "`/manager/html`" in finding.summary
    assert "401 Basic" in finding.summary
    assert "Tomcat Manager" not in finding.summary


def test_refused_administrator_paths_pass(store: DomainStore) -> None:
    pages = {path: html("<h1>403 Forbidden</h1>", 403) for path in paths_of(ADMIN)}
    observed, _ = observe(store, site(pages))
    finding = checks.check_admin_pages(observed)
    assert finding.status is Status.PASS
    assert {entry["reason"] for entry in finding.observed["paths"]} == {"refused"}


def test_a_page_that_answers_without_a_login_form_is_not_judged(store: DomainStore) -> None:
    dashboard = html("<html><head><title>Operations</title></head><body>Queue: 3</body></html>")
    observed, _ = observe(store, site({"/manager/": dashboard}))
    finding = checks.check_admin_pages(observed)
    assert finding.status is Status.UNKNOWN
    assert "`/manager/`" in finding.summary
    assert "`/admin/`" not in finding.summary


def test_a_site_that_answers_every_path_alike_passes(store: DomainStore) -> None:
    """A single-page application serves its shell for any path. That is not an admin page."""
    shell = '<html><head><title>My App</title></head><body><div id="root"></div></body></html>'

    def handler(request: httpx.Request) -> httpx.Response:
        return html(shell)

    observed, _ = observe(store, handler)
    assert observed.missing_status == 200
    assert verdicts(observed) == ALL_PASS


def test_a_site_behind_one_login_wall_passes(store: DomainStore) -> None:
    """Every path, the missing one too, leads to the same sign-in page."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return html(LOGIN_PAGE)
        return httpx.Response(302, headers={"location": f"/login?next={request.url.path}"})

    observed, recorder = observe(store, handler)
    assert checks.check_admin_pages(observed).status is Status.PASS
    # Paths judged by a mark do not follow redirects. Administrator paths follow one.
    assert recorder.paths.count("/login") == 1 + len(paths_of(ADMIN))


def test_a_not_found_page_that_echoes_the_path_still_compares_equal(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return html(f"<html><head><title>Nothing at {request.url.path}</title></head></html>")

    observed, _ = observe(store, handler)
    assert verdicts(observed) == ALL_PASS


def test_a_redirect_to_another_host_is_not_followed(store: DomainStore) -> None:
    away = httpx.Response(302, headers={"location": "https://sso.other.example/start?rd=x"})
    observed, recorder = observe(store, site({"/admin/": away}))
    finding = checks.check_admin_pages(observed)

    assert finding.status is Status.UNKNOWN
    assert all(request.headers["host"] == "example.com" for request in recorder.requests)
    assert len(recorder.requests) == len(PATHS) + 1
    shown = {entry["path"]: entry for entry in finding.observed["paths"]}
    assert shown["/admin/"]["reason"] == "redirect_elsewhere"


def test_no_request_logs_in_or_posts(store: DomainStore) -> None:
    pages = {"/wp-login.php": html(LOGIN_PAGE), "/phpmyadmin/": html(LOGIN_PAGE)}
    observed, recorder = observe(store, site(pages))
    assert checks.check_admin_pages(observed).status is Status.FAIL
    assert {request.method for request in recorder.requests} == {"GET"}
    assert all("authorization" not in request.headers for request in recorder.requests)
    assert all("cookie" not in request.headers for request in recorder.requests)


# --- stopping early ---------------------------------------------------------------------


def test_the_probe_stops_at_429(store: DomainStore) -> None:
    observed, recorder = observe(store, site({"/js/": httpx.Response(429)}))

    assert recorder.paths[-1] == "/js/"
    assert len(recorder.requests) == 4
    assert observed.stopped is not None and "429" in observed.stopped
    assert [item.sent for item in observed.paths[:4]] == [True, True, True, False]
    results = verdicts(observed)
    assert results == {check_id: Status.UNKNOWN for check_id in EXPOSURE_CHECKS}
    finding = checks.check_directory_listing(observed)
    assert "429" in finding.summary
    assert "`/uploads/`" in finding.summary


def test_the_probe_stops_when_the_server_goes_silent(store: DomainStore) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls > 3:
            raise httpx.ConnectTimeout("dropped", request=request)
        return httpx.Response(404, text=NOT_FOUND)

    observed, recorder = observe(store, handler)

    assert len(recorder.requests) == 3 + MAX_SILENT
    assert observed.stopped is not None
    assert sum(item.sent for item in observed.paths) == 2 + MAX_SILENT
    assert verdicts(observed)["EXP-04"] is Status.UNKNOWN
    assert all(status is not Status.PASS for status in verdicts(observed).values())


def test_one_unanswered_path_makes_its_check_unknown(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.env":
            raise httpx.ReadTimeout("slow", request=request)
        return httpx.Response(404, text=NOT_FOUND)

    observed, _ = observe(store, handler)
    assert verdicts(observed) == {**ALL_PASS, "EXP-02": Status.UNKNOWN}
    finding = checks.check_repository_files(observed)
    assert "`/.env`" in finding.summary
    assert "3" in finding.summary


def test_the_request_limit_is_enforced(store: DomainStore, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe_module, "MAX_REQUESTS", 5)
    observed, recorder = observe(store, site())
    assert len(recorder.requests) == 5
    assert observed.stopped is not None and "5" in observed.stopped
    assert verdicts(observed)["EXP-01"] is Status.UNKNOWN


def test_the_scan_wide_budget_stops_the_probe(store: DomainStore) -> None:
    budget = RequestBudget(max_requests=3, sleep=lambda _seconds: None)
    observed, recorder = observe(store, site(), budget)
    assert len(recorder.requests) == 3
    assert observed.stopped is not None
    assert verdicts(observed)["EXP-03"] is Status.UNKNOWN


def test_plain_http_is_used_when_https_does_not_answer(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "https":
            raise httpx.ConnectError("refused", request=request)
        if request.url.path == "/images/":
            return html(NGINX_LISTING)
        return httpx.Response(404, text=NOT_FOUND)

    observed, recorder = observe(store, handler)
    assert observed.scheme == "http"
    assert [request.url.scheme for request in recorder.requests[:2]] == ["https", "http"]
    assert {request.url.scheme for request in recorder.requests[1:]} == {"http"}
    assert checks.check_directory_listing(observed).status is Status.FAIL


def test_nothing_is_asked_over_http_when_http_only_sends_on_to_https(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "https":
            raise httpx.ConnectError("certificate", request=request)
        return httpx.Response(301, headers={"location": f"https://example.com{request.url.path}"})

    observed, recorder = observe(store, handler)
    assert len(recorder.requests) == 2
    assert observed.scheme is None
    assert observed.error
    assert not any(item.sent for item in observed.paths)
    assert verdicts(observed) == {check_id: Status.UNKNOWN for check_id in EXPOSURE_CHECKS}


def test_nothing_answers(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("slow", request=request)

    observed, recorder = observe(store, handler)
    assert len(recorder.requests) == 2
    finding = checks.check_admin_pages(observed)
    assert finding.status is Status.UNKNOWN
    assert finding.observed == {}


# --- small pieces -----------------------------------------------------------------------


def test_fingerprint_follows_the_title_and_ignores_the_path() -> None:
    first = fingerprint(b"<title>Not found: /admin/</title><p>1</p>", "/admin/")
    second = fingerprint(b"<TITLE>Not found: /webposture-ab/</TITLE><p>2</p>", "/webposture-ab/")
    assert first == second
    assert fingerprint(b"<title>Log in</title>", "/admin/") != first
    assert fingerprint(b"plain text", "/a/") == fingerprint(b"plain   text ", "/b/")
    # Only the path as a path is removed, never the same letters inside a word.
    assert fingerprint(b"<title>Administration</title>", "/adm/") == fingerprint(
        b"<title>Administration</title>", "/webposture-ab/"
    )
    assert fingerprint(b"<title>Gone: /wp-login.php</title>", "/wp-login.php") == first.replace(
        first, fingerprint(b"<title>Gone: /webposture-ab/</title>", "/webposture-ab/") or ""
    )
    assert fingerprint(None, "/admin/") is None


@pytest.mark.parametrize(
    ("markup", "expected"),
    [
        (b'<input type="password" name="pwd">', True),
        (b"<INPUT NAME=pwd TYPE=password>", True),
        (b"<input class='x' type = 'password'>", True),
        (b'<input type="text" name="password">', False),
        (b"<p>Enter your password</p>", False),
    ],
)
def test_password_field(markup: bytes, expected: bool) -> None:
    assert (probe_module._PASSWORD_FIELD.search(markup) is not None) is expected


def test_admin_state_reads_the_final_answer() -> None:
    def state(**fields: object) -> tuple[str, str]:
        return checks.admin_state(PathObservation(group=ADMIN, path="/admin/", **fields))  # type: ignore[arg-type]

    assert state() == ("unanswered", "no_answer")
    assert state(sent=True, error="timeout") == ("unanswered", "no_answer")
    assert state(sent=True, status=429) == ("unanswered", "no_answer")
    assert state(sent=True, status=404) == ("absent", "not_found")
    assert state(sent=True, status=403) == ("absent", "refused")
    assert state(sent=True, status=401) == ("absent", "refused")
    assert state(sent=True, status=401, auth_scheme="Basic") == ("exposed", "auth_prompt")
    assert state(sent=True, status=401, auth_scheme="Basic", same_as_missing=True) == (
        "absent",
        "same_as_missing_page",
    )
    assert state(sent=True, status=200, password_field=True) == ("exposed", "login_form")
    assert state(sent=True, status=200, password_field=True, same_as_missing=True)[0] == "absent"
    assert state(sent=True, status=200, body_read=True) == ("unclear", "page_answers")
    assert state(sent=True, status=302, final_status=404) == ("absent", "not_found")
    assert state(sent=True, status=302, final_status=302) == ("unclear", "redirect")
    assert state(sent=True, status=302, external=True) == ("unclear", "redirect_elsewhere")
    assert state(sent=True, status=500) == ("absent", "not_found")


def test_marked_state() -> None:
    def state(**fields: object) -> str:
        return checks.marked_state(PathObservation(group=FILES, path="/.env", **fields))  # type: ignore[arg-type]

    assert state() == "unanswered"
    assert state(sent=True, status=200, body_read=True, mark="env-assignment") == "exposed"
    assert state(sent=True, status=200, body_read=True) == "absent"
    assert state(sent=True, status=200) == "unanswered"
    assert state(sent=True, status=301, redirect="/elsewhere") == "absent"
    assert state(sent=True, status=403) == "absent"
    assert state(sent=True, status=429) == "unanswered"


def test_summaries_are_written_in_english_too(store: DomainStore, english: None) -> None:
    pages = {
        "/images/": html(NGINX_LISTING),
        "/.git/HEAD": raw(b"ref: refs/heads/main\n"),
        "/server-status": html("<h1>Apache Server Status for example.com</h1>"),
        "/admin/": html(LOGIN_PAGE),
    }
    observed, _ = observe(store, site(pages))
    findings = {finding.id: finding for finding in evaluate_exposure(observed)}
    assert "list of the files" in findings["EXP-01"].summary
    assert "downloaded from outside" in findings["EXP-02"].summary
    assert "open to the outside" in findings["EXP-03"].summary
    assert "a login form" in findings["EXP-04"].summary
    for finding in findings.values():
        assert finding.status is Status.FAIL
        assert not re.search(r"[가-힣]", finding.summary + finding.title)


# --- the scan ---------------------------------------------------------------------------


def scan(store: DomainStore, handler: Handler, *, exposure: bool) -> tuple[Report, Recorder]:
    recorder = Recorder(handler)
    budget = RequestBudget(sleep=lambda _seconds: None)
    transport = httpx.MockTransport(recorder)
    probes = ProbeSet(
        http=HttpProbe(budget=budget, transport=transport),
        tls_hello=StaticProbe("tls_hello", good_hello()),
        tls_cert=StaticProbe("tls_cert", good_cert()),
        dns=StaticProbe("dns", good_dns()),
        zone_transfer=StaticProbe("zone_transfer", refused_zone_transfer()),
        exposure=ExposureProbe(budget=budget, transport=transport),
    )
    started: list[str] = []
    report = run_scan(
        verified_target(store),
        probes=probes,
        now=datetime(2027, 1, 4, 1, 45, tzinfo=UTC),
        on_probe=started.append,
        exposure_checks=exposure,
    )
    recorder.started = started  # type: ignore[attr-defined]
    return report, recorder


def test_a_scan_without_the_option_sends_nothing_beyond_the_first_page(
    store: DomainStore,
) -> None:
    report, recorder = scan(store, site(), exposure=False)

    assert set(recorder.paths) == {"/"}
    assert recorder.started == ["http", "tls_hello", "tls_cert", "dns"]  # type: ignore[attr-defined]
    assert not any(finding.id.startswith("EXP-") for finding in report.findings)
    # The zone transfer check (DNS-04) is asked for with the same option.
    assert [item.id for item in report.skipped] == [
        "DNS-04",
        "EXP-01",
        "EXP-02",
        "EXP-03",
        "EXP-04",
    ]
    assert all("--exposure" in item.reason for item in report.skipped)
    checks_by_id = load_checks()
    assert [item.title for item in report.skipped] == [
        checks_by_id[item.id].title for item in report.skipped
    ]
    markdown = render_markdown(report)
    assert "| EXP-01 | 디렉터리 목록 노출 |" in markdown
    assert "노출 점검은 첫 페이지 밖의" not in markdown
    assert "응답 본문은 읽지 않았습니다" in markdown


def test_a_scan_with_the_option_runs_the_exposure_checks_last(store: DomainStore) -> None:
    report, recorder = scan(store, site({"/images/": html(NGINX_LISTING)}), exposure=True)

    assert recorder.started == [  # type: ignore[attr-defined]
        "http",
        "tls_hello",
        "tls_cert",
        "dns",
        "zone_transfer",
        "exposure",
    ]
    assert [finding.id for finding in report.findings] == list(load_checks())
    assert report.skipped == []
    by_id = {finding.id: finding for finding in report.findings}
    assert by_id["EXP-01"].status is Status.FAIL
    assert by_id["EXP-01"].kisa_web == ["WEB-04", "DI"]
    assert by_id["EXP-01"].remediation == "directory_listing"
    assert by_id["EXP-04"].isms_p == ["2.6.3", "2.10.3"]
    urls = [record.url for record in report.requests if record.method == "GET"]
    assert urls[:3] == ["http://example.com/", "https://example.com/", "https://example.com/"]
    assert urls[4:] == [f"https://example.com{item.path}" for item in PATHS]
    assert len(urls) == 3 + 1 + len(PATHS)

    markdown = render_markdown(report)
    assert "| EXP-01 | 디렉터리 목록 노출 | 취약 | 중 |" in markdown
    assert "WEB-04, DI" in markdown
    assert "autoindex off;" in markdown
    assert "노출 점검은 첫 페이지 밖의 정해진 경로만 확인합니다" in markdown
    assert "미점검" not in markdown
    page = render_html(report)
    assert "양자내성, DNS, 노출" in page
    assert "디렉터리 인덱싱" in page
    assert "관리자 페이지 노출" in page


def test_the_html_report_says_which_guide_items_the_option_would_add(store: DomainStore) -> None:
    without, _ = scan(store, site(), exposure=False)
    page = render_html(without)
    assert "WEB-04, WEB-07, DI, AE 항목은 노출 점검을 요청하여 실행하면" in page
    assert "미점검 5개" in page
    with_checks, _ = scan(store, site(), exposure=True)
    assert "노출 점검을 요청하여 실행하면" not in render_html(with_checks)


def test_a_probe_set_without_the_probe_lists_the_checks_as_not_run(store: DomainStore) -> None:
    probes = ProbeSet(
        http=HttpProbe(
            budget=RequestBudget(sleep=lambda _s: None), transport=httpx.MockTransport(site())
        ),
        tls_hello=StaticProbe("tls_hello", good_hello()),
        tls_cert=StaticProbe("tls_cert", good_cert()),
        dns=StaticProbe("dns", good_dns()),
    )
    report = run_scan(verified_target(store), probes=probes, exposure_checks=True)
    assert [item.id for item in report.skipped] == ["DNS-04", *EXPOSURE_CHECKS]


def test_a_result_with_exposure_checks_survives_a_round_trip(store: DomainStore) -> None:
    report, _ = scan(store, site({"/admin/": html(LOGIN_PAGE)}), exposure=True)
    again = Report.model_validate(json.loads(render_json(report)))
    assert again == report
    assert render_html(again) == render_html(report)


# --- the documentation lists what the probe sends ---------------------------------------


@pytest.mark.parametrize("name", ["exposure.md", "exposure.ko.md"])
def test_the_check_guide_lists_exactly_the_paths_the_probe_asks_for(name: str) -> None:
    text = (ROOT / "docs" / "checks" / name).read_text(encoding="utf-8")
    listed = re.search(r"<!-- paths:begin -->(.*?)<!-- paths:end -->", text, re.DOTALL)
    assert listed is not None
    rows = [line for line in listed.group(1).splitlines() if line.startswith("| EXP-")]
    documented = {
        row.split("|")[1].strip(): re.findall(r"`([^`]+)`", row.split("|")[3]) for row in rows
    }
    expected = {
        "EXP-01": list(paths_of(LISTING)),
        "EXP-02": list(paths_of(FILES)),
        "EXP-03": list(paths_of(DEFAULTS)),
        "EXP-04": list(paths_of(ADMIN)),
    }
    assert documented == expected


# --- the command -------------------------------------------------------------------------


def run_command(
    store: DomainStore, monkeypatch: pytest.MonkeyPatch, *arguments: str
) -> tuple[dict[str, object], Recorder]:
    recorder = Recorder(site({"/.env": raw(b"DB_PASSWORD=hunter2\n")}))
    budget = RequestBudget(sleep=lambda _seconds: None)
    transport = httpx.MockTransport(recorder)

    def probes() -> ProbeSet:
        return ProbeSet(
            http=HttpProbe(budget=budget, transport=transport),
            tls_hello=StaticProbe("tls_hello", good_hello()),
            tls_cert=StaticProbe("tls_cert", good_cert()),
            dns=StaticProbe("dns", good_dns()),
            zone_transfer=StaticProbe("zone_transfer", refused_zone_transfer()),
            exposure=ExposureProbe(budget=budget, transport=transport),
        )

    def fake_require_verified(host: str, *, store: DomainStore) -> VerifiedTarget:
        return verified_target(store, host)

    monkeypatch.setattr(webposture.cli, "require_verified", fake_require_verified)
    monkeypatch.setattr(webposture.scan, "default_probes", probes)
    result = CliRunner().invoke(
        app, ["scan", "example.com", "--format", "json", "-o", "-", *arguments]
    )
    assert result.exit_code == ExitCode.OK, result.output
    return json.loads(result.stdout), recorder


def scan_log() -> list[dict[str, object]]:
    lines = audit.audit_path().read_text(encoding="utf-8").splitlines()
    return [entry for entry in map(json.loads, lines) if "exposure" in entry]


def test_the_scan_command_leaves_the_exposure_checks_out_by_default(
    store: DomainStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, recorder = run_command(store, monkeypatch)

    assert set(recorder.paths) == {"/"}
    assert [item["id"] for item in result["skipped"]] == ["DNS-04", *EXPOSURE_CHECKS]  # type: ignore[union-attr]
    assert [entry["exposure"] for entry in scan_log()] == [False]


def test_the_scan_command_runs_the_exposure_checks_with_the_option(
    store: DomainStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, recorder = run_command(store, monkeypatch, "--exposure")

    assert "/.env" in recorder.paths
    assert result["skipped"] == []
    statuses = {item["id"]: item["status"] for item in result["findings"]}  # type: ignore[union-attr]
    assert statuses["EXP-02"] == "fail" and statuses["EXP-01"] == "pass"
    assert "hunter2" not in json.dumps(result)
    assert [entry["exposure"] for entry in scan_log()] == [True]

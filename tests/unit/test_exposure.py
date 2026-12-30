"""The exposure probe and checks EXP-01 to EXP-08, driven by an in-memory transport."""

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
    TRACE_HEADER,
    ExposureObservation,
    ExposureProbe,
    PathObservation,
    announces_dav,
    fingerprint,
    listed_methods,
    paths_of,
    read_error_page,
)
from webposture.probes.http import HttpProbe, read_prefix
from webposture.probes.limits import RequestBudget
from webposture.report.html import render_html
from webposture.report.render import render_json, render_markdown
from webposture.scan import ACTIVE_CHECKS, EXPOSURE_CHECKS, ProbeSet, evaluate_exposure, run_scan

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

# The requests after the fixed paths: OPTIONS for the first page and for the path that does
# not exist, then TRACE for the first page.
METHOD_REQUESTS = 3
# The checks that rest on the error page. They need only the first request of the probe.
ERROR_PAGE_CHECKS = ("EXP-05", "EXP-06")


# --- what the probe sends ---------------------------------------------------------------


def test_the_list_is_fixed_and_small() -> None:
    assert len(PATHS) == 32
    assert [len(paths_of(group)) for group in GROUPS] == [6, 4, 8, 14]
    assert len({item.path for item in PATHS}) == len(PATHS)
    for item in PATHS:
        assert item.path.startswith("/")
        assert "?" not in item.path
        assert set(item.marks) <= set(MARKS)
        # A path judged by its body needs at least one mark to look for.
        assert bool(item.marks) == (item.group != ADMIN)
    # The worst case: every path once, a redirect followed for each administrator path,
    # the page that does not exist with its own redirect, and the three method requests.
    assert len(PATHS) + len(paths_of(ADMIN)) + 2 + METHOD_REQUESTS <= probe_module.MAX_REQUESTS


def test_a_clean_site_gets_each_path_once_and_passes(store: DomainStore) -> None:
    observed, recorder = observe(store, site())

    assert re.fullmatch(r"/webposture-[0-9a-f]{16}/", recorder.paths[0])
    assert recorder.paths[1 : 1 + len(PATHS)] == [item.path for item in PATHS]
    # After the fixed paths come the three method requests, and nothing else.
    assert recorder.paths[1 + len(PATHS) :] == ["/", recorder.paths[0], "/"]
    methods = [request.method for request in recorder.requests]
    assert methods == ["GET"] * (1 + len(PATHS)) + ["OPTIONS", "OPTIONS", "TRACE"]
    for request in recorder.requests:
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
    assert [record.url for record in observed.requests[1 : 1 + len(PATHS)]] == [
        f"https://example.com{item.path}" for item in PATHS
    ]
    assert [record.method for record in observed.requests[-METHOD_REQUESTS:]] == [
        "OPTIONS",
        "OPTIONS",
        "TRACE",
    ]
    assert verdicts(observed) == ALL_PASS


def test_the_missing_page_path_changes_between_scans(store: DomainStore) -> None:
    _, first = observe(store, site())
    _, second = observe(store, site())
    assert first.paths[0] != second.paths[0]


def test_requests_come_out_of_the_shared_budget(store: DomainStore) -> None:
    budget = RequestBudget(sleep=lambda _seconds: None)
    observe(store, site(), budget)
    assert budget.used == len(PATHS) + 1 + METHOD_REQUESTS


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


# What a Vite development server sends for /@vite/client: the start of the module, the element
# name of its error overlay and its console line (the same in 2.9 to 8.3; the rest is left out).
VITE_CLIENT = (
    'import "/node_modules/vite/dist/client/env.mjs";\n'
    'const hmrConfigName = "vite.config.ts";\n'
    "const overlayId = 'vite-error-overlay';\n"
    "console.debug('[vite] connecting...');\n"
)
# The text a Vite development server answers a host name outside server.allowedHosts with.
VITE_BLOCKED = (
    'Blocked request. This host ("example.com") is not allowed.\n'
    'To allow this host, add "example.com" to `server.allowedHosts` in vite.config.js.'
)


def test_a_vite_development_server_fails(store: DomainStore) -> None:
    module = raw(VITE_CLIENT.encode(), 200, {"content-type": "text/javascript"})
    observed, _ = observe(store, site({"/@vite/client": module}))
    finding = checks.check_default_pages(observed)
    assert finding.status is Status.FAIL
    assert "Vite 개발 서버의 클라이언트 모듈" in finding.summary
    assert "`/@vite/client`" in finding.summary
    # Nothing is said of default pages, which were not found.
    assert "기본 설치 페이지" not in finding.summary
    seen = {item["path"]: item for item in finding.observed["paths"]}
    assert seen["/@vite/client"]["mark"] == "vite-dev-client"
    assert verdicts(observed) == {**ALL_PASS, "EXP-03": Status.FAIL}


def test_a_vite_server_that_refuses_the_host_name_still_fails(store: DomainStore) -> None:
    """The host check of a development server holds for names, not for IP addresses."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme != "https":
            return httpx.Response(301, headers={"location": "https://example.com/"})
        return raw(VITE_BLOCKED.encode(), 403, {"content-type": "text/plain"})

    observed, _ = observe(store, handler)
    record = next(item for item in observed.paths if item.path == "/@vite/client")
    assert (record.status, record.body_read, record.mark) == (403, True, "vite-blocked-host")
    finding = checks.check_default_pages(observed)
    assert finding.status is Status.FAIL
    assert "server.allowedHosts" in finding.summary
    assert "IP 주소" in finding.summary


@pytest.mark.parametrize(
    "response",
    [
        # A single-page application that answers every path with its start page.
        html("<html><head><title>App</title></head><body><div id=app></div></body></html>"),
        # A page about Vite that only names the two marks apart from each other.
        html("<p>The overlay element is called vite-error-overlay.</p>"),
        # The preview server serves a production build: not a development server.
        raw(
            b'Blocked request. This host ("example.com") is not allowed.\n'
            b'To allow this host, add "example.com" to `preview.allowedHosts` in vite.config.js.',
            403,
        ),
        raw(b"Forbidden", 403),
    ],
)
def test_other_answers_at_the_vite_path_pass(store: DomainStore, response: httpx.Response) -> None:
    observed, _ = observe(store, site({"/@vite/client": response}))
    assert checks.check_default_pages(observed).status is Status.PASS


def test_an_error_body_is_read_for_the_development_server_path_only(store: DomainStore) -> None:
    bodies = {
        item.path: Body(b"x" * 4096) for item in PATHS if item.group in (LISTING, FILES, DEFAULTS)
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme != "https":
            return httpx.Response(301, headers={"location": "https://example.com/"})
        if request.url.path in bodies:
            return httpx.Response(403, stream=bodies[request.url.path])
        return httpx.Response(404, text=NOT_FOUND)

    observe(store, handler)
    read = {path for path, body in bodies.items() if body.sent}
    assert read == {"/@vite/client"}


def test_a_default_page_and_a_development_server_are_both_named(
    store: DomainStore, english: None
) -> None:
    pages = {
        "/info.php": html("<html><head><title>phpinfo()</title></head>"),
        "/@vite/client": raw(VITE_CLIENT.encode()),
    }
    observed, _ = observe(store, site(pages))
    summary = checks.check_default_pages(observed).summary
    assert "default pages of the server software are open to the outside: `/info.php`." in summary
    assert "Vite development server answers from outside: `/@vite/client`." in summary
    assert not re.search(r"[가-힣]", summary)


def test_the_host_refusal_summary_is_written_in_english_too(
    store: DomainStore, english: None
) -> None:
    observed, _ = observe(store, site({"/@vite/client": raw(VITE_BLOCKED.encode(), 403)}))
    summary = checks.check_default_pages(observed).summary
    assert "refuses requests for this host name" in summary
    assert not re.search(r"[가-힣]", summary)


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
    # A site that answers a missing path with a page has no error page to judge.
    assert verdicts(observed) == {
        **ALL_PASS,
        **dict.fromkeys(ERROR_PAGE_CHECKS, Status.NOT_APPLICABLE),
    }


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
    assert verdicts(observed) == {
        **ALL_PASS,
        **dict.fromkeys(ERROR_PAGE_CHECKS, Status.NOT_APPLICABLE),
    }


def test_a_redirect_to_another_host_is_not_followed(store: DomainStore) -> None:
    away = httpx.Response(302, headers={"location": "https://sso.other.example/start?rd=x"})
    observed, recorder = observe(store, site({"/admin/": away}))
    finding = checks.check_admin_pages(observed)

    assert finding.status is Status.UNKNOWN
    assert all(request.headers["host"] == "example.com" for request in recorder.requests)
    assert len(recorder.requests) == len(PATHS) + 1 + METHOD_REQUESTS
    shown = {entry["path"]: entry for entry in finding.observed["paths"]}
    assert shown["/admin/"]["reason"] == "redirect_elsewhere"


def test_no_request_logs_in_or_posts(store: DomainStore) -> None:
    pages = {"/wp-login.php": html(LOGIN_PAGE), "/phpmyadmin/": html(LOGIN_PAGE)}
    observed, recorder = observe(store, site(pages))
    assert checks.check_admin_pages(observed).status is Status.FAIL
    # Nothing that writes is ever sent: no POST, PUT, DELETE or any WebDAV method.
    assert {request.method for request in recorder.requests} == {"GET", "OPTIONS", "TRACE"}
    assert all(request.content == b"" for request in recorder.requests)
    assert all("authorization" not in request.headers for request in recorder.requests)
    assert all("cookie" not in request.headers for request in recorder.requests)


# --- EXP-05 and EXP-06 error pages ------------------------------------------------------

# Bodies as the servers sent them on 2026-12-23: nginx 1.24.0, Apache 2.4.58 and the
# built-in server of Python 3.13. The Tomcat page is written after the source of its
# ErrorReportValve (10.1); the IIS page was not taken from a running server.
NGINX_404 = (
    "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n"
    "<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.24.0 (Ubuntu)</center>\r\n"
    "</body>\r\n</html>\r\n"
)
NGINX_404_NO_VERSION = NGINX_404.replace("nginx/1.24.0 (Ubuntu)", "nginx")
APACHE_404 = (
    '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n'
    "<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n"
    "<p>The requested URL was not found on this server.</p>\n</body></html>\n"
)
APACHE_404_SIGNED = APACHE_404.replace(
    "</body>",
    "<hr>\n<address>Apache/2.4.58 (Ubuntu) Server at example.com Port 443</address>\n</body>",
)
TOMCAT_404 = (
    '<!doctype html><html lang="en"><head><title>HTTP Status 404 – Not Found</title></head>'
    '<body><h1>HTTP Status 404 – Not Found</h1><hr class="line" />'
    "<p><b>Type</b> Status Report</p><h3>Apache Tomcat/10.1.24</h3></body></html>"
)
PYTHON_404 = (
    '<!DOCTYPE HTML>\n<html lang="en">\n<head><title>Error response</title></head>\n<body>\n'
    "<h1>Error response</h1>\n<p>Error code: 404</p>\n<p>Message: File not found.</p>\n"
    "</body>\n</html>\n"
)
OWN_404 = "<html><head><title>페이지를 찾을 수 없습니다</title></head><body>404</body></html>"


def missing_page(body: str, status: int = 404) -> Handler:
    """A site whose answer to any path it does not have is ``body``."""

    def handler(request: httpx.Request) -> httpx.Response:
        return html(body, status)

    return handler


@pytest.mark.parametrize(
    ("body", "mark", "leaks"),
    [
        (NGINX_404, "nginx-error-page", ["server-version"]),
        (NGINX_404_NO_VERSION, "nginx-error-page", []),
        (APACHE_404, "apache-error-document", []),
        (APACHE_404_SIGNED, "apache-error-document", ["server-version"]),
        (TOMCAT_404, "tomcat-error-report", ["server-version"]),
        (PYTHON_404, "python-http-server", []),
    ],
)
def test_a_default_error_page_fails(
    store: DomainStore, body: str, mark: str, leaks: list[str]
) -> None:
    observed, _ = observe(store, missing_page(body))
    assert observed.error_page is not None
    assert (observed.error_page.status, observed.error_page.body_read) == (404, True)
    assert observed.error_page.default_page == mark
    assert observed.error_page.leaks == leaks

    default = checks.check_default_error_page(observed)
    assert default.status is Status.FAIL
    assert default.observed == {"status": 404, "default_page": mark}
    assert default.kisa_web == ["WEB-22"]
    assert default.remediation == "error_page_custom"

    details = checks.check_error_page_details(observed)
    assert details.status is (Status.FAIL if leaks else Status.PASS)
    assert details.observed == {"status": 404, "leaks": leaks}
    assert details.kisa_web == ["WEB-22", "EP"]
    # What the page shows is named by kind. The text itself stays out of the report.
    assert "1.24.0" not in details.summary and "10.1.24" not in details.summary
    assert "2.4.58" not in details.summary


def test_an_error_page_of_the_site_passes(store: DomainStore) -> None:
    observed, _ = observe(store, missing_page(OWN_404))
    assert checks.check_default_error_page(observed).status is Status.PASS
    assert checks.check_error_page_details(observed).status is Status.PASS


def test_an_empty_error_response_passes(store: DomainStore) -> None:
    """Caddy answers a missing file with 404 and no body at all."""
    observed, _ = observe(store, missing_page(""))
    assert observed.error_page is not None and observed.error_page.body_read
    assert verdicts(observed) == ALL_PASS


@pytest.mark.parametrize(
    ("body", "leak"),
    [
        (
            "<h1>Server Error</h1><pre>Traceback (most recent call last):\n"
            '  File "/srv/app/views.py", line 12, in page</pre>',
            "stack-trace",
        ),
        (
            "<pre>java.lang.NullPointerException\n\tat com.example.Page.render(Page.java:41)</pre>",
            "stack-trace",
        ),
        (
            "<b>Warning</b>: include(/var/www/html/missing.php): failed to open stream",
            "file-path",
        ),
        (
            "<title>Page not found at /x</title><p>You're seeing this error because you have "
            "<code>DEBUG = True</code> in your Django settings file.</p>",
            "debug-page",
        ),
    ],
)
def test_an_error_page_that_shows_internals_fails(store: DomainStore, body: str, leak: str) -> None:
    observed, _ = observe(store, missing_page(f"<html><body>{body}</body></html>"))
    assert observed.error_page is not None and leak in observed.error_page.leaks
    finding = checks.check_error_page_details(observed)
    assert finding.status is Status.FAIL
    # The page is the site's own, so the other check has nothing to say against it.
    assert checks.check_default_error_page(observed).status is Status.PASS
    for shown in ("/srv/app", "com.example", "/var/www", "DEBUG = True"):
        assert shown not in finding.summary
        assert shown not in json.dumps(finding.observed)


@pytest.mark.parametrize(
    "body",
    [
        # Addresses on a site's own page, not version lines of server software.
        '<a href="/docs/php/8.3/">PHP 8.3 documentation</a>',
        '<a href="/downloads/nginx/1.24/">nginx 1.24</a>',
        '<img src="/static/Apache/2.4/logo.png">',
        # Ordinary page text, not a PHP error line.
        "<b>Notice</b>: the page has moved. <b>Warning</b>: this link is old.",
        "<p>Our Apache Tomcat hosting plans start at version 10.</p>",
    ],
)
def test_ordinary_text_on_an_error_page_is_not_a_leak(store: DomainStore, body: str) -> None:
    page = read_error_page(404, f"<html><body><h1>Not found</h1>{body}</body></html>".encode())
    assert page.leaks == []
    observed, _ = observe(store, missing_page(f"<html><body>{body}</body></html>"))
    assert checks.check_error_page_details(observed).status is Status.PASS


def test_a_php_error_line_is_a_leak() -> None:
    body = (
        b"<br />\n<b>Warning</b>:  include(config.php): Failed to open stream: No such file "
        b"or directory in <b>/srv/site/index.php</b> on line <b>12</b><br />"
    )
    assert read_error_page(500, body).leaks == ["stack-trace"]


def test_a_pass_names_the_software_the_check_recognizes(store: DomainStore) -> None:
    observed, _ = observe(store, missing_page(OWN_404))
    summary = checks.check_default_error_page(observed).summary
    assert "Apache Tomcat" in summary and "식별하지 못합니다" in summary
    assert "500" in checks.check_error_page_details(observed).summary


def test_an_error_page_is_only_read_from_an_error_response() -> None:
    page = read_error_page(200, NGINX_404.encode())
    assert (page.default_page, page.leaks) == (None, [])
    page = read_error_page(404, None)
    assert (page.default_page, page.leaks, page.body_read) == (None, [], False)
    page = read_error_page(500, APACHE_404.replace("404", "500").encode())
    assert page.default_page == "apache-error-document"


def test_a_missing_path_that_redirects_leaves_the_error_page_unknown(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return html("<html></html>")
        return httpx.Response(302, headers={"location": "https://other.example/"})

    observed, _ = observe(store, handler)
    for check in (checks.check_default_error_page, checks.check_error_page_details):
        finding = check(observed)
        assert finding.status is Status.UNKNOWN
        assert "302" in finding.summary


def test_only_the_start_of_an_error_page_is_read(store: DomainStore) -> None:
    bodies: list[Body] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = Body(b"<html>" + b"x" * 400_000, chunk=4096)
        bodies.append(body)
        return httpx.Response(404, stream=body)

    observe(store, handler)
    assert bodies[0].sent <= probe_module.PAGE_BYTES + 4096


# --- EXP-07 and EXP-08 methods ----------------------------------------------------------

APACHE_ALLOW = "POST,OPTIONS,HEAD,GET,TRACE"
APACHE_DAV_ALLOW = (
    "OPTIONS,GET,HEAD,POST,DELETE,TRACE,PROPFIND,PROPPATCH,COPY,MOVE,LOCK,UNLOCK,PUT,MKCOL"
)


def method_site(
    options: Callable[[httpx.Request], httpx.Response] | None = None,
    trace: Callable[[httpx.Request], httpx.Response] | None = None,
) -> Handler:
    """A site that answers 404 for the fixed paths and as told for OPTIONS and TRACE."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "OPTIONS" and options is not None:
            return options(request)
        if request.method == "TRACE" and trace is not None:
            return trace(request)
        if request.method != "GET":
            return httpx.Response(405, text=NOT_FOUND)
        return httpx.Response(404, text=NOT_FOUND)

    return handler


def echo(request: httpx.Request) -> httpx.Response:
    """What Apache does with TRACE unless TraceEnable is off: the request comes back."""
    lines = [f"TRACE {request.url.raw_path.decode()} HTTP/1.1"]
    lines += [f"{name}: {value}" for name, value in request.headers.items()]
    return raw("\r\n".join(lines).encode(), 200, {"content-type": "message/http"})


def test_a_server_that_refuses_the_methods_passes(store: DomainStore) -> None:
    """nginx answers both OPTIONS and TRACE with 405."""
    observed, recorder = observe(store, method_site())
    assert observed.methods is not None
    assert [(item.path, item.sent, item.status) for item in observed.methods.options] == [
        ("/", True, 405),
        (recorder.paths[0], True, 405),
    ]
    assert (observed.methods.trace.status, observed.methods.trace.echoed) == (405, False)
    dav = checks.check_webdav(observed)
    assert dav.status is Status.PASS
    # A pass does not rule WebDAV out: nginx does not announce it.
    assert "dav_methods" in dav.summary
    assert dav.kisa_web == ["WEB-18"] and dav.kisa_web_related == ["WM"]
    methods = checks.check_http_methods(observed)
    assert methods.status is Status.PASS
    assert methods.kisa_web == ["WM"]
    assert methods.observed == {"trace": {"status": 405, "echoed": False}, "allow_writing": []}


def test_the_trace_request_carries_a_marker_and_nothing_of_the_user(store: DomainStore) -> None:
    _, recorder = observe(store, method_site())
    trace = recorder.requests[-1]
    assert trace.method == "TRACE" and trace.url.path == "/"
    assert re.fullmatch(r"[0-9a-f]{16}", trace.headers[TRACE_HEADER])
    assert "cookie" not in trace.headers and "authorization" not in trace.headers
    for request in recorder.requests[:-1]:
        assert TRACE_HEADER not in request.headers


def test_webdav_on_apache_shows_only_on_a_path_without_a_page(store: DomainStore) -> None:
    """With ``Dav On``, Apache answers OPTIONS for ``/`` like any site when ``/`` has an
    index page. The DAV header comes only for a path that has no page of its own."""

    def options(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(200, headers={"allow": APACHE_ALLOW})
        return httpx.Response(
            200,
            headers={"dav": "1,2", "ms-author-via": "DAV", "allow": APACHE_DAV_ALLOW},
        )

    observed, recorder = observe(store, method_site(options))
    assert observed.methods is not None
    root, missing = observed.methods.options
    assert (root.dav, missing.dav) == (False, True)
    finding = checks.check_webdav(observed)
    assert finding.status is Status.FAIL
    assert f"`{recorder.paths[0]}`" in finding.summary
    assert finding.remediation == "webdav"
    # The writing methods the server lists are named, but not tried.
    methods = checks.check_http_methods(observed)
    assert methods.status is Status.PASS
    assert methods.observed["allow_writing"] == [
        "PUT",
        "DELETE",
        "MKCOL",
        "COPY",
        "MOVE",
        "PROPPATCH",
        "LOCK",
    ]
    assert "PUT, DELETE, MKCOL" in methods.summary
    assert {request.method for request in recorder.requests} == {"GET", "OPTIONS", "TRACE"}


def test_no_request_carries_a_cookie_the_site_set(store: DomainStore) -> None:
    """Every request stands alone: a session cookie must not come back in a TRACE echo."""

    def handler(request: httpx.Request) -> httpx.Response:
        headers = {"set-cookie": "sid=secret-session; Path=/"}
        if request.method == "TRACE":
            return echo(request)
        if request.method == "OPTIONS":
            return httpx.Response(200, headers={**headers, "allow": APACHE_ALLOW})
        return httpx.Response(404, headers=headers, text=NOT_FOUND)

    observed, recorder = observe(store, handler)
    assert len(recorder.requests) == len(PATHS) + 1 + METHOD_REQUESTS
    assert all("cookie" not in request.headers for request in recorder.requests)
    assert "secret-session" not in json.dumps(observed.model_dump(mode="json"))


def test_only_known_method_names_are_kept_from_an_allow_header(store: DomainStore) -> None:
    assert listed_methods("GET, put ,DELETE", "OPTIONS,TRACE") == [
        "GET",
        "PUT",
        "DELETE",
        "OPTIONS",
        "TRACE",
    ]
    # The header is text from the server. Words that are not methods do not reach a report.
    assert listed_methods("VISIT-EVIL-EXAMPLE, <script>alert(1)</script>, PUT") == ["PUT"]
    assert listed_methods("PUT," * 5000) == ["PUT"]
    assert listed_methods(None, "") == []

    def options(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"allow": "GET, VISIT-EVIL-EXAMPLE, DELETE"})

    observed, _ = observe(store, method_site(options))
    finding = checks.check_http_methods(observed)
    assert finding.observed["allow_writing"] == ["DELETE"]
    assert "EVIL" not in json.dumps([finding.summary, finding.observed])
    assert "EVIL" not in json.dumps(checks.check_webdav(observed).observed)


def test_dav_among_the_values_of_ms_author_via_announces_webdav() -> None:
    assert announces_dav("1,2", None)
    assert announces_dav(None, "DAV")
    assert announces_dav("", "MS-FP/4.0, dav")
    assert not announces_dav(None, "MS-FP/4.0")
    assert not announces_dav(" ", None)


@pytest.mark.parametrize(("status", "expected"), [(302, Status.UNKNOWN), (500, Status.UNKNOWN)])
def test_an_options_answer_that_is_not_the_servers_own_is_unknown(
    store: DomainStore, status: int, expected: Status
) -> None:
    def options(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, headers={"location": "/app/"} if status == 302 else {})

    observed, _ = observe(store, method_site(options))
    assert checks.check_webdav(observed).status is expected


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        # A redirect or a server error does not show what the server does with TRACE. On
        # Apache, "TRACE /" answered 302 for a redirected first page while TRACE was on.
        (301, Status.UNKNOWN),
        (302, Status.UNKNOWN),
        (500, Status.UNKNOWN),
        (503, Status.UNKNOWN),
        # These are the server's own answer: the method is refused or not implemented.
        (400, Status.PASS),
        (403, Status.PASS),
        (404, Status.PASS),
        (405, Status.PASS),
        (501, Status.PASS),
    ],
)
def test_the_trace_verdict_follows_the_status(
    store: DomainStore, status: int, expected: Status
) -> None:
    def trace(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, headers={"location": "/app/"} if status < 400 else {})

    observed, _ = observe(store, method_site(trace=trace))
    finding = checks.check_http_methods(observed)
    assert finding.status is expected
    assert str(status) in finding.summary


def test_the_ms_author_via_header_alone_announces_webdav(store: DomainStore) -> None:
    def options(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"ms-author-via": "DAV", "public": "OPTIONS, PROPFIND"})

    observed, _ = observe(store, method_site(options))
    assert checks.check_webdav(observed).status is Status.FAIL


def test_a_trace_request_that_comes_back_fails(store: DomainStore) -> None:
    def options(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"allow": APACHE_ALLOW})

    observed, _ = observe(store, method_site(options, echo))
    assert observed.methods is not None and observed.methods.trace.echoed
    finding = checks.check_http_methods(observed)
    assert finding.status is Status.FAIL
    assert finding.observed == {"trace": {"status": 200, "echoed": True}, "allow_writing": []}
    assert finding.remediation == "http_methods"
    # TRACE in an Allow header is not WebDAV.
    assert checks.check_webdav(observed).status is Status.PASS


def test_an_echo_is_known_by_the_marker_when_the_content_type_is_missing(
    store: DomainStore,
) -> None:
    def trace(request: httpx.Request) -> httpx.Response:
        return raw(f"x-webposture-trace: {request.headers[TRACE_HEADER]}".encode(), 200)

    observed, _ = observe(store, method_site(trace=trace))
    assert checks.check_http_methods(observed).status is Status.FAIL


def test_a_server_that_answers_trace_with_its_page_passes(store: DomainStore) -> None:
    """Caddy's file server answers any method with the page. That is not an echo."""

    def page(request: httpx.Request) -> httpx.Response:
        return html("<html><head><title>Home</title></head><body>Welcome</body></html>")

    observed, _ = observe(store, method_site(page, page))
    assert observed.methods is not None
    assert (observed.methods.trace.status, observed.methods.trace.echoed) == (200, False)
    assert checks.check_http_methods(observed).status is Status.PASS
    assert checks.check_webdav(observed).status is Status.PASS


def test_a_trace_answer_that_cannot_be_read_is_unknown(store: DomainStore) -> None:
    def trace(request: httpx.Request) -> httpx.Response:
        return raw(b"\x00\x01", 200, {"content-encoding": "br"})

    observed, _ = observe(store, method_site(trace=trace))
    assert checks.check_http_methods(observed).status is Status.UNKNOWN


def test_unanswered_method_requests_are_unknown(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method != "GET":
            raise httpx.ReadTimeout("slow", request=request)
        return httpx.Response(404, text=NOT_FOUND)

    observed, _ = observe(store, handler)
    results = verdicts(observed)
    assert results == {**ALL_PASS, "EXP-07": Status.UNKNOWN, "EXP-08": Status.UNKNOWN}


def test_one_unanswered_options_request_is_unknown_unless_the_other_shows_webdav(
    store: DomainStore,
) -> None:
    def quiet_root(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            raise httpx.ReadTimeout("slow", request=request)
        return httpx.Response(405)

    observed, _ = observe(store, method_site(quiet_root))
    assert checks.check_webdav(observed).status is Status.UNKNOWN

    def quiet_root_dav_elsewhere(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            raise httpx.ReadTimeout("slow", request=request)
        return httpx.Response(200, headers={"dav": "1,2"})

    observed, _ = observe(store, method_site(quiet_root_dav_elsewhere))
    assert checks.check_webdav(observed).status is Status.FAIL


def test_a_429_to_a_method_request_is_unknown(store: DomainStore) -> None:
    def busy(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429)

    observed, recorder = observe(store, method_site(busy))
    # The probe stops at the first 429, so the second OPTIONS and the TRACE are not sent.
    assert [request.method for request in recorder.requests[-2:]] == ["GET", "OPTIONS"]
    assert checks.check_webdav(observed).status is Status.UNKNOWN
    assert checks.check_http_methods(observed).status is Status.UNKNOWN
    assert verdicts(observed)["EXP-01"] is Status.PASS


def test_the_request_limit_leaves_the_method_checks_unknown(
    store: DomainStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(probe_module, "MAX_REQUESTS", len(PATHS) + 2)
    observed, recorder = observe(store, site())
    assert len(recorder.requests) == len(PATHS) + 2
    assert recorder.requests[-1].method == "OPTIONS"
    assert verdicts(observed) == {**ALL_PASS, "EXP-07": Status.UNKNOWN, "EXP-08": Status.UNKNOWN}


def test_the_new_summaries_are_written_in_english_too(store: DomainStore, english: None) -> None:
    def options(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"dav": "1,2", "allow": APACHE_DAV_ALLOW})

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "OPTIONS":
            return options(request)
        if request.method == "TRACE":
            return echo(request)
        return html(NGINX_404, 404)

    observed, _ = observe(store, handler)
    findings = {finding.id: finding for finding in evaluate_exposure(observed)}
    assert "default error page" in findings["EXP-05"].summary
    assert "version of the server software" in findings["EXP-06"].summary
    assert "WebDAV is enabled" in findings["EXP-07"].summary
    assert "sends a TRACE request back" in findings["EXP-08"].summary
    for check_id in ("EXP-05", "EXP-06", "EXP-07", "EXP-08"):
        assert findings[check_id].status is Status.FAIL
        assert not re.search(r"[가-힣]", findings[check_id].summary + findings[check_id].title)


# --- stopping early ---------------------------------------------------------------------


def test_the_probe_stops_at_429(store: DomainStore) -> None:
    observed, recorder = observe(store, site({"/js/": httpx.Response(429)}))

    assert recorder.paths[-1] == "/js/"
    assert len(recorder.requests) == 4
    assert observed.stopped is not None and "429" in observed.stopped
    assert [item.sent for item in observed.paths[:4]] == [True, True, True, False]
    results = verdicts(observed)
    # The error page was read before the server asked to slow down, so its two checks keep
    # their verdicts. Everything that needed a later request is unknown.
    assert results == {
        **{check_id: Status.UNKNOWN for check_id in EXPOSURE_CHECKS},
        **dict.fromkeys(ERROR_PAGE_CHECKS, Status.PASS),
    }
    assert "429" in checks.check_webdav(observed).summary
    assert "429" in checks.check_http_methods(observed).summary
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
    assert all(
        status is not Status.PASS
        for check_id, status in verdicts(observed).items()
        if check_id not in ERROR_PAGE_CHECKS
    )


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
    for check_id in ("EXP-01", "EXP-02", "EXP-03", "EXP-04"):
        assert findings[check_id].status is Status.FAIL
    for finding in findings.values():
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
        *EXPOSURE_CHECKS,
        *ACTIVE_CHECKS,
    ]
    assert all(
        ("--exposure" if item.id not in ACTIVE_CHECKS else "--active") in item.reason
        for item in report.skipped
    )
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
    assert [finding.id for finding in report.findings] == [
        check_id for check_id in load_checks() if check_id not in ACTIVE_CHECKS
    ]
    assert [item.id for item in report.skipped] == list(ACTIVE_CHECKS)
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
    assert "EXP-01부터 EXP-04는 첫 페이지 밖의 정해진 경로만 확인합니다" in markdown
    assert "OPTIONS 요청 2개와 TRACE 요청 1개" in markdown
    # The exposure checks ran, so only the active checks are listed as not run.
    not_run = markdown.split("### 미점검 항목")[1]
    assert "| EXP-0" not in not_run
    assert "| SI |" in not_run and "| CI |" in not_run
    page = render_html(report)
    assert "양자내성, DNS, 노출" in page
    assert "디렉터리 인덱싱" in page
    assert "관리자 페이지 노출" in page


def test_the_html_report_says_which_guide_items_the_option_would_add(store: DomainStore) -> None:
    without, _ = scan(store, site(), exposure=False)
    page = render_html(without)
    assert (
        "WEB-04, WEB-07, WEB-18, WEB-22, DI, EP, AE, WM 항목은 노출 점검을 요청하여 실행하면"
        in page
    )
    assert "CI, SI, SF, FD 항목은 능동 점검을 요청하여 실행하면" in page
    assert "미점검 14개" in page
    with_checks, _ = scan(store, site(), exposure=True)
    # The exposure note is gone; the active note stays, since the active checks still did not run.
    assert "노출 점검을 요청하여 실행하면" not in render_html(with_checks)
    assert "능동 점검을 요청하여 실행하면" in render_html(with_checks)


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
    assert [item.id for item in report.skipped] == ["DNS-04", *EXPOSURE_CHECKS, *ACTIVE_CHECKS]


def test_the_reports_name_only_the_requests_that_were_sent(store: DomainStore) -> None:
    full, _ = scan(store, site(), exposure=True)
    markdown, page = render_markdown(full), render_html(full)
    assert "OPTIONS 요청 2개와 TRACE 요청 1개만 전송했습니다" in markdown
    assert "OPTIONS 2회와 TRACE 1회를 포함" in page
    assert "EXP-07과 EXP-08은 OPTIONS 요청" in markdown and "EXP-07과 EXP-08은 OPTIONS 요청" in page

    # The server asks the scan to slow down at the first path: nothing but GET went out.
    stopped, _ = scan(store, site({"/images/": httpx.Response(429)}), exposure=True)
    assert not {record.method for record in stopped.requests} & {"OPTIONS", "TRACE"}
    markdown, page = render_markdown(stopped), render_html(stopped)
    for text in (markdown, page):
        assert "OPTIONS 요청 2개와 TRACE" not in text and "TRACE 1회" not in text
        assert "OPTIONS 요청을 보내지 못해" in text and "TRACE 요청을 보내지 못해" in text
        assert "HTTP는 읽기 전용 GET 요청만 전송했습니다" in text


def test_a_result_of_0_4_0_is_not_described_with_the_newer_checks(store: DomainStore) -> None:
    """A stored result with EXP-01 to EXP-04 only, rendered again by this version."""
    report, _ = scan(store, site(), exposure=True)
    old = report.model_copy(
        update={
            "findings": [
                f for f in report.findings if f.id not in ("TLS-09", *list(EXPOSURE_CHECKS)[4:])
            ],
            "requests": [r for r in report.requests if r.method not in ("OPTIONS", "TRACE")],
        }
    )
    markdown, page = render_markdown(old), render_html(old)
    for text in (markdown, page):
        assert "노출 점검(EXP-01부터 EXP-04)을 제외한" in text
        assert "EXP-05와 EXP-06은" not in text and "EXP-07과 EXP-08은" not in text
        assert "TRACE" not in text.split("이 점검이 다루지 않는")[0]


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
    assert [item["id"] for item in result["skipped"]] == [  # type: ignore[union-attr]
        "DNS-04",
        *EXPOSURE_CHECKS,
        *ACTIVE_CHECKS,
    ]
    assert [entry["exposure"] for entry in scan_log()] == [False]


def test_the_scan_command_runs_the_exposure_checks_with_the_option(
    store: DomainStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, recorder = run_command(store, monkeypatch, "--exposure")

    assert "/.env" in recorder.paths
    assert [item["id"] for item in result["skipped"]] == list(ACTIVE_CHECKS)  # type: ignore[union-attr]
    statuses = {item["id"]: item["status"] for item in result["findings"]}  # type: ignore[union-attr]
    assert statuses["EXP-02"] == "fail" and statuses["EXP-01"] == "pass"
    assert "hunter2" not in json.dumps(result)
    assert [entry["exposure"] for entry in scan_log()] == [True]

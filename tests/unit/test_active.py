"""The active probe and checks SI, XS, FD, SF, CI, driven by an in-memory transport.

Every request is answered by a MockTransport, so nothing leaves the test. The probe only
ever puts a benign marker into an input the home page exposes; these tests check that a
sign of unsafe handling becomes a finding, that a clean answer passes, that the probe never
keeps a reflected value, and that it stays within its limits.
"""

from __future__ import annotations

import re
from collections.abc import Callable

import httpx
from conftest import (
    PUBLIC_ADDRESS,
    StaticProbe,
    good_cert,
    good_dns,
    good_hello,
    verified_target,
)

from webposture.checks import active as checks
from webposture.models import Status
from webposture.ownership.store import DomainStore
from webposture.probes import run_probe
from webposture.probes.active import (
    MAX_PAGES,
    ActiveObservation,
    ActiveProbe,
    count_post_forms,
    find_inputs,
    page_links,
    shows_livewire,
)
from webposture.probes.limits import RequestBudget
from webposture.report.html import render_html
from webposture.report.render import render_json, render_markdown
from webposture.scan import ProbeSet, run_scan

HOME = (
    b"<html><body>"
    b'<a href="/search?q=hello">search</a>'
    b'<form action="/"><input name="file"><input name="url"></form>'
    b"</body></html>"
)


Handler = Callable[[httpx.Request], httpx.Response]


def _param(request: httpx.Request, name: str) -> str | None:
    values = httpx.QueryParams(request.url.query.decode("ascii"))
    return values.get(name)


def active_probe(handler: Handler) -> ActiveProbe:
    return ActiveProbe(
        budget=RequestBudget(sleep=lambda _s: None),
        transport=httpx.MockTransport(handler),
    )


def observe(store: DomainStore, handler: Handler) -> ActiveObservation:
    observation = run_probe(active_probe(handler), verified_target(store))
    return ActiveObservation.from_observation(observation)


def home_only(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/" and not request.url.query:
        return httpx.Response(200, content=HOME)
    return httpx.Response(200, content=b"<html><body>ok</body></html>")


# --- finding the inputs ------------------------------------------------------------------


def test_page_links_are_same_host_pages_only() -> None:
    body = (
        b'<a href="/catalog">c</a>'
        b'<a href="/style.css">css</a>'  # a static file, not a page
        b'<a href="https://evil.test/x">off-host</a>'
        b'<a href="/app.js?v=2">js</a>'  # a static file even with a query
        b'<a href="/catalog">again</a>'  # a duplicate
        b'<a href="/about">a</a>'
    )
    assert page_links("example.com", body) == ["/catalog", "/about"]


def test_find_inputs_reads_only_the_verified_host() -> None:
    body = (
        b'<a href="/a?x=1">a</a>'
        b'<a href="https://evil.test/b?y=2">b</a>'  # another host: left out
        b'<a href="https://example.com/c?z=3">c</a>'
        b'<form action="/post"><input name="q"></form>'
        b'<a href="/d">no query</a>'
    )
    points = find_inputs("example.com", body)
    pairs = {(p.path, p.parameter) for p in points}
    assert ("/a", "x") in pairs
    assert ("/c", "z") in pairs
    assert ("/", "q") in pairs
    assert all(p.path != "/b" for p in points)  # the off-host link is gone


def test_find_inputs_never_leaves_the_host_through_a_crafted_link() -> None:
    """A link in the page is page content: it must never redirect a request off the host.

    Besides an off-host absolute link, three shapes could corrupt the request authority if
    the raw link path were trusted: a protocol-relative "//other/", a userinfo
    "user@other/" with no scheme, and a path with no leading slash. Each must either be
    dropped or resolved to a path that stays on the verified host.
    """
    body = (
        b'<a href="//evil.example/p?a=1">protocol-relative</a>'
        b'<a href="@evil.example/p?b=2">userinfo, no scheme</a>'
        b'<a href="https://evil.example/p?c=3">absolute off-host</a>'
        b'<a href="https://example.com:8443/p?d=4">off-port</a>'
        b'<a href="relative?e=5">no leading slash</a>'
    )
    points = find_inputs("example.com", body)
    # Every surviving path is host-local (starts with "/"), so building "scheme://host" + path
    # cannot graft on another authority. A "user@other/" with no scheme resolves to a path on
    # the verified host, which is harmless; a link that truly names another host or port is
    # dropped.
    assert all(point.path.startswith("/") for point in points)
    params = {point.parameter for point in points}
    assert "a" not in params  # //evil.example/ (protocol-relative) is another host
    assert "c" not in params  # https://evil.example/ is another host
    assert "d" not in params  # example.com:8443 is another port
    assert "e" in params  # a relative link with no leading slash stays on the host


def test_every_active_request_stays_on_the_verified_host(store: DomainStore) -> None:
    """Even with hostile links on the home page, every request goes to the verified host."""
    hostile = (
        b"<html><body>"
        b'<a href="@evil.example/x?q=1">a</a>'
        b'<a href="//evil.example/y?r=2">b</a>'
        b'<a href="https://evil.example/z?s=3">c</a>'
        b'<a href="/ok?t=4">d</a>'
        b"</body></html>"
    )
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=hostile)
        return httpx.Response(200, content=b"<html><body>ok</body></html>")

    run_probe(active_probe(handler), verified_target(store))
    assert seen, "the probe made at least the home request"
    for request in seen:
        # The connection host is always the verified address, never a host from a page link.
        assert request.url.host == PUBLIC_ADDRESS, request.url
        assert request.url.host != "evil.example"
        assert request.headers["host"] == "example.com"
        # "evil.example" may appear only as a harmless path segment, never as the authority.
        assert "evil.example" not in (request.url.netloc.decode("ascii"))


def test_no_inputs_is_not_a_pass(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"<html><body>no inputs here</body></html>")

    observed = observe(store, handler)
    assert observed.ran is True
    assert observed.parameters_found == 0
    for finding in (
        checks.check_sql_injection(observed),
        checks.check_cross_site_scripting(observed),
        checks.check_file_download(observed),
    ):
        assert finding.status is Status.UNKNOWN


# --- the signs ---------------------------------------------------------------------------


def test_a_database_error_is_a_sql_injection_indicator(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=HOME)
        if _param(request, "q") == "'":
            return httpx.Response(
                200, content=b"Warning: mysqli: You have an error in your SQL syntax near"
            )
        return httpx.Response(200, content=b"ok")

    observed = observe(store, handler)
    finding = checks.check_sql_injection(observed)
    assert finding.status is Status.FAIL
    assert "q" in finding.summary
    # A clean site passes.
    assert checks.check_sql_injection(observe(store, home_only)).status is Status.PASS


def test_reflected_input_is_a_cross_site_scripting_indicator(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=HOME)
        echoed = _param(request, "q") or _param(request, "file") or _param(request, "url") or ""
        return httpx.Response(200, content=f"<p>you searched {echoed}</p>".encode())

    observed = observe(store, handler)
    assert checks.check_cross_site_scripting(observed).status is Status.FAIL

    # Encoded output passes: the brackets do not come back intact.
    def encoded(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=HOME)
        value = _param(request, "q") or _param(request, "file") or _param(request, "url") or ""
        safe = value.replace("<", "&lt;").replace(">", "&gt;")
        return httpx.Response(200, content=f"<p>{safe}</p>".encode())

    assert checks.check_cross_site_scripting(observe(store, encoded)).status is Status.PASS


def test_a_file_outside_the_root_is_a_file_download_indicator(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=HOME)
        if "etc/passwd" in (_param(request, "file") or ""):
            return httpx.Response(200, content=b"root:x:0:0:root:/root:/bin/bash\n")
        return httpx.Response(200, content=b"ok")

    assert checks.check_file_download(observe(store, handler)).status is Status.FAIL
    assert checks.check_file_download(observe(store, home_only)).status is Status.PASS


def test_a_url_shaped_parameter_is_a_review_lead_not_a_fail(store: DomainStore) -> None:
    # The probe cannot confirm SSRF without reaching other hosts, so a url-shaped
    # parameter is reported as "could not check", with a note to confirm by hand.
    finding = checks.check_server_side_request(observe(store, home_only))
    assert finding.status is Status.UNKNOWN
    assert "url" in finding.summary.lower()


def test_an_evaluated_expression_is_a_code_injection_indicator(store: DomainStore) -> None:
    pattern = re.compile(r"(wp[0-9a-f]+)\$\{73\*79\}")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=HOME)
        value = _param(request, "q") or _param(request, "file") or _param(request, "url") or ""
        evaluated = pattern.sub(r"\g<1>5767", value)  # the server computes 73*79
        return httpx.Response(200, content=f"<p>{evaluated}</p>".encode())

    assert checks.check_code_injection(observe(store, handler)).status is Status.FAIL
    assert checks.check_code_injection(observe(store, home_only)).status is Status.PASS


def test_the_ssrf_marker_only_ever_names_a_reserved_host(store: DomainStore) -> None:
    """The SF probe must never make the server reach a real or internal address.

    Its only outbound hint is a reserved ``.example`` host placed in a parameter value, and
    the request itself still goes to the verified host. No value it sends names a real or a
    private address.
    """
    home = b'<html><body><a href="/fetch?url=http://start">u</a></body></html>'
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=home)
        return httpx.Response(200, content=b"<html><body>ok</body></html>")

    run_probe(active_probe(handler), verified_target(store))
    # The url parameter receives every check's marker (a quote, an inert tag, a traversal, an
    # expression and the SSRF canary), so gather all the values sent to it.
    sent = [_param(request, "url") for request in seen if _param(request, "url") is not None]
    assert "https://ssrf-canary.example/" in sent  # the SF marker was exercised
    for value in sent:
        # No value names a real or private address; any url-shaped value is the reserved host.
        assert "127.0.0.1" not in value and "localhost" not in value
        assert "169.254" not in value and "192.168" not in value
        assert "http://10." not in value and "@" not in value
        if "://" in value:
            host = value.split("://", 1)[1].split("/", 1)[0]
            assert host.endswith(".example"), value


def test_no_request_carries_a_cookie_or_authorization(store: DomainStore) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=HOME)
        return httpx.Response(200, content=b"<html><body>ok</body></html>")

    run_probe(active_probe(handler), verified_target(store))
    assert seen
    for request in seen:
        assert "cookie" not in request.headers
        assert "authorization" not in request.headers
        assert request.method == "GET"


# --- safety of the probe itself ----------------------------------------------------------


def test_the_probe_sends_only_get_and_never_a_body(store: DomainStore) -> None:
    seen: list[tuple[str, bytes]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.content))
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=HOME)
        return httpx.Response(200, content=b"ok")

    observe(store, handler)
    assert seen and all(method == "GET" and body == b"" for method, body in seen)


def test_a_reflected_secret_is_not_stored(store: DomainStore) -> None:
    # Even when the page reflects the value, the probe keeps only the sign, never the bytes.
    secret = "s3cr3t-reflected-value"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=HOME)
        value = _param(request, "q") or _param(request, "file") or _param(request, "url") or ""
        return httpx.Response(200, content=f"{secret} {value}".encode())

    observation = run_probe(active_probe(handler), verified_target(store))
    assert secret not in str(observation.data)


def test_the_probe_stops_when_the_server_answers_429(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=HOME)
        return httpx.Response(429, content=b"slow down")

    observed = observe(store, handler)
    assert observed.stopped_early is True
    # Nothing is reported as a pass once the server started refusing.
    for finding in (
        checks.check_sql_injection(observed),
        checks.check_cross_site_scripting(observed),
    ):
        assert finding.status is not Status.PASS


def test_a_stop_after_a_clean_parameter_is_not_a_pass(store: DomainStore) -> None:
    """A budget or 429 stop during testing must not pass items whose later inputs were
    never reached. The home page exposes two inputs and links to no page (no crawl); the
    first parameter is tested clean, then the server refuses, and the result is "could not
    check", not a pass."""
    home = b'<html><body><form><input name="a"><input name="b"></form></body></html>'
    state = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=home)
        state["n"] += 1
        if state["n"] <= 5:  # the five probes of the first parameter answer cleanly
            return httpx.Response(200, content=b"<p>ok</p>")
        return httpx.Response(429, content=b"slow down")  # then the server refuses

    observed = observe(store, handler)
    assert observed.stopped_early is True
    assert observed.pages_read == 0  # the home page links to no page, so nothing was crawled
    assert checks.check_sql_injection(observed).status is Status.UNKNOWN
    assert checks.check_cross_site_scripting(observed).status is Status.UNKNOWN
    assert checks.check_file_download(observed).status is Status.UNKNOWN


# --- the whole scan ----------------------------------------------------------------------


def _probe_set(handler: Handler) -> ProbeSet:
    budget = RequestBudget(sleep=lambda _s: None)
    from webposture.probes.http import HttpProbe

    return ProbeSet(
        http=HttpProbe(budget=budget, transport=httpx.MockTransport(handler)),
        tls_hello=StaticProbe("tls_hello", good_hello()),
        tls_cert=StaticProbe("tls_cert", good_cert()),
        dns=StaticProbe("dns", good_dns()),
        active=active_probe(handler),
    )


def test_without_active_the_five_items_are_listed_as_not_run(store: DomainStore) -> None:
    report = (
        run_scan(_probe_set(home_only), probes=None)
        if False
        else run_scan(verified_target(store), probes=_probe_set(home_only))
    )
    ids = {finding.id for finding in report.findings}
    skipped = {item.id for item in report.skipped}
    assert {"SI", "XS", "FD", "SF", "CI"} <= skipped
    assert not {"SI", "XS", "FD", "SF", "CI"} & ids


def test_with_active_the_five_items_are_judged(store: DomainStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=HOME)
        if _param(request, "q") == "'":
            return httpx.Response(200, content=b"ORA-00933: SQL command not properly ended")
        return httpx.Response(200, content=b"<p>ok</p>")

    report = run_scan(verified_target(store), probes=_probe_set(handler), active_checks=True)
    by_id = {finding.id: finding for finding in report.findings}
    assert by_id["SI"].status is Status.FAIL
    assert by_id["XS"].status is Status.PASS
    # The reports never carry the markers or a reflected value.
    for text in (render_json(report), render_markdown(report), render_html(report)):
        assert "etc/passwd" not in text
        assert "ORA-00933" not in text


# --- reaching inputs on inner pages ------------------------------------------------------


def test_an_input_on_a_linked_page_is_found_and_tested(store: DomainStore) -> None:
    """The home page links to an inner page whose own link exposes a parameter; the probe
    reads that page, finds the parameter and tests it."""
    home = b'<html><body><a href="/catalog">catalog</a></body></html>'
    catalog = b'<html><body><a href="/catalog?pid=1">an item</a></body></html>'

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=home)
        if request.url.path == "/catalog" and not request.url.query:
            return httpx.Response(200, content=catalog)
        value = _param(request, "pid") or ""
        body = "you have an error in your sql syntax" if "'" in value else "ok"
        return httpx.Response(200, content=f"<p>{body}</p>".encode())

    observed = observe(store, handler)
    assert observed.pages_read == 1
    assert observed.parameters_found == 1
    finding = checks.check_sql_injection(observed)
    assert finding.status is Status.FAIL
    assert "pid" in finding.summary or any(
        h.parameter == "pid" for h in observed.sql_injection.hits
    )


def test_the_crawl_never_leaves_the_verified_host(store: DomainStore) -> None:
    home = (
        b"<html><body>"
        b'<a href="https://evil.example/p?x=1">off</a>'
        b'<a href="//evil.example/q?y=2">proto</a>'
        b'<a href="/inner">inner</a>'
        b"</body></html>"
    )
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=home)
        return httpx.Response(200, content=b"<html><body>ok</body></html>")

    run_probe(active_probe(handler), verified_target(store))
    for request in seen:
        assert request.url.host == PUBLIC_ADDRESS, request.url
        assert request.headers["host"] == "example.com"
        assert request.url.netloc.decode("ascii") == PUBLIC_ADDRESS
    assert any(r.url.path == "/inner" for r in seen)  # the one same-host page was read


def test_static_files_are_not_crawled(store: DomainStore) -> None:
    home = (
        b"<html><body>"
        b'<a href="/style.css">css</a><a href="/app.js">js</a><a href="/page">p</a>'
        b"</body></html>"
    )
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=home)
        return httpx.Response(200, content=b"<html><body>ok</body></html>")

    run_probe(active_probe(handler), verified_target(store))
    assert "/page" in seen
    assert "/style.css" not in seen and "/app.js" not in seen


def test_no_pages_are_read_when_the_home_page_already_fills_up(store: DomainStore) -> None:
    fields = b"".join(f'<input name="f{i}">'.encode() for i in range(MAX_PAGES + 20))
    home = b'<html><body><a href="/more">more</a><form>' + fields + b"</form></body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=home)
        return httpx.Response(200, content=b"<html><body>ok</body></html>")

    observed = observe(store, handler)
    assert observed.pages_read == 0  # the home page already gave MAX_PARAMETERS inputs


def test_the_crawl_is_bounded(store: DomainStore) -> None:
    links = b"".join(f'<a href="/p{i}">{i}</a>'.encode() for i in range(MAX_PAGES + 10))
    home = b"<html><body>" + links + b"</body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=home)
        return httpx.Response(200, content=b"<html><body>no inputs here</body></html>")

    observed = observe(store, handler)
    assert observed.pages_read == MAX_PAGES


# --- input that is seen but not tested ---------------------------------------------------


def test_only_forms_submitted_by_post_are_counted() -> None:
    body = (
        b'<form method="post" action="/search"><input name="q"></form>'
        b"<form action='/login' METHOD='POST'><input name=\"id\"></form>"
        b"<form method=post><input name=a></form>"
        b'<form method="get" action="/find"><input name="q"></form>'  # GET: not counted
        b'<form action="/find"><input name="q"></form>'  # no method means GET
        b'<form data-method="post" action="/x"></form>'  # another attribute, not the method
        b'<a href="/x?method=post">a link, not a form</a>'
    )
    assert count_post_forms(body) == 3


def test_livewire_is_recognised_by_the_attributes_of_its_components() -> None:
    assert shows_livewire(b'<div wire:snapshot="{}" wire:effects="{}" wire:id="abc"></div>')
    assert shows_livewire(b'<div wire:id="abc">old markup</div>')
    assert not shows_livewire(b"<p>This page explains what Livewire is.</p>")
    assert not shows_livewire(b'<script src="/livewire/livewire.js"></script>')


def test_a_post_form_is_reported_as_seen_and_not_tested(store: DomainStore) -> None:
    """The probe sends GET only, so a clean result must not be read as covering a form that
    is submitted by POST. The form is counted from the page already read and the summary of
    every item says so; the verdict is what it would be without the form, and no request is
    sent for it."""
    home = (
        b"<html><body>"
        b'<a href="/search?q=hello">search</a>'
        b'<form method="post" action="/lookup"><input name="phone"></form>'
        b"</body></html>"
    )
    methods: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        methods.append(request.method)
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=home)
        return httpx.Response(200, content=b"<html><body>ok</body></html>")

    observed = observe(store, handler)
    assert observed.post_forms_seen == 1
    assert set(methods) == {"GET"}  # the form was never submitted
    for check in (
        checks.check_sql_injection,
        checks.check_cross_site_scripting,
        checks.check_file_download,
        checks.check_code_injection,
        checks.check_server_side_request,
    ):
        finding = check(observed)
        assert finding.status is Status.PASS
        assert "POST" in finding.summary


def test_a_page_with_only_a_post_form_says_so_in_could_not_check(store: DomainStore) -> None:
    """A page whose only input is a POST form field gives the probe a name to try with GET,
    which is not what the form does. A page with no input at all stays "could not check",
    and the note about the POST form is added to that verdict too."""
    home = b'<html><body><form method="post" action="/lookup"></form></body></html>'

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=home)

    observed = observe(store, handler)
    finding = checks.check_sql_injection(observed)
    assert observed.parameters_found == 0
    assert finding.status is Status.UNKNOWN
    assert "POST" in finding.summary


def test_without_a_post_form_the_summaries_are_unchanged(store: DomainStore) -> None:
    observed = observe(store, home_only)
    assert observed.post_forms_seen == 0
    assert observed.livewire_seen is False
    assert "POST" not in checks.check_sql_injection(observed).summary
    assert "Livewire" not in checks.check_code_injection(observed).summary


def test_post_forms_on_a_linked_page_are_counted(store: DomainStore) -> None:
    home = b'<html><body><a href="/board">board</a></body></html>'
    board = (
        b'<html><body><a href="/board?page=2">next</a>'
        b'<form method="post" action="/board/search"><input name="keyword"></form>'
        b"</body></html>"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=home)
        if request.url.path == "/board" and not request.url.query:
            return httpx.Response(200, content=board)
        return httpx.Response(200, content=b"<html><body>ok</body></html>")

    observed = observe(store, handler)
    assert observed.pages_read == 1
    assert observed.post_forms_seen == 1


def test_livewire_on_a_page_is_noted_on_code_injection_only(store: DomainStore) -> None:
    """Livewire components send their own update requests by POST, which the probe does not
    send. Seeing one adds a sentence to the code injection item that says to check the
    installed version; it changes no verdict and is not added to the other items."""
    home = (
        b"<html><body>"
        b'<a href="/posts?page=2">next</a>'
        b'<div wire:snapshot="{}" wire:effects="{}" wire:id="k3"></div>'
        b"</body></html>"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/" and not request.url.query:
            return httpx.Response(200, content=home)
        return httpx.Response(200, content=b"<html><body>ok</body></html>")

    observed = observe(store, handler)
    assert observed.livewire_seen is True
    code = checks.check_code_injection(observed)
    assert code.status is Status.PASS
    assert "Livewire" in code.summary
    assert "Livewire" not in checks.check_sql_injection(observed).summary
    assert "Livewire" not in checks.check_cross_site_scripting(observed).summary

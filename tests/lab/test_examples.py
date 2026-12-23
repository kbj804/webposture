"""The configuration examples in ``remediation.yaml``, tried on real web servers.

Two kinds of test, both skipped when the server is not installed:

* every example is put into a minimal configuration and given to the server's own
  configuration check (``nginx -t``, ``apache2 -t``, ``caddy adapt``);
* the examples are applied together to a server on loopback, and a whole webposture scan
  must then judge the checks they are meant to fix as passing;
* a site with a directory listing, a ``.git`` directory, a ``.env`` file and a login page is
  served by each server, and the exposure checks must fail on it and pass once the examples
  are applied.

Run by hand: see README.md. Nothing here leaves the machine.
"""

from __future__ import annotations

import re
import shutil
import socket
import subprocess
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import unit_helpers
from tls_servers import Authority

import webposture.probes.exposure
import webposture.probes.http
from webposture.models import Status
from webposture.ownership.store import DomainStore
from webposture.probes.exposure import ExposureProbe
from webposture.probes.http import HttpProbe
from webposture.probes.limits import RequestBudget
from webposture.probes.tls_cert import TlsCertProbe
from webposture.probes.tls_hello import TlsHelloProbe
from webposture.report.remediation import load_remediations
from webposture.scan import ProbeSet, run_scan

APACHE = shutil.which("apache2") or shutil.which("httpd")
APACHE_MODULES = next(
    (
        path
        for path in (Path("/usr/lib/apache2/modules"), Path("/usr/lib64/httpd/modules"))
        if path.is_dir()
    ),
    None,
)
HYBRID = re.compile(r"X25519MLKEM768[:/ ]*", re.IGNORECASE)

# Examples that only make sense as a whole block of their own, not inside a site.
OWN_BLOCK = {"https_redirect"}
# Examples the test configurations already consist of: a certificate and TLS on port 443.
IN_THE_TEST_CONFIGURATION = {"cert_validity", "tls_enable"}
# Checks the examples are meant to turn green, when applied together.
FIXED_BY_EXAMPLES = (
    "TLS-09",
    "TLS-01",
    "TLS-02",
    "TLS-03",
    "TLS-04",
    "TLS-05",
    "TLS-07",
    "HDR-01",
    "HDR-02",
    "HDR-03",
    "HDR-04",
    "HDR-05",
    "HDR-07",
    "HDR-08",
)
EXPOSURE = ("EXP-01", "EXP-02", "EXP-03", "EXP-04", "EXP-05", "EXP-06", "EXP-07", "EXP-08")


def examples(server: str) -> dict[str, str]:
    found = {}
    for key, remediation in load_remediations().items():
        for example in remediation.examples():
            if example.server == server:
                found[key] = example.code
    return found


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def can_bind(port: int) -> bool:
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def wait_for(port: int, process: subprocess.Popen[bytes], log: Path) -> None:
    for _ in range(100):
        if process.poll() is not None:
            break
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    detail = log.read_text(errors="replace") if log.exists() else ""
    raise AssertionError(f"server did not start on port {port}: {detail}")


def with_paths(code: str, certificate: tuple[Path, Path]) -> str:
    cert, key = certificate
    return code.replace("/etc/ssl/example.com/fullchain.pem", str(cert)).replace(
        "/etc/ssl/example.com/privkey.pem", str(key)
    )


def enforce_csp(code: str) -> str:
    """Use step 2 of the CSP example (enforce) instead of step 1 (report only)."""
    lines = [line for line in code.splitlines() if "Report-Only" not in line]
    return "\n".join(re.sub(r"^# (?=add_header|Header|header)", "", line) for line in lines)


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Authority, tuple[Path, Path]]:
    authority = Authority.create()
    directory = tmp_path_factory.mktemp("cert")
    directory.chmod(0o755)
    cert, key = authority.issue(directory, days_after=60)
    for path in (cert, key):
        path.chmod(0o644)
    return authority, (cert, key)


def scan_local(
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    authority: Authority,
    routes: dict[int, int],
    *,
    exposure: bool = False,
) -> dict[str, Status]:
    real_create_connection = socket.create_connection

    def routed(address: tuple[str, int], *args: Any, **kwargs: Any) -> socket.socket:
        host, port = address
        assert host == unit_helpers.PUBLIC_ADDRESS
        return real_create_connection(("127.0.0.1", routes[port]), *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", routed)
    monkeypatch.setattr(webposture.probes.http, "trusted_context", authority.client_context)
    monkeypatch.setattr(webposture.probes.exposure, "trusted_context", authority.client_context)
    budget = RequestBudget(min_interval=0)
    probes = ProbeSet(
        http=HttpProbe(budget=budget),
        tls_hello=TlsHelloProbe(budget=budget),
        tls_cert=TlsCertProbe(budget=budget, context_factory=authority.client_context),
        exposure=ExposureProbe(budget=budget),
    )
    report = run_scan(unit_helpers.verified_target(store), probes=probes, exposure_checks=exposure)
    for finding in report.findings:
        print(f"{finding.id} {finding.status.value}: {finding.summary}")
    return {finding.id: finding.status for finding in report.findings}


def assert_fixed(status: dict[str, Status]) -> None:
    not_fixed = {key: status[key].value for key in FIXED_BY_EXAMPLES if status[key] != Status.PASS}
    assert not not_fixed, not_fixed


@pytest.fixture
def exposed_site() -> Iterator[Path]:
    """A document root with the things the exposure checks look for.

    It is not under pytest's own temporary directory, which only its owner may enter: Apache
    serves files as another user.
    """
    with tempfile.TemporaryDirectory(prefix="webposture-site-") as name:
        root = Path(name)
        for directory in ("images", ".git", "admin"):
            (root / directory).mkdir()
        (root / "index.html").write_text("ok")
        # The page the error page examples point at.
        (root / "error.html").write_text("<html><body>The page could not be shown.</body></html>")
        (root / "images" / "logo.txt").write_text("logo")
        (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        (root / ".env").write_text("DB_PASSWORD=not-a-real-password\n")
        (root / "admin" / "index.html").write_text(
            '<html><body><form method="post"><input type="password" name="p"></form></body></html>'
        )
        for path in (root, *root.rglob("*")):
            path.chmod(0o755 if path.is_dir() else 0o644)
        yield root


def exposure_of(status: dict[str, Status]) -> dict[str, str]:
    return {key: status[key].value for key in EXPOSURE}


# --- nginx -------------------------------------------------------------------------------


def nginx_openssl() -> tuple[int, int]:
    output = subprocess.run(["nginx", "-V"], capture_output=True, text=True, check=True).stderr
    found = re.search(r"OpenSSL (\d+)\.(\d+)", output)
    assert found is not None
    return int(found[1]), int(found[2])


def nginx_conf(
    directory: Path,
    certificate: tuple[Path, Path],
    site: str,
    blocks: str,
    secure: int,
    *,
    fallback: str = 'location / { return 200 "ok"; }',
) -> Path:
    cert, key = certificate
    conf = directory / "nginx.conf"
    conf.write_text(
        f"""
daemon off;
master_process off;
pid {directory}/nginx.pid;
error_log {directory}/error.log;
events {{}}
http {{
    access_log off;
    client_body_temp_path {directory}/body;
    proxy_temp_path {directory}/proxy;
    fastcgi_temp_path {directory}/fastcgi;
    uwsgi_temp_path {directory}/uwsgi;
    scgi_temp_path {directory}/scgi;
{blocks}
    server {{
        listen 127.0.0.1:{secure} ssl;
        server_name example.com;
        ssl_certificate {cert};
        ssl_certificate_key {key};
{site}
        {fallback}
    }}
}}
"""
    )
    return conf


def nginx_check(conf: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["nginx", "-t", "-c", str(conf)], capture_output=True, text=True)


needs_nginx = pytest.mark.skipif(shutil.which("nginx") is None, reason="nginx is not installed")


@needs_nginx
@pytest.mark.parametrize("key", list(examples("nginx")))
def test_nginx_accepts_the_example(
    key: str, tmp_path: Path, certificate: tuple[Authority, tuple[Path, Path]]
) -> None:
    code = examples("nginx")[key]
    if key in IN_THE_TEST_CONFIGURATION:
        # The surrounding test configuration already has a certificate and "listen ... ssl".
        pytest.skip("covered by the certificate lines of the test configuration")
    site, blocks = ("", code) if key in OWN_BLOCK else (code, "")
    blocks = blocks.replace("listen 80;", "listen 127.0.0.1:8080;").replace("listen [::]:80;", "")
    result = nginx_check(nginx_conf(tmp_path, certificate[1], site, blocks, 8443))
    if "MLKEM" in code and nginx_openssl() < (3, 5):
        # The note in the example says so: the hybrid group needs OpenSSL 3.5.
        assert result.returncode != 0 and "X25519MLKEM768" in result.stderr, result.stderr
        site = HYBRID.sub("", site)
        result = nginx_check(nginx_conf(tmp_path, certificate[1], site, blocks, 8443))
    assert result.returncode == 0, result.stderr


@needs_nginx
def test_nginx_examples_fix_the_checks(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
) -> None:
    authority, files = certificate
    plain, secure = free_port(), free_port()
    found = examples("nginx")
    redirect = found["https_redirect"].replace("listen 80;", f"listen 127.0.0.1:{plain};")
    redirect = redirect.replace("listen [::]:80;", "")
    site = "\n".join(
        [
            found["tls_protocols"],
            found["tls_weak_suites"],
            found["hsts"],
            enforce_csp(found["csp"]),
            found["nosniff"],
            found["frame_options"],
            found["referrer_policy"],
            found["permissions_policy"],
            found["opener_policy"],
            found["server_banner"],
        ]
    )
    conf = nginx_conf(tmp_path, files, site, redirect, secure)
    process = subprocess.Popen(["nginx", "-c", str(conf)], stderr=subprocess.DEVNULL)
    try:
        wait_for(secure, process, tmp_path / "error.log")
        assert_fixed(scan_local(store, monkeypatch, authority, {80: plain, 443: secure}))
    finally:
        process.terminate()
        process.wait(timeout=10)


@needs_nginx
def test_a_bare_nginx_fails_the_checks_the_examples_fix(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
) -> None:
    """The contrast: without the examples the same checks fail, so the examples did the work."""
    authority, files = certificate
    plain, secure = free_port(), free_port()
    bare = f"""
    server {{
        listen 127.0.0.1:{plain};
        location / {{ return 200 "ok"; }}
    }}
"""
    conf = nginx_conf(tmp_path, files, "", bare, secure)
    process = subprocess.Popen(["nginx", "-c", str(conf)], stderr=subprocess.DEVNULL)
    try:
        wait_for(secure, process, tmp_path / "error.log")
        status = scan_local(store, monkeypatch, authority, {80: plain, 443: secure})
    finally:
        process.terminate()
        process.wait(timeout=10)
    for key in ("TLS-01", "TLS-07", "HDR-01", "HDR-02", "HDR-03", "HDR-04", "HDR-05"):
        assert status[key] == Status.FAIL, key


def nginx_exposure(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
    site: str,
) -> dict[str, str]:
    authority, files = certificate
    plain, secure = free_port(), free_port()
    # The listing is switched on for the whole server, the way an inherited setting would be.
    blocks = f"""
    autoindex on;
    server {{
        listen 127.0.0.1:{plain};
        return 301 https://$host$request_uri;
    }}
"""
    conf = nginx_conf(tmp_path, files, site, blocks, secure, fallback="")
    process = subprocess.Popen(["nginx", "-c", str(conf)], stderr=subprocess.DEVNULL)
    try:
        wait_for(secure, process, tmp_path / "error.log")
        routes = {80: plain, 443: secure}
        return exposure_of(scan_local(store, monkeypatch, authority, routes, exposure=True))
    finally:
        process.terminate()
        process.wait(timeout=10)


@needs_nginx
def test_nginx_exposure_checks_fail_on_an_exposed_site(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
    exposed_site: Path,
) -> None:
    status = nginx_exposure(tmp_path, store, monkeypatch, certificate, f"root {exposed_site};")
    # nginx itself has no status page, manual or examples at the paths of EXP-03. Its own
    # 404 page names the product and the version (EXP-05, EXP-06). It answers OPTIONS and
    # TRACE with 405, so nothing shows for EXP-07 and EXP-08.
    assert status == {
        "EXP-01": "fail",
        "EXP-02": "fail",
        "EXP-03": "pass",
        "EXP-04": "fail",
        "EXP-05": "fail",
        "EXP-06": "fail",
        "EXP-07": "pass",
        "EXP-08": "pass",
    }


@needs_nginx
def test_nginx_examples_fix_the_exposure_checks(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
    exposed_site: Path,
) -> None:
    found = examples("nginx")
    site = "\n".join(
        [
            f"root {exposed_site};",
            found["directory_listing"],
            found["repository_files"],
            found["default_pages"],
            found["admin_pages"],
            found["error_page_custom"],
            found["error_page_details"],
            found["webdav"],
            found["http_methods"],
        ]
    )
    status = nginx_exposure(tmp_path, store, monkeypatch, certificate, site)
    assert set(status.values()) == {"pass"}, status


@needs_nginx
def test_nginx_webdav_does_not_show_from_outside(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
    exposed_site: Path,
) -> None:
    """The limit EXP-07 states: nginx with dav_methods answers OPTIONS like any nginx."""
    if (
        "http_dav_module"
        not in subprocess.run(["nginx", "-V"], capture_output=True, text=True, check=True).stderr
    ):
        pytest.skip("this nginx was built without the WebDAV module")
    site = f"root {exposed_site};\ndav_methods PUT DELETE MKCOL COPY MOVE;"
    status = nginx_exposure(tmp_path, store, monkeypatch, certificate, site)
    assert status["EXP-07"] == "pass"


@needs_nginx
def test_a_site_without_tls_fails_the_tls_enabled_check(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
) -> None:
    authority, files = certificate
    plain, secure, closed = free_port(), free_port(), free_port()
    blocks = f"""
    server {{
        listen 127.0.0.1:{plain};
        location / {{ return 200 "ok"; }}
    }}
"""
    conf = nginx_conf(tmp_path, files, "", blocks, secure)
    process = subprocess.Popen(["nginx", "-c", str(conf)], stderr=subprocess.DEVNULL)
    try:
        wait_for(plain, process, tmp_path / "error.log")
        # Port 443 leads to a port nothing listens on, as on a server without TLS.
        status = scan_local(store, monkeypatch, authority, {80: plain, 443: closed})
    finally:
        process.terminate()
        process.wait(timeout=10)
    assert status["TLS-09"] == Status.FAIL


# --- Apache ------------------------------------------------------------------------------


def apache_conf(
    directory: Path,
    certificate: tuple[Path, Path],
    *,
    top: str,
    site: str,
    blocks: str,
    plain: int,
    secure: int,
    root: Path | None = None,
) -> Path:
    assert APACHE_MODULES is not None
    cert, key = certificate
    www = root or directory / "www"
    if root is None:
        www.mkdir(exist_ok=True)
        (www / "index.html").write_text("ok")
        for path in (directory, www, www / "index.html"):
            path.chmod(0o755)
    modules = [
        "mpm_event",
        "authz_core",
        "authz_host",
        "ssl",
        "headers",
        "alias",
        "dir",
        "socache_shmcb",
        "autoindex",
        "status",
        "info",
        "dav",
        "dav_fs",
    ]
    load = "\n".join(
        f"LoadModule {name}_module {APACHE_MODULES}/mod_{name}.so"
        for name in modules
        if (APACHE_MODULES / f"mod_{name}.so").exists()
    )
    conf = directory / "apache.conf"
    conf.write_text(
        f"""
ServerRoot {directory}
PidFile {directory}/apache.pid
ErrorLog {directory}/error.log
Mutex file:{directory} default
{load}
User www-data
Group www-data
ServerName example.com
Listen 127.0.0.1:{plain}
Listen 127.0.0.1:{secure}
DirectoryIndex index.html
{top}
{blocks}
<VirtualHost 127.0.0.1:{secure}>
    ServerName example.com
    DocumentRoot {www}
    SSLEngine on
    SSLCertificateFile {cert}
    SSLCertificateKeyFile {key}
{site}
</VirtualHost>
<Directory {www}>
    Require all granted
</Directory>
"""
    )
    return conf


def apache_check(conf: Path) -> subprocess.CompletedProcess[str]:
    assert APACHE is not None
    return subprocess.run([APACHE, "-t", "-f", str(conf)], capture_output=True, text=True)


needs_apache = pytest.mark.skipif(
    APACHE is None or APACHE_MODULES is None, reason="Apache httpd is not installed"
)


def apache_split(key: str, code: str) -> tuple[str, str]:
    """ServerTokens is only allowed in the main server configuration, not in a virtual host."""
    if key != "server_banner":
        return "", code
    top = [line for line in code.splitlines() if line.startswith("ServerTokens")]
    rest = [line for line in code.splitlines() if not line.startswith("ServerTokens")]
    return "\n".join(top), "\n".join(rest)


@needs_apache
@pytest.mark.parametrize("key", list(examples("apache")))
def test_apache_accepts_the_example(
    key: str, tmp_path: Path, certificate: tuple[Authority, tuple[Path, Path]]
) -> None:
    code = examples("apache")[key]
    if key in IN_THE_TEST_CONFIGURATION:
        pytest.skip("covered by the certificate lines of the test configuration")
    top, site = apache_split(key, code)
    blocks = ""
    if key in OWN_BLOCK:
        site, blocks = "", code.replace("*:80", "127.0.0.1:8080")
    conf = apache_conf(
        tmp_path, certificate[1], top=top, site=site, blocks=blocks, plain=8080, secure=8443
    )
    result = apache_check(conf)
    assert result.returncode == 0, result.stderr


@needs_apache
def test_apache_examples_fix_the_checks(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
) -> None:
    assert APACHE is not None
    authority, files = certificate
    plain, secure = free_port(), free_port()
    found = examples("apache")
    top, banner = apache_split("server_banner", found["server_banner"])
    site = "\n".join(
        [
            found["tls_protocols"],
            found["tls_weak_suites"],
            found["hsts"],
            enforce_csp(found["csp"]),
            found["nosniff"],
            found["frame_options"],
            found["referrer_policy"],
            found["permissions_policy"],
            found["opener_policy"],
            banner,
        ]
    )
    redirect = found["https_redirect"].replace("*:80", f"127.0.0.1:{plain}")
    conf = apache_conf(
        tmp_path, files, top=top, site=site, blocks=redirect, plain=plain, secure=secure
    )
    process = subprocess.Popen([APACHE, "-f", str(conf), "-DFOREGROUND"], stderr=subprocess.DEVNULL)
    try:
        wait_for(secure, process, tmp_path / "error.log")
        assert_fixed(scan_local(store, monkeypatch, authority, {80: plain, 443: secure}))
    finally:
        process.terminate()
        process.wait(timeout=10)


# What a server with these features left on looks like: listings, both built-in pages, the
# version under the error pages, and WebDAV on the document root. TRACE is on by default.
APACHE_EXPOSED = """
Options +Indexes
ServerSignature On
DavLockDB {locks}/DavLock
<Directory "{root}">
    Dav On
</Directory>
<Location "/server-status">
    SetHandler server-status
</Location>
<Location "/server-info">
    SetHandler server-info
</Location>
"""


def apache_exposed(tmp_path: Path, root: Path) -> str:
    return APACHE_EXPOSED.format(locks=tmp_path, root=root)


def apache_exposure(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
    root: Path,
    site: str,
) -> dict[str, str]:
    assert APACHE is not None
    authority, files = certificate
    plain, secure = free_port(), free_port()
    conf = apache_conf(
        tmp_path, files, top="", site=site, blocks="", plain=plain, secure=secure, root=root
    )
    process = subprocess.Popen([APACHE, "-f", str(conf), "-DFOREGROUND"], stderr=subprocess.DEVNULL)
    try:
        wait_for(secure, process, tmp_path / "error.log")
        routes = {80: plain, 443: secure}
        return exposure_of(scan_local(store, monkeypatch, authority, routes, exposure=True))
    finally:
        process.terminate()
        process.wait(timeout=10)


@needs_apache
def test_apache_exposure_checks_fail_on_an_exposed_site(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
    exposed_site: Path,
) -> None:
    status = apache_exposure(
        tmp_path,
        store,
        monkeypatch,
        certificate,
        exposed_site,
        apache_exposed(tmp_path, exposed_site),
    )
    assert set(status.values()) == {"fail"}, status


@needs_apache
def test_apache_examples_fix_the_exposure_checks(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
    exposed_site: Path,
) -> None:
    found = examples("apache")
    # The scan comes from loopback, which "Require local" lets in on purpose. The test
    # refuses everyone instead, so that it shows the two Location blocks taking effect.
    assert "Require local" in found["default_pages"]
    # The WebDAV example is applied the way it says: the "Dav On" line itself becomes "Dav Off".
    assert "Dav Off" in found["webdav"]
    exposed = apache_exposed(tmp_path, exposed_site)
    site = "\n".join(
        [
            exposed.replace("Dav On", "Dav Off"),
            found["directory_listing"].replace("/var/www/html", str(exposed_site)),
            found["repository_files"],
            found["default_pages"].replace("Require local", "Require all denied"),
            found["admin_pages"],
            found["error_page_custom"],
            found["error_page_details"],
            found["http_methods"],
        ]
    )
    status = apache_exposure(tmp_path, store, monkeypatch, certificate, exposed_site, site)
    assert set(status.values()) == {"pass"}, status


@needs_apache
def test_apache_webdav_stays_on_when_dav_off_is_only_added(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
    exposed_site: Path,
) -> None:
    """Why the example says to change the line: a second block with "Dav Off" changes nothing."""
    added = examples("apache")["webdav"].replace("/var/www/html", str(exposed_site))
    site = apache_exposed(tmp_path, exposed_site) + "\n" + added
    status = apache_exposure(tmp_path, store, monkeypatch, certificate, exposed_site, site)
    assert status["EXP-07"] == "fail"


@needs_apache
def test_apache_trace_behind_a_redirect_is_not_called_a_pass(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
    exposed_site: Path,
) -> None:
    """With the first page redirected, "TRACE /" answers 302 although TRACE is still on."""
    site = "RedirectMatch ^/$ /images/"
    status = apache_exposure(tmp_path, store, monkeypatch, certificate, exposed_site, site)
    assert status["EXP-08"] == "unknown"


# --- Caddy -------------------------------------------------------------------------------


def caddy_version() -> tuple[int, int]:
    output = subprocess.run(["caddy", "version"], capture_output=True, text=True, check=True)
    found = re.search(r"(\d+)\.(\d+)", output.stdout)
    assert found is not None
    return int(found[1]), int(found[2])


def caddy_adapt(directory: Path, text: str) -> subprocess.CompletedProcess[str]:
    path = directory / "Caddyfile"
    path.write_text(text)
    return subprocess.run(
        ["caddy", "adapt", "--config", str(path), "--adapter", "caddyfile"],
        capture_output=True,
        text=True,
    )


needs_caddy = pytest.mark.skipif(shutil.which("caddy") is None, reason="Caddy is not installed")


@needs_caddy
@pytest.mark.parametrize("key", list(examples("caddy")))
def test_caddy_accepts_the_example(
    key: str, tmp_path: Path, certificate: tuple[Authority, tuple[Path, Path]]
) -> None:
    code = with_paths(examples("caddy")[key], certificate[1])

    def wrapped(text: str) -> str:
        # The "TLS enabled" example is a whole site, like the redirect example.
        own = key in OWN_BLOCK or key == "tls_enable"
        return text if own else f"example.com {{\n{text}\n}}\n"

    result = caddy_adapt(tmp_path, wrapped(code))
    if "mlkem" in code and caddy_version() < (2, 10):
        # The example says so: Caddy has the hybrid group from 2.10.
        assert result.returncode != 0 and "x25519mlkem768" in result.stderr, result.stderr
        result = caddy_adapt(tmp_path, wrapped(HYBRID.sub("", code)))
    assert result.returncode == 0, result.stderr


@needs_caddy
def test_caddy_examples_fix_the_checks(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
) -> None:
    if not (can_bind(80) and can_bind(443)):
        # Caddy's automatic redirect names the HTTPS port unless it is 443.
        pytest.skip("ports 80 and 443 on 127.0.0.1 are needed for the Caddy test")
    authority, files = certificate
    found = examples("caddy")
    certificate_line = with_paths(found["cert_validity"], files).splitlines()[-1]
    protocols = [line for line in found["tls_protocols"].splitlines() if "protocols" in line]
    banner = [line for line in found["server_banner"].splitlines() if line.startswith("header")]
    site = "\n".join(
        [
            f"{certificate_line} {{",
            *protocols,
            "}",
            found["hsts"],
            enforce_csp(found["csp"]),
            found["nosniff"],
            found["frame_options"],
            found["referrer_policy"],
            found["permissions_policy"],
            found["opener_policy"],
            *banner,
            'respond "ok"',
        ]
    )
    caddyfile = tmp_path / "Caddyfile"
    caddyfile.write_text(
        f"{{\n    admin off\n    default_bind 127.0.0.1\n}}\nexample.com {{\n{site}\n}}\n"
    )
    log = tmp_path / "caddy.log"
    with log.open("wb") as output:
        process = subprocess.Popen(
            ["caddy", "run", "--config", str(caddyfile), "--adapter", "caddyfile"],
            stdout=output,
            stderr=output,
            env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"},
        )
    try:
        wait_for(443, process, log)
        wait_for(80, process, log)
        assert_fixed(scan_local(store, monkeypatch, authority, {80: 80, 443: 443}))
    finally:
        process.terminate()
        process.wait(timeout=10)


def caddy_exposure(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
    site: str,
) -> dict[str, str]:
    authority, files = certificate
    certificate_line = with_paths(examples("caddy")["cert_validity"], files).splitlines()[-1]
    caddyfile = tmp_path / "Caddyfile"
    caddyfile.write_text(
        "{\n    admin off\n    default_bind 127.0.0.1\n}\n"
        f"example.com {{\n{certificate_line}\n{site}\n}}\n"
    )
    log = tmp_path / "caddy.log"
    with log.open("wb") as output:
        process = subprocess.Popen(
            ["caddy", "run", "--config", str(caddyfile), "--adapter", "caddyfile"],
            stdout=output,
            stderr=output,
            env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"},
        )
    try:
        wait_for(443, process, log)
        wait_for(80, process, log)
        routes = {80: 80, 443: 443}
        return exposure_of(scan_local(store, monkeypatch, authority, routes, exposure=True))
    finally:
        process.terminate()
        process.wait(timeout=10)


needs_web_ports = pytest.mark.skipif(
    not (can_bind(80) and can_bind(443)),
    reason="ports 80 and 443 on 127.0.0.1 are needed for the Caddy test",
)


@needs_caddy
@needs_web_ports
def test_caddy_exposure_checks_fail_on_an_exposed_site(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
    exposed_site: Path,
) -> None:
    site = f"root * {exposed_site}\nfile_server browse"
    status = caddy_exposure(tmp_path, store, monkeypatch, certificate, site)
    # Caddy has no status page, manual or examples at the paths of EXP-03. It answers a
    # missing file with 404 and no body, and OPTIONS and TRACE with the page itself, so
    # EXP-05 to EXP-08 have nothing to find.
    assert status == {
        "EXP-01": "fail",
        "EXP-02": "fail",
        "EXP-03": "pass",
        "EXP-04": "fail",
        "EXP-05": "pass",
        "EXP-06": "pass",
        "EXP-07": "pass",
        "EXP-08": "pass",
    }


@needs_caddy
@needs_web_ports
def test_caddy_examples_fix_the_exposure_checks(
    tmp_path: Path,
    store: DomainStore,
    monkeypatch: pytest.MonkeyPatch,
    certificate: tuple[Authority, tuple[Path, Path]],
    exposed_site: Path,
) -> None:
    found = examples("caddy")
    site = "\n".join(
        [
            f"root * {exposed_site}",
            found["directory_listing"],
            found["repository_files"],
            found["default_pages"],
            found["admin_pages"],
            found["error_page_custom"],
            found["http_methods"],
        ]
    )
    status = caddy_exposure(tmp_path, store, monkeypatch, certificate, site)
    assert set(status.values()) == {"pass"}, status


def test_at_least_the_examples_exist() -> None:
    for server in ("nginx", "apache", "caddy"):
        assert len(examples(server)) >= 10

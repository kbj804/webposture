"""The configuration examples in ``remediation.yaml``, tried on real web servers.

Two kinds of test, both skipped when the server is not installed:

* every example is put into a minimal configuration and given to the server's own
  configuration check (``nginx -t``, ``apache2 -t``, ``caddy adapt``);
* the examples are applied together to a server on loopback, and a whole webposture scan
  must then judge the checks they are meant to fix as passing.

Run by hand: see README.md. Nothing here leaves the machine.
"""

from __future__ import annotations

import re
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
import unit_helpers
from tls_servers import Authority

import webposture.probes.http
from webposture.models import Status
from webposture.ownership.store import DomainStore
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
# Checks the examples are meant to turn green, when applied together.
FIXED_BY_EXAMPLES = (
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
) -> dict[str, Status]:
    real_create_connection = socket.create_connection

    def routed(address: tuple[str, int], *args: Any, **kwargs: Any) -> socket.socket:
        host, port = address
        assert host == unit_helpers.PUBLIC_ADDRESS
        return real_create_connection(("127.0.0.1", routes[port]), *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", routed)
    monkeypatch.setattr(webposture.probes.http, "trusted_context", authority.client_context)
    budget = RequestBudget(min_interval=0)
    probes = ProbeSet(
        http=HttpProbe(budget=budget),
        tls_hello=TlsHelloProbe(budget=budget),
        tls_cert=TlsCertProbe(budget=budget, context_factory=authority.client_context),
    )
    report = run_scan(unit_helpers.verified_target(store), probes=probes)
    for finding in report.findings:
        print(f"{finding.id} {finding.status.value}: {finding.summary}")
    return {finding.id: finding.status for finding in report.findings}


def assert_fixed(status: dict[str, Status]) -> None:
    not_fixed = {key: status[key].value for key in FIXED_BY_EXAMPLES if status[key] != Status.PASS}
    assert not not_fixed, not_fixed


# --- nginx -------------------------------------------------------------------------------


def nginx_openssl() -> tuple[int, int]:
    output = subprocess.run(["nginx", "-V"], capture_output=True, text=True, check=True).stderr
    found = re.search(r"OpenSSL (\d+)\.(\d+)", output)
    assert found is not None
    return int(found[1]), int(found[2])


def nginx_conf(
    directory: Path, certificate: tuple[Path, Path], site: str, blocks: str, secure: int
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
        location / {{ return 200 "ok"; }}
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
    if key == "cert_validity":
        # The surrounding test configuration already has a certificate.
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
) -> Path:
    assert APACHE_MODULES is not None
    cert, key = certificate
    www = directory / "www"
    www.mkdir(exist_ok=True)
    (www / "index.html").write_text("ok")
    for path in (directory, www, www / "index.html"):
        path.chmod(0o755)
    modules = ["mpm_event", "authz_core", "ssl", "headers", "alias", "dir", "socache_shmcb"]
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
    if key == "cert_validity":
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
        return text if key in OWN_BLOCK else f"example.com {{\n{text}\n}}\n"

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


def test_at_least_the_examples_exist() -> None:
    for server in ("nginx", "apache", "caddy"):
        assert len(examples(server)) >= 10

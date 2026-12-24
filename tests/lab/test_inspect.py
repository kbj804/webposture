"""``webposture inspect`` against real Nginx and Apache.

Three kinds of test, each skipped when the server is not installed:

* the configuration this machine came with is read without an error;
* configurations the inspection judges are first given to the server's own configuration
  check (``nginx -t``, ``apache2 -t``), so the parser is shown to read what the server
  accepts, and the verdicts are then compared with what the configuration says;
* the defaults and behaviours the verdicts rest on are observed on a running server: that
  symbolic links are followed unless told otherwise, that an alias without the trailing
  slash reaches the parent directory, that Nginx limits a request body to one megabyte by
  default, and that SSI runs only when it is switched on.

Run by hand: see README.md. Nothing here leaves the machine.
"""

from __future__ import annotations

import http.client
import shutil
import socket
import subprocess
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from webposture.serverside import apache, nginx
from webposture.serverside.model import ItemStatus, Verdict

FAIL, PASS, REVIEW = ItemStatus.FAIL, ItemStatus.PASS, ItemStatus.REVIEW

APACHE = shutil.which("apache2") or shutil.which("httpd")
APACHE_MODULES = next(
    (
        path
        for path in (Path("/usr/lib/apache2/modules"), Path("/usr/lib64/httpd/modules"))
        if path.is_dir()
    ),
    None,
)
needs_nginx = pytest.mark.skipif(shutil.which("nginx") is None, reason="nginx is not installed")
needs_apache = pytest.mark.skipif(
    APACHE is None or APACHE_MODULES is None, reason="Apache httpd is not installed"
)


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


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


def fetch(
    port: int, path: str, *, method: str = "GET", body: bytes | None = None
) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request(method, path, body=body)
        response = connection.getresponse()
        return response.status, response.read()
    except (ConnectionError, http.client.HTTPException):
        # A server may close the connection while a body it refuses is still being sent.
        return 0, b""
    finally:
        connection.close()


@pytest.fixture
def site() -> Iterator[Path]:
    """A directory the server's own account may enter, with a web root and a file outside it.

    Not under pytest's temporary directory, which only its owner may enter.
    """
    with tempfile.TemporaryDirectory(prefix="webposture-inspect-") as name:
        top = Path(name)
        root = top / "www"
        (root / "static").mkdir(parents=True)
        (top / "outside.txt").write_text("outside the web root")
        (root / "index.html").write_text("ok")
        (root / "secret.txt").write_text("beside the static directory")
        (root / "static" / "app.css").write_text("body {}")
        (root / "page.shtml").write_text('<!--#echo var="SERVER_PROTOCOL" -->')
        (root / "link.txt").symlink_to(top / "outside.txt")
        for path in (top, *top.rglob("*")):
            if not path.is_symlink():
                path.chmod(0o755 if path.is_dir() else 0o644)
        yield top


def statuses(verdicts: list[Verdict]) -> dict[str, ItemStatus]:
    return {verdict.code: verdict.status for verdict in verdicts}


# --- Nginx -------------------------------------------------------------------------------


def nginx_conf(top: Path, port: int, http: str = "", server: str = "") -> Path:
    conf = top / "nginx.conf"
    conf.write_text(
        f"""
daemon off;
master_process off;
pid {top}/nginx.pid;
error_log {top}/error.log;
events {{}}
http {{
    access_log off;
    client_body_temp_path {top}/body;
    proxy_temp_path {top}/proxy;
    fastcgi_temp_path {top}/fastcgi;
    uwsgi_temp_path {top}/uwsgi;
    scgi_temp_path {top}/scgi;
{http}
    server {{
        listen 127.0.0.1:{port};
        root {top}/www;
{server}
    }}
}}
"""
    )
    return conf


def nginx_accepts(conf: Path) -> None:
    done = subprocess.run(["nginx", "-t", "-c", str(conf)], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


@contextmanager
def running_nginx(conf: Path, port: int) -> Iterator[None]:
    process = subprocess.Popen(["nginx", "-c", str(conf)], stderr=subprocess.DEVNULL)
    try:
        wait_for(port, process, conf.parent / "error.log")
        yield
    finally:
        process.terminate()
        process.wait(timeout=10)


def nginx_statuses(conf: Path) -> dict[str, ItemStatus]:
    _, verdicts, _ = nginx.inspect(conf, running=[], run_binary=False)
    return statuses(verdicts)


@needs_nginx
def test_nginx_reads_the_configuration_this_machine_came_with() -> None:
    main = Path("/etc/nginx/nginx.conf")
    if not main.is_file():
        pytest.skip("there is no /etc/nginx/nginx.conf")
    done = subprocess.run(["nginx", "-t", "-c", str(main)], capture_output=True, text=True)
    # The test can fail on a machine without IPv6 although the syntax is accepted.
    if "syntax is ok" not in done.stderr:
        pytest.skip("this machine's nginx configuration does not pass nginx -t")
    info, verdicts, _ = nginx.inspect(main, running=[])
    assert info.version and info.version.startswith("nginx/")
    assert info.files >= 1
    assert len(verdicts) == 13
    assert ItemStatus.UNKNOWN not in {v.status for v in verdicts if v.code != "WEB-26"}


@needs_nginx
def test_nginx_accepts_what_the_inspection_reads(site: Path) -> None:
    port = free_port()
    open_ = nginx_conf(
        site,
        port,
        http="    ssi on;\n    client_max_body_size 0;",
        server=f"""
        location /static {{ alias {site}/www/static/; }}
        location /app/ {{ proxy_pass http://127.0.0.1:9; }}
        location ~ \\.php$ {{ fastcgi_pass 127.0.0.1:9000; }}
""",
    )
    nginx_accepts(open_)
    found = nginx_statuses(open_)
    assert found["WEB-05"] is REVIEW
    assert found["WEB-06"] is FAIL
    assert found["WEB-08"] is FAIL
    assert found["WEB-10"] is REVIEW
    assert found["WEB-12"] is FAIL
    assert found["WEB-17"] is REVIEW
    assert found["WEB-19"] is FAIL

    closed = nginx_conf(
        site,
        port,
        http="    disable_symlinks on;\n    client_max_body_size 5m;",
        server=f"        location /static/ {{ alias {site}/www/static/; }}",
    )
    nginx_accepts(closed)
    found = nginx_statuses(closed)
    for code in ("WEB-05", "WEB-08", "WEB-10", "WEB-11", "WEB-12", "WEB-19"):
        assert found[code] is PASS, code
    assert found["WEB-06"] is REVIEW


@needs_nginx
def test_nginx_follows_links_until_disable_symlinks_is_on(site: Path) -> None:
    port = free_port()
    conf = nginx_conf(site, port)
    assert nginx_statuses(conf)["WEB-12"] is FAIL
    with running_nginx(conf, port):
        assert fetch(port, "/link.txt") == (200, b"outside the web root")
    conf = nginx_conf(site, port, http="    disable_symlinks on;")
    assert nginx_statuses(conf)["WEB-12"] is PASS
    with running_nginx(conf, port):
        assert fetch(port, "/link.txt")[0] == 403
        assert fetch(port, "/index.html") == (200, b"ok")


@needs_nginx
def test_nginx_alias_without_the_slash_reaches_the_parent(site: Path) -> None:
    port = free_port()
    slip = nginx_conf(
        site, port, server=f"        location /static {{ alias {site}/www/static/; }}"
    )
    assert nginx_statuses(slip)["WEB-06"] is FAIL
    with running_nginx(slip, port):
        assert fetch(port, "/static../secret.txt") == (200, b"beside the static directory")
    fine = nginx_conf(
        site, port, server=f"        location /static/ {{ alias {site}/www/static/; }}"
    )
    assert nginx_statuses(fine)["WEB-06"] is REVIEW
    with running_nginx(fine, port):
        assert fetch(port, "/static/app.css")[0] == 200
        assert fetch(port, "/static../secret.txt")[0] == 404


@needs_nginx
def test_nginx_refuses_a_two_megabyte_body_by_default(site: Path) -> None:
    port = free_port()
    large = b"x" * (2 * 1024 * 1024)
    default = nginx_conf(site, port)
    assert nginx_statuses(default)["WEB-08"] is PASS
    with running_nginx(default, port):
        assert fetch(port, "/index.html", method="POST", body=large)[0] in {413, 0}
        assert fetch(port, "/index.html", method="POST", body=b"x" * 1024)[0] != 413
    unlimited = nginx_conf(site, port, http="    client_max_body_size 0;")
    assert nginx_statuses(unlimited)["WEB-08"] is FAIL
    with running_nginx(unlimited, port):
        status, _ = fetch(port, "/index.html", method="POST", body=large)
        assert status not in {413, 0}


@needs_nginx
def test_nginx_runs_ssi_only_when_it_is_on(site: Path) -> None:
    port = free_port()
    off = nginx_conf(site, port, http="    types { text/html shtml; }")
    assert nginx_statuses(off)["WEB-19"] is PASS
    with running_nginx(off, port):
        assert b"<!--#echo" in fetch(port, "/page.shtml")[1]
    on = nginx_conf(site, port, http="    types { text/html shtml; }\n    ssi on;")
    assert nginx_statuses(on)["WEB-19"] is FAIL
    with running_nginx(on, port):
        assert fetch(port, "/page.shtml") == (200, b"HTTP/1.1")


# --- Apache ------------------------------------------------------------------------------


def apache_conf(top: Path, port: int, body: str = "", modules: tuple[str, ...] = ()) -> Path:
    assert APACHE_MODULES is not None
    names = ("mpm_event", "authz_core", "authz_host", "dir", "mime", *modules)
    load = "\n".join(
        f"LoadModule {name}_module {APACHE_MODULES}/mod_{name}.so"
        for name in names
        if (APACHE_MODULES / f"mod_{name}.so").exists()
    )
    conf = top / "apache.conf"
    conf.write_text(
        f"""
ServerRoot {top}
PidFile {top}/apache.pid
ErrorLog {top}/error.log
Mutex file:{top} default
{load}
User www-data
Group www-data
ServerName example.com
Listen 127.0.0.1:{port}
<IfModule mime_module>
    TypesConfig /dev/null
</IfModule>
DocumentRoot {top}/www
<Directory {top}/www>
    Require all granted
</Directory>
{body}
"""
    )
    return conf


def apache_accepts(conf: Path) -> None:
    assert APACHE is not None
    done = subprocess.run([APACHE, "-t", "-f", str(conf)], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


@contextmanager
def running_apache(conf: Path, port: int) -> Iterator[None]:
    assert APACHE is not None
    process = subprocess.Popen([APACHE, "-f", str(conf), "-DFOREGROUND"], stderr=subprocess.DEVNULL)
    try:
        wait_for(port, process, conf.parent / "error.log")
        yield
    finally:
        process.terminate()
        process.wait(timeout=10)


def apache_statuses(conf: Path) -> dict[str, ItemStatus]:
    _, verdicts, _ = apache.inspect(conf, running=[], run_binary=False)
    return statuses(verdicts)


@needs_apache
def test_apache_reads_the_configuration_this_machine_came_with() -> None:
    main = next((Path(path) for path in apache.DEFAULT_CONFIGS if Path(path).is_file()), None)
    if main is None:
        pytest.skip("there is no Apache configuration in a usual place")
    config = apache.Config(main)
    assert len(config.files) >= 1
    assert config.find("DocumentRoot")
    info, verdicts, _ = apache.inspect(main, running=[])
    assert info.version and info.version.startswith("Apache/")
    assert len(verdicts) == 13
    # The account is named through envvars on Debian and has to resolve.
    user = config.find("User")
    assert user and "${" not in user[0].args[0]


@needs_apache
def test_apache_accepts_what_the_inspection_reads(site: Path) -> None:
    port = free_port()
    open_ = apache_conf(
        site,
        port,
        body=f"""
Alias /pictures/ {site}/www/static/
LimitRequestBody 0
<Directory {site}/www>
    Options +Includes +ExecCGI +FollowSymLinks
    AllowOverride None
</Directory>
""",
        modules=("alias", "include", "cgid"),
    )
    apache_accepts(open_)
    found = apache_statuses(open_)
    assert found["WEB-05"] is FAIL
    assert found["WEB-08"] is FAIL
    assert found["WEB-12"] is FAIL
    assert found["WEB-17"] is REVIEW
    assert found["WEB-19"] is FAIL

    closed = apache_conf(
        site,
        port,
        body="""
LimitRequestBody 5000000
<Directory />
    Options None
    AllowOverride None
</Directory>
""",
    )
    apache_accepts(closed)
    found = apache_statuses(closed)
    for code in ("WEB-05", "WEB-08", "WEB-09", "WEB-10", "WEB-11", "WEB-12", "WEB-17", "WEB-19"):
        assert found[code] is PASS, code


@needs_apache
def test_apache_follows_links_unless_options_says_otherwise(site: Path) -> None:
    port = free_port()
    default = apache_conf(site, port)
    apache_accepts(default)
    # No Options directive anywhere: the default, FollowSymLinks, applies.
    assert apache_statuses(default)["WEB-12"] is FAIL
    with running_apache(default, port):
        assert fetch(port, "/link.txt") == (200, b"outside the web root")
    closed = apache_conf(site, port, body="<Directory />\n    Options None\n</Directory>")
    assert apache_statuses(closed)["WEB-12"] is PASS
    with running_apache(closed, port):
        assert fetch(port, "/link.txt")[0] == 403
        assert fetch(port, "/index.html") == (200, b"ok")


@needs_apache
def test_apache_runs_ssi_only_with_the_option_and_the_module(site: Path) -> None:
    port = free_port()
    body = f"""
AddType text/html .shtml
<IfModule include_module>
    AddOutputFilter INCLUDES .shtml
</IfModule>
<Directory {site}/www>
    Options +Includes
</Directory>
"""
    on = apache_conf(site, port, body=body, modules=("include", "filter"))
    apache_accepts(on)
    assert apache_statuses(on)["WEB-19"] is FAIL
    with running_apache(on, port):
        assert fetch(port, "/page.shtml") == (200, b"HTTP/1.1")
    without_module = apache_conf(site, port, body=body)
    apache_accepts(without_module)
    assert apache_statuses(without_module)["WEB-19"] is PASS
    with running_apache(without_module, port):
        assert b"<!--#echo" in fetch(port, "/page.shtml")[1]
    # The module and the filter alone do nothing: the option has to allow it as well.
    without_option = apache_conf(
        site,
        port,
        body=body.replace("Options +Includes", "Options None"),
        modules=("include", "filter"),
    )
    apache_accepts(without_option)
    assert apache_statuses(without_option)["WEB-19"] is PASS
    with running_apache(without_option, port):
        assert b"<!--#echo" in fetch(port, "/page.shtml")[1]


@needs_apache
def test_apache_refuses_a_body_over_the_limit(site: Path) -> None:
    port = free_port()
    limited = apache_conf(site, port, body="LimitRequestBody 1000")
    apache_accepts(limited)
    assert apache_statuses(limited)["WEB-08"] is PASS
    with running_apache(limited, port):
        assert fetch(port, "/index.html", method="POST", body=b"x" * 5000)[0] == 413

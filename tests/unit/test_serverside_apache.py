"""``webposture inspect`` on Apache HTTP Server: the parser and the guide items."""

from __future__ import annotations

from pathlib import Path

import pytest
from serverside_helpers import by_code, fake_proc, statuses, write

from webposture.serverside import apache
from webposture.serverside.model import ItemStatus
from webposture.serverside.processes import processes

FAIL, PASS, REVIEW = ItemStatus.FAIL, ItemStatus.PASS, ItemStatus.REVIEW

MODULES = "LoadModule mpm_event_module modules/mod_mpm_event.so\n"

HARDENED = (
    MODULES
    + """
User www-data
Group www-data
ErrorLog %(logs)s/error.log
CustomLog %(logs)s/access.log combined
LimitRequestBody 5000000
<Directory />
    Options None
    AllowOverride None
    Require all denied
</Directory>
<VirtualHost *:80>
    DocumentRoot /srv/example.test/public
    <Directory /srv/example.test/public>
        Require all granted
    </Directory>
</VirtualHost>
"""
)


def inspect(main: Path, proc: Path | None = None) -> dict[str, ItemStatus]:
    running = processes(proc) if proc else []
    _, verdicts, _ = apache.inspect(main, running=running, run_binary=False)
    return statuses(verdicts)


def one(tmp_path: Path, body: str, code: str, modules: str = MODULES) -> ItemStatus:
    main = write(tmp_path / "apache2.conf", modules + body)
    return inspect(main)[code]


def test_the_parser_reads_sections_continuations_and_quotes(tmp_path: Path) -> None:
    main = write(
        tmp_path / "apache2.conf",
        """
        # a comment
        ServerName "www.example.test"
        LogFormat "%h \\"%r\\" %>s" \\
            common
        <VirtualHost *:443>
            <IfModule mod_ssl.c>
                SSLEngine on
            </IfModule>
            <Directory "/srv/my site">
                Options -Indexes +FollowSymLinks
            </Directory>
        </VirtualHost>
        """,
    )
    config = apache.Config(main)
    log_format = config.find("logformat")[0]
    assert log_format.args == ('%h "%r" %>s', "common")
    assert log_format.where == f"{main}:4"
    _, parents = next((node, parents) for node, parents in config.walk() if node.key == "options")
    assert [parent.name for parent in parents] == ["VirtualHost", "Directory"]
    assert parents[-1].args == ("/srv/my site",)
    _, parents = next((node, parents) for node, parents in config.walk() if node.key == "sslengine")
    section = apache.scope(parents)
    assert section is not None and section.name == "VirtualHost"


def test_includes_variables_and_server_root(tmp_path: Path) -> None:
    write(
        tmp_path / "envvars",
        "export APACHE_RUN_USER=www-data\nexport APACHE_LOG_DIR=/var/log/apache2$SUFFIX\n",
    )
    write(tmp_path / "mods-enabled" / "cgi.load", "LoadModule cgi_module /usr/lib/mod_cgi.so")
    write(tmp_path / "sites" / "a.conf", "DocumentRoot /srv/a")
    write(tmp_path / "sites" / "b.conf", "DocumentRoot ${SITE_ROOT}/b")
    main = write(
        tmp_path / "apache2.conf",
        """
        Define SITE_ROOT /srv/sites
        User ${APACHE_RUN_USER}
        Group ${UNKNOWN_GROUP}
        ErrorLog ${APACHE_LOG_DIR}/error.log
        IncludeOptional mods-enabled/*.load
        Include sites
        IncludeOptional missing/*.conf
        """,
    )
    config = apache.Config(main)
    assert config.modules() == {"cgi_module"}
    assert [node.args[0] for node in config.find("DocumentRoot")] == ["/srv/a", "/srv/sites/b"]
    assert config.find("User")[0].args == ("www-data",)
    assert config.find("ErrorLog")[0].args == ("/var/log/apache2/error.log",)
    assert config.unresolved == {"UNKNOWN_GROUP"}
    assert config.root == tmp_path
    assert len(config.files) == 4


def test_server_root_is_the_parent_of_a_conf_directory(tmp_path: Path) -> None:
    main = write(tmp_path / "conf" / "httpd.conf", "Include conf/extra/*.conf")
    write(tmp_path / "conf" / "extra" / "x.conf", "DocumentRoot /srv/x")
    assert apache.Config(main).find("DocumentRoot")[0].args == ("/srv/x",)
    moved = write(
        tmp_path / "other" / "httpd.conf", f'ServerRoot "{tmp_path}"\nInclude conf/extra/*.conf'
    )
    assert apache.Config(moved).find("DocumentRoot")[0].args == ("/srv/x",)


@pytest.mark.parametrize("text", ["<Directory />\nOptions None", "</Directory>", "<Directory /"])
def test_a_broken_configuration_is_an_error(tmp_path: Path, text: str) -> None:
    main = write(tmp_path / "apache2.conf", text)
    with pytest.raises(apache.ConfigError):
        apache.Config(main)


def test_a_hardened_configuration_passes(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir(mode=0o750)
    write(logs / "access.log", "")
    write(logs / "error.log", "")
    conf = tmp_path / "apache2"
    conf.mkdir(mode=0o750)
    site = tmp_path / "site" / "public"
    site.mkdir(parents=True, mode=0o750)
    text = (HARDENED % {"logs": logs}).replace("/srv/example.test/public", str(site))
    main = write(conf / "apache2.conf", text)
    found = inspect(main)
    for code in ("WEB-05", "WEB-08", "WEB-09", "WEB-10", "WEB-11", "WEB-12", "WEB-14", "WEB-17"):
        assert found[code] is PASS, code
    assert found["WEB-19"] is PASS
    assert found["WEB-26"] is PASS
    assert found["WEB-06"] is REVIEW
    assert found["WEB-24"] is REVIEW
    assert found["WEB-25"] is REVIEW
    assert len(found) == 13


def test_cgi_is_judged_by_module_and_scope(tmp_path: Path) -> None:
    cgi = MODULES + "LoadModule cgid_module modules/mod_cgid.so\n"
    wide = "DocumentRoot /srv/site\n<Directory /srv/site/>\nOptions +ExecCGI\n</Directory>"
    assert one(tmp_path, wide, "WEB-05") is PASS  # no CGI module is loaded
    assert one(tmp_path, wide, "WEB-05", cgi) is FAIL
    assert one(tmp_path, "Options ExecCGI", "WEB-05", cgi) is FAIL
    assert one(tmp_path, "<Directory />\nOptions All\n</Directory>", "WEB-05", cgi) is FAIL
    limited = (
        "ScriptAlias /cgi-bin/ /usr/lib/cgi-bin/\n"
        "<Directory /usr/lib/cgi-bin>\nOptions +ExecCGI\n</Directory>"
    )
    assert one(tmp_path, limited, "WEB-05", cgi) is PASS
    assert one(tmp_path, "DocumentRoot /srv/site", "WEB-05", cgi) is PASS
    # Without any LoadModule line the modules may be compiled in.
    assert one(tmp_path, "Options ExecCGI", "WEB-05", "") is FAIL


def test_body_size_limit(tmp_path: Path) -> None:
    assert one(tmp_path, "", "WEB-08") is REVIEW
    assert one(tmp_path, "LimitRequestBody 5000000", "WEB-08") is PASS
    body = "LimitRequestBody 5000000\n<Location /upload>\nLimitRequestBody 0\n</Location>"
    assert one(tmp_path, body, "WEB-08") is FAIL


def test_the_account_comes_from_the_configuration_or_the_processes(tmp_path: Path) -> None:
    assert one(tmp_path, "User root", "WEB-09") is FAIL
    assert one(tmp_path, "User #0", "WEB-09") is FAIL
    assert one(tmp_path, "User apache", "WEB-09") is PASS
    assert one(tmp_path, "", "WEB-09") is REVIEW
    assert one(tmp_path, "User ${APACHE_RUN_USER}", "WEB-09") is REVIEW
    main = write(tmp_path / "apache2.conf", MODULES + "User ${APACHE_RUN_USER}")
    children = fake_proc(
        tmp_path,
        (1, ["/usr/sbin/apache2", "-k", "start"], 0),
        (2, ["/usr/sbin/apache2", "-k", "start"], 33),
    )
    assert inspect(main, children)["WEB-09"] is PASS


def test_every_process_as_root_fails(tmp_path: Path) -> None:
    main = write(tmp_path / "apache2.conf", MODULES + "User www-data")
    proc = fake_proc(tmp_path, (1, ["/usr/sbin/httpd"], 0), (2, ["/usr/sbin/httpd"], 0))
    assert inspect(main, proc)["WEB-09"] is FAIL


def test_proxy_settings(tmp_path: Path) -> None:
    assert one(tmp_path, "ProxyRequests On", "WEB-10") is FAIL
    assert (
        one(tmp_path, "ProxyRequests Off\nProxyPass /app http://127.0.0.1:8080/", "WEB-10")
        is REVIEW
    )
    assert one(tmp_path, 'RewriteRule "^/x/(.*)" "http://backend/$1" [L,P]', "WEB-10") is REVIEW
    assert one(tmp_path, 'RewriteRule "^/x" "/y" [PT,L]', "WEB-10") is PASS
    assert one(tmp_path, "ProxyRequests Off", "WEB-10") is PASS


def test_document_root(tmp_path: Path) -> None:
    assert one(tmp_path, "DocumentRoot /var/www/html", "WEB-11") is FAIL
    assert one(tmp_path, 'DocumentRoot "/usr/local/apache2/htdocs/"', "WEB-11") is FAIL
    assert one(tmp_path, "DocumentRoot /srv/site/public", "WEB-11") is PASS
    # A relative path is read from ServerRoot, where the stock directory is htdocs.
    relative = "ServerRoot /opt/httpd\nDocumentRoot htdocs"
    assert one(tmp_path, relative, "WEB-11") is FAIL
    assert one(tmp_path, "ServerRoot /opt/httpd\nDocumentRoot /opt/httpd/htdocs", "WEB-11") is FAIL
    # No DocumentRoot: a proxy-only server is fine, one that serves files uses the default.
    assert one(tmp_path, "", "WEB-11") is REVIEW


def test_symbolic_links(tmp_path: Path) -> None:
    # Nothing set: the default, FollowSymLinks, applies.
    assert one(tmp_path, "", "WEB-12") is FAIL
    assert one(tmp_path, "<Directory />\nOptions FollowSymLinks\n</Directory>", "WEB-12") is FAIL
    assert one(tmp_path, "<Directory />\nOptions None\n</Directory>", "WEB-12") is PASS
    assert one(tmp_path, "Options SymLinksIfOwnerMatch", "WEB-12") is PASS
    relative = "<Directory />\nOptions -Indexes\n</Directory>"
    assert one(tmp_path, relative, "WEB-12") is FAIL  # the default is still inherited
    back_on = (
        "<Directory />\nOptions None\n</Directory>\n"
        "<Directory /srv/x>\nOptions +followsymlinks\n</Directory>"
    )
    assert one(tmp_path, back_on, "WEB-12") is FAIL
    only_inner = "<Directory /srv/x>\nOptions None\n</Directory>"
    assert one(tmp_path, only_inner, "WEB-12") is FAIL


def test_configuration_files_open_to_others_fail(tmp_path: Path) -> None:
    conf = tmp_path / "apache2"
    conf.mkdir(mode=0o750)
    main = write(conf / "apache2.conf", MODULES, mode=0o644)
    _, verdicts, _ = apache.inspect(main, running=[], run_binary=False)
    verdict = by_code(verdicts)["WEB-14"]
    assert verdict.status is FAIL
    assert len(verdict.evidence) == 1 and "apache2.conf (-rw-r--r--" in verdict.evidence[0]
    main.chmod(0o640)
    assert inspect(main)["WEB-14"] is PASS


def test_aliases_need_review(tmp_path: Path) -> None:
    assert one(tmp_path, "Alias /icons/ /usr/share/apache2/icons/", "WEB-17") is REVIEW
    assert one(tmp_path, "", "WEB-17") is PASS


def test_ssi_is_judged_by_option_and_module(tmp_path: Path) -> None:
    include = MODULES + "LoadModule include_module modules/mod_include.so\n"
    body = "<Directory /srv/x>\nOptions +Includes\n</Directory>"
    assert one(tmp_path, body, "WEB-19", include) is FAIL
    assert one(tmp_path, body, "WEB-19") is PASS  # mod_include is not loaded
    assert one(tmp_path, "Options IncludesNOEXEC", "WEB-19", include) is FAIL
    assert one(tmp_path, "Options -Includes", "WEB-19", include) is PASS
    assert one(tmp_path, "Options Indexes", "WEB-19", include) is PASS


def test_log_files(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir(mode=0o750)
    write(logs / "error.log", "", mode=0o644)
    body = f'ErrorLog {logs}/error.log\nCustomLog "|/usr/bin/rotatelogs /x" combined'
    main = write(tmp_path / "apache2.conf", MODULES + body)
    _, verdicts, _ = apache.inspect(main, running=[], run_binary=False)
    verdict = by_code(verdicts)["WEB-26"]
    assert verdict.status is FAIL
    assert len(verdict.evidence) == 1 and "error.log (-rw-r--r--" in verdict.evidence[0]
    (logs / "error.log").chmod(0o640)
    # The piped log is written where the configuration does not say.
    assert inspect(main)["WEB-26"] is ItemStatus.UNKNOWN
    assert one(tmp_path, f"ErrorLog {logs}/error.log", "WEB-26") is PASS
    assert one(tmp_path, "ErrorLog syslog:local1", "WEB-26") is ItemStatus.UNKNOWN


def test_upload_like_sections_are_listed_for_the_operator(tmp_path: Path) -> None:
    main = write(
        tmp_path / "apache2.conf",
        MODULES + "<Directory /srv/site/uploads>\nRequire all denied\n</Directory>",
    )
    _, verdicts, _ = apache.inspect(main, running=[], run_binary=False)
    verdict = by_code(verdicts)["WEB-24"]
    assert verdict.status is REVIEW
    assert any("uploads" in line for line in verdict.evidence)


UNKNOWN = ItemStatus.UNKNOWN
LOCKED = "<Directory />\n    Options None\n    AllowOverride None\n</Directory>\n"


def test_a_pass_is_held_back_when_a_macro_is_used(tmp_path: Path) -> None:
    body = LOCKED + (
        "<Macro Site $name>\n"
        "    <VirtualHost *:80>\n        Options +Includes\n    </VirtualHost>\n"
        "</Macro>\n"
    )
    # A macro that is only defined changes nothing: its body is not configuration yet.
    assert one(tmp_path, body, "WEB-19") is PASS
    main = write(tmp_path / "apache2.conf", MODULES + body + "Use Site example.test\n")
    _, verdicts, gaps = apache.inspect(main, running=[], run_binary=False)
    assert len(gaps) == 1 and "Use" in gaps[0]
    found = statuses(verdicts)
    assert found["WEB-19"] is UNKNOWN and found["WEB-12"] is UNKNOWN
    assert PASS not in found.values()


def test_a_pass_is_held_back_when_an_include_cannot_be_resolved(tmp_path: Path) -> None:
    main = write(tmp_path / "apache2.conf", MODULES + LOCKED + "Include ${SITE_DIR}/*.conf\n")
    _, verdicts, gaps = apache.inspect(main, running=[], run_binary=False)
    assert len(gaps) == 1 and "SITE_DIR" in gaps[0]
    assert statuses(verdicts)["WEB-12"] is UNKNOWN
    # A fail found in the part that was read stays a fail.
    main = write(
        tmp_path / "apache2.conf",
        MODULES + "Options +Includes\nLoadModule include_module m.so\nInclude ${SITE_DIR}/*.conf\n",
    )
    assert inspect(main)["WEB-19"] is FAIL


def test_a_file_included_twice_is_read_twice(tmp_path: Path) -> None:
    write(tmp_path / "shared.conf", "DocumentRoot /srv/shared\n")
    main = write(
        tmp_path / "apache2.conf",
        MODULES
        + "<VirtualHost *:80>\nInclude shared.conf\n</VirtualHost>\n"
        + "<VirtualHost *:81>\nInclude shared.conf\n</VirtualHost>\n",
    )
    config = apache.Config(main)
    assert len(config.find("DocumentRoot")) == 2
    assert config.gaps == []


def test_htaccess_that_may_change_options_needs_review(tmp_path: Path) -> None:
    closed = "<Directory />\n    Options None\n    AllowOverride None\n</Directory>\n"
    assert one(tmp_path, closed, "WEB-12") is PASS
    for override in ("All", "Options", "Options=Indexes,FollowSymLinks", "AuthConfig Options"):
        body = closed + f"<Directory /srv/site>\n    AllowOverride {override}\n</Directory>\n"
        assert one(tmp_path, body, "WEB-12") is REVIEW, override
        # Without mod_include a .htaccess file cannot turn SSI on.
        assert one(tmp_path, body, "WEB-19") is PASS, override
        with_include = MODULES + "LoadModule include_module modules/mod_include.so\n"
        assert one(tmp_path, body, "WEB-19", with_include) is REVIEW, override
    body = closed + "<Directory /srv/site>\n    AllowOverride AuthConfig FileInfo\n</Directory>\n"
    assert one(tmp_path, body, "WEB-12") is PASS


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("Options +ExecCGI\n", FAIL),
        ("<Directory />\n    Options ExecCGI\n</Directory>\n", FAIL),
        ("<VirtualHost *:80>\n    Options +ExecCGI\n</VirtualHost>\n", FAIL),
        # The directory holds the document root, so every page under it may run as CGI.
        ("<Directory /var/www>\n    Options +ExecCGI\n</Directory>\n", FAIL),
        ("ScriptAlias / /usr/lib/cgi-bin/\n", FAIL),
        ("<Files *.cgi>\n    Options +ExecCGI\n</Files>\n", REVIEW),
        # The guide accepts CGI that is limited to the directories that need it.
        ("<Directory /usr/lib/cgi-bin>\n    Options +ExecCGI\n</Directory>\n", PASS),
        ("ScriptAlias /cgi-bin/ /usr/lib/cgi-bin/\n", PASS),
        ("<Directory /srv/site>\n    Options None\n</Directory>\n", PASS),
    ],
)
def test_cgi_is_judged_by_where_it_may_run(tmp_path: Path, body: str, expected: ItemStatus) -> None:
    modules = MODULES + "LoadModule cgid_module modules/mod_cgid.so\n"
    body = "DocumentRoot /var/www/html\nAllowOverride None\n" + body
    assert one(tmp_path, body, "WEB-05", modules) is expected


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("LimitRequestBody 5000000\n", PASS),
        ("LimitRequestBody 0\n", FAIL),
        ("LimitRequestBody 00\n", FAIL),
        (
            "LimitRequestBody 5000000\n<Location /upload>\n    LimitRequestBody 0\n</Location>\n",
            FAIL,
        ),
        ("<Directory /srv/site/upload>\n    LimitRequestBody 5000000\n</Directory>\n", REVIEW),
        ("", REVIEW),
    ],
)
def test_the_body_limit_has_to_cover_the_whole_server(
    tmp_path: Path, body: str, expected: ItemStatus
) -> None:
    assert one(tmp_path, body, "WEB-08") is expected


@pytest.mark.parametrize("user", ["root", "#0", "#00"])
def test_root_is_root_by_name_or_number(tmp_path: Path, user: str) -> None:
    assert one(tmp_path, f"User {user}\nGroup www-data\n", "WEB-09") is FAIL


@pytest.mark.parametrize(
    "line",
    [
        "RewriteRule ^/app/(.*)$ http://127.0.0.1:8080/$1 [P]",
        'RewriteRule ^/app/(.*)$ http://127.0.0.1:8080/$1 "[NC, P ,L]"',
        "RewriteRule ^/app/(.*)$ http://127.0.0.1:8080/$1 [proxy,L]",
        'SetHandler "proxy:fcgi://127.0.0.1:9000"',
        "ProxyPass /app http://127.0.0.1:8080/",
    ],
)
def test_every_way_of_proxying_is_listed(tmp_path: Path, line: str) -> None:
    modules = MODULES + "LoadModule proxy_module modules/mod_proxy.so\n"
    main = write(tmp_path / "apache2.conf", modules + "ProxyRequests Off\n" + line + "\n")
    _, verdicts, _ = apache.inspect(main, running=[], run_binary=False)
    verdict = by_code(verdicts)["WEB-10"]
    assert verdict.status is REVIEW
    assert verdict.evidence
    plain = write(tmp_path / "apache2.conf", modules + "RewriteRule ^/a$ /b [PT,L]\n")
    assert inspect(plain)["WEB-10"] is PASS


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("<Directory />\n    Options None\n</Directory>\n", PASS),
        ("<Directory />\n    Options -FollowSymLinks\n</Directory>\n", PASS),
        ("Options -FollowSymLinks\n", PASS),
        ("<Directory />\n    Options SymLinksIfOwnerMatch\n</Directory>\n", PASS),
        # Set only for one site: the other sites keep the default.
        (
            "<VirtualHost *:80>\n<Directory />\n    Options None\n</Directory>\n</VirtualHost>\n",
            FAIL,
        ),
        (
            "<IfModule mod_ssl.c>\n<Directory />\n    Options None\n</Directory>\n</IfModule>\n",
            FAIL,
        ),
        ("<Directory /srv/site>\n    Options None\n</Directory>\n", FAIL),
        (
            "<Directory />\n    Options None\n</Directory>\n"
            "<Directory /srv/site>\n    Options +FollowSymLinks\n</Directory>\n",
            FAIL,
        ),
    ],
)
def test_symbolic_links_are_off_only_when_turned_off_for_every_site(
    tmp_path: Path, body: str, expected: ItemStatus
) -> None:
    assert one(tmp_path, body + "AllowOverride None\n", "WEB-12") is expected


def test_secrets_in_proxy_lines_are_masked(tmp_path: Path) -> None:
    modules = MODULES + "LoadModule proxy_module modules/mod_proxy.so\n"
    body = (
        "ProxyPass /a ajp://10.0.0.5:8009/ secret=Sup3rS3cr3tValue\n"
        "ProxyPass /b http://svc:p@ss:w0rd@10.0.0.6/\n"
        "RewriteRule ^/c$ http://10.0.0.7/?token=abcdef123456 [P,E=API_KEY:zzzTopSecret]\n"
    )
    main = write(tmp_path / "apache2.conf", modules + body)
    info, verdicts, gaps = apache.inspect(main, running=[], run_binary=False)
    everything = repr(verdicts) + repr(info) + repr(gaps)
    for secret in ("Sup3rS3cr3tValue", "p@ss", "w0rd", "abcdef123456", "zzzTopSecret"):
        assert secret not in everything, secret
    assert "10.0.0.5" in everything and "10.0.0.6" in everything


def test_a_log_piped_to_a_program_is_not_a_pass(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir(mode=0o750)
    write(logs / "error.log", "")
    body = f'ErrorLog {logs}/error.log\nCustomLog "|/usr/bin/rotatelogs {logs}/access.%Y" common\n'
    assert one(tmp_path, body, "WEB-26") is UNKNOWN
    write(logs / "access.log", "")
    assert (
        one(
            tmp_path, body.split("CustomLog")[0] + f"CustomLog {logs}/access.log common\n", "WEB-26"
        )
        is PASS
    )
    assert (
        one(tmp_path, f"ErrorLog syslog:local1\nCustomLog {logs}/access.log common\n", "WEB-26")
        is PASS
    )


def test_a_wildcard_directory_and_a_pattern_alias_are_not_limited(tmp_path: Path) -> None:
    modules = MODULES + "LoadModule cgid_module modules/mod_cgid.so\n"
    head = "DocumentRoot /srv/sites/shop\nAllowOverride None\n"
    wide = head + '<Directory "/srv/*">\n    Options +ExecCGI\n</Directory>\n'
    assert one(tmp_path, wide, "WEB-05", modules) is FAIL
    elsewhere = head + '<Directory "/opt/*/cgi">\n    Options +ExecCGI\n</Directory>\n'
    assert one(tmp_path, elsewhere, "WEB-05", modules) is REVIEW
    assert (
        one(tmp_path, head + 'ScriptAliasMatch "^/(.*)" "/srv/cgi/$1"\n', "WEB-05", modules) is FAIL
    )
    limited = head + 'ScriptAliasMatch "^/cgi-bin/(.*)" "/srv/cgi/$1"\n'
    assert one(tmp_path, limited, "WEB-05", modules) is PASS
    broken = head + 'ScriptAliasMatch "^/(cgi" "/srv/cgi/$1"\n'
    assert one(tmp_path, broken, "WEB-05", modules) is REVIEW
    # ExecCGI on the directory a relative DocumentRoot names.
    relative = (
        "ServerRoot /opt/httpd\nDocumentRoot www\nAllowOverride None\n"
        "<Directory /opt/httpd/www>\n    Options +ExecCGI\n</Directory>\n"
    )
    assert one(tmp_path, relative, "WEB-05", modules) is FAIL


def test_a_variable_without_a_value_in_a_path_holds_passes_back(tmp_path: Path) -> None:
    main = write(tmp_path / "apache2.conf", MODULES + LOCKED + "DocumentRoot ${SITE_ROOT}\n")
    _, verdicts, gaps = apache.inspect(main, running=[], run_binary=False)
    found = statuses(verdicts)
    assert len(gaps) == 1 and "SITE_ROOT" in gaps[0]
    assert found["WEB-11"] is UNKNOWN and found["WEB-14"] is UNKNOWN
    assert PASS not in found.values()
    # A variable in User or in a log path is handled by its own item and is no gap.
    main = write(tmp_path / "apache2.conf", MODULES + LOCKED + "User ${APACHE_RUN_USER}\n")
    assert apache.inspect(main, running=[], run_binary=False)[2] == []


def test_an_override_list_counts_like_an_override_class(tmp_path: Path) -> None:
    body = LOCKED + (
        "<Directory /srv/site>\n    AllowOverride None\n"
        "    AllowOverrideList Options Redirect\n</Directory>\n"
    )
    assert one(tmp_path, body, "WEB-12") is REVIEW
    other = body.replace("AllowOverrideList Options Redirect", "AllowOverrideList Redirect")
    assert one(tmp_path, other, "WEB-12") is PASS


def test_htaccess_may_also_lift_the_body_limit_and_proxy(tmp_path: Path) -> None:
    modules = MODULES + "LoadModule proxy_module modules/mod_proxy.so\n"
    base = "LimitRequestBody 5000000\n"
    assert one(tmp_path, base, "WEB-08", modules) is PASS
    assert one(tmp_path, base, "WEB-10", modules) is PASS
    everything = base + "<Directory /srv/site>\n    AllowOverride All\n</Directory>\n"
    assert one(tmp_path, everything, "WEB-08", modules) is REVIEW
    assert one(tmp_path, everything, "WEB-10", modules) is REVIEW
    file_info = base + "<Directory /srv/site>\n    AllowOverride FileInfo\n</Directory>\n"
    assert one(tmp_path, file_info, "WEB-08", modules) is PASS
    assert one(tmp_path, file_info, "WEB-10", modules) is REVIEW


def test_a_limit_in_one_virtual_host_does_not_cover_the_other(tmp_path: Path) -> None:
    one_of_two = (
        "<VirtualHost *:80>\n    LimitRequestBody 100\n</VirtualHost>\n"
        "<VirtualHost *:81>\n</VirtualHost>\n"
    )
    assert one(tmp_path, one_of_two, "WEB-08") is REVIEW
    both = one_of_two.replace(
        "<VirtualHost *:81>\n", "<VirtualHost *:81>\n    LimitRequestBody 200\n"
    )
    assert one(tmp_path, both, "WEB-08") is PASS


def test_the_default_error_log_is_looked_at_when_none_is_set(tmp_path: Path) -> None:
    root = tmp_path / "httpd"
    access = write(root / "logs" / "access_log", "")
    (root / "logs").chmod(0o750)
    body = f"ServerRoot {root}\nCustomLog {access} common\n"
    assert one(tmp_path, body, "WEB-26") is UNKNOWN  # the default error log is not there
    write(root / "logs" / "error_log", "", mode=0o666)
    assert one(tmp_path, body, "WEB-26") is FAIL
    (root / "logs" / "error_log").chmod(0o640)
    assert one(tmp_path, body, "WEB-26") is PASS


def test_lines_are_read_the_way_the_server_reads_them(tmp_path: Path) -> None:
    modules = MODULES + "LoadModule include_module m.so\nLoadModule cgid_module m.so\n"
    continued = "Opt\\\nions +Includes +ExecCGI +FollowSymLinks\n"
    main = write(tmp_path / "apache2.conf", modules + continued)
    found = inspect(main)
    assert found["WEB-05"] is FAIL and found["WEB-12"] is FAIL and found["WEB-19"] is FAIL
    form_feed = "<Directory />\nOptions None\n</Directory>\nOptions\x0c+Includes\n"
    assert one(tmp_path, form_feed, "WEB-19", modules) is FAIL


def test_more_secrets_are_masked(tmp_path: Path) -> None:
    modules = MODULES + "LoadModule proxy_module modules/mod_proxy.so\n"
    body = (
        "RewriteRule ^/c$ http://10.0.0.7/ [P,env=API_TOKEN:s3cr3tOne]\n"
        "ProxyPass /x http://10.0.0.8/x client_secret=s3cr3tTwo\n"
        "ProxyPass /y http://10.0.0.9/y db_password=s3cr3tThree MYSQL_PWD=s3cr3tFour\n"
        'CustomLog "|/usr/bin/logship --token s3cr3tFive" combined\n'
        "Define SITE ${MISSING}\nSetEnv API_KEY ${ALSO_MISSING}s3cr3tSix\n"
    )
    main = write(tmp_path / "apache2.conf", modules + body)
    info, verdicts, gaps = apache.inspect(main, running=[], run_binary=False)
    everything = repr(verdicts) + repr(info) + repr(gaps)
    for number in ("One", "Two", "Three", "Four", "Five", "Six"):
        assert f"s3cr3t{number}" not in everything, number
    assert "/usr/bin/logship" in everything

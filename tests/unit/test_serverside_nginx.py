"""``webposture inspect`` on Nginx: the configuration parser and the guide items."""

from __future__ import annotations

from pathlib import Path

import pytest
from serverside_helpers import by_code, fake_proc, statuses, write

from webposture.serverside import files, nginx
from webposture.serverside.model import ItemStatus
from webposture.serverside.processes import processes

FAIL, PASS, REVIEW = ItemStatus.FAIL, ItemStatus.PASS, ItemStatus.REVIEW

HARDENED = """
user www-data;
events {}
http {
    disable_symlinks on;
    client_max_body_size 5m;
    access_log %(logs)s/access.log;
    error_log %(logs)s/error.log;
    server {
        listen 80;
        server_name example.test;
        root /srv/example.test/public;
    }
}
"""


def inspect(main: Path, proc: Path | None = None) -> dict[str, ItemStatus]:
    running = processes(proc) if proc else []
    _, verdicts, _ = nginx.inspect(main, running=running, run_binary=False)
    return statuses(verdicts)


def test_the_parser_reads_quotes_comments_blocks_and_variables(tmp_path: Path) -> None:
    main = write(
        tmp_path / "nginx.conf",
        """
        # a comment with a brace {
        events { worker_connections 16; }
        http {
            log_format main '$remote_addr "$request" {x}';  # trailing comment
            map $http_upgrade $connection_upgrade { default upgrade; '' close; }
            server {
                server_name "a b" c;
                location ~ \\.php$ { return 404; }
                location /x { add_header X-Test "${host}/y;z"; }
                content_by_lua_block { ngx.say("}{"); if x then y = {1, 2} end }
            }
        }
        """,
    )
    config = nginx.Config(main)
    names = [directive.name for directive, _ in config.walk()]
    assert names.count("location") == 2
    log_format = config.find("log_format")[0]
    assert log_format.args == ("main", '$remote_addr "$request" {x}')
    assert config.find("server_name")[0].args == ("a b", "c")
    assert config.find("add_header")[0].args == ("X-Test", "${host}/y;z")
    assert config.find("content_by_lua_block")[0].block == ()
    assert log_format.where == f"{main}:5"


def test_includes_are_read_in_place_and_once(tmp_path: Path) -> None:
    write(tmp_path / "conf.d" / "a.conf", "server { root /srv/a; include ../nginx.conf; }")
    write(tmp_path / "conf.d" / "b.conf", "server { root /srv/b; }")
    main = write(tmp_path / "nginx.conf", "http { include conf.d/*.conf; include missing/*; }")
    config = nginx.Config(main)
    assert [directive.args[0] for directive in config.find("root")] == ["/srv/a", "/srv/b"]
    assert len(config.files) == 3
    assert [server.name for server, _ in config.servers()] == ["server", "server"]


@pytest.mark.parametrize(
    "text",
    ["http { server { }", "http { } }", "user www-data", "server_name 'a;", "{ }"],
)
def test_a_broken_configuration_is_an_error_not_a_verdict(tmp_path: Path, text: str) -> None:
    main = write(tmp_path / "nginx.conf", text)
    with pytest.raises(nginx.ConfigError):
        nginx.Config(main)


def test_a_missing_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(nginx.ConfigError):
        nginx.Config(tmp_path / "nginx.conf")


def test_a_hardened_configuration_passes(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir(mode=0o750)
    write(logs / "access.log", "")
    write(logs / "error.log", "")
    tmp_path.chmod(0o750)
    site = tmp_path / "site" / "public"
    site.mkdir(parents=True, mode=0o750)
    text = (HARDENED % {"logs": logs}).replace("/srv/example.test/public", str(site))
    main = write(tmp_path / "nginx.conf", text)
    found = inspect(main)
    for code in ("WEB-05", "WEB-08", "WEB-09", "WEB-10", "WEB-11", "WEB-12", "WEB-14", "WEB-17"):
        assert found[code] is PASS, code
    assert found["WEB-19"] is PASS
    assert found["WEB-26"] is PASS
    # These three always need the operator.
    assert found["WEB-06"] is REVIEW
    assert found["WEB-24"] is REVIEW
    assert found["WEB-25"] is REVIEW
    assert set(found) == {
        "WEB-05", "WEB-06", "WEB-08", "WEB-09", "WEB-10", "WEB-11", "WEB-12", "WEB-14",
        "WEB-17", "WEB-19", "WEB-24", "WEB-25", "WEB-26",
    }  # fmt: skip


def one(tmp_path: Path, body: str, code: str) -> ItemStatus:
    main = write(tmp_path / "nginx.conf", "events {}\n" + body)
    return inspect(main)[code]


def test_cgi_style_gateways_need_review(tmp_path: Path) -> None:
    body = (
        "http { server { root /srv/x; location ~ \\.php$ { fastcgi_pass unix:/run/php.sock; } } }"
    )
    assert one(tmp_path, body, "WEB-05") is REVIEW


def test_an_alias_that_lets_a_request_climb_fails(tmp_path: Path) -> None:
    slip = "http { server { location /static { alias /srv/app/static/; } } }"
    fine = "http { server { location /static/ { alias /srv/app/static/; } } }"
    regex = "http { server { location ~ /static { alias /srv/app/static/; } } }"
    assert one(tmp_path, slip, "WEB-06") is FAIL
    assert one(tmp_path, fine, "WEB-06") is REVIEW
    assert one(tmp_path, regex, "WEB-06") is REVIEW


def test_body_size_limit(tmp_path: Path) -> None:
    assert one(tmp_path, "http { server { } }", "WEB-08") is PASS
    assert one(tmp_path, "http { client_max_body_size 10m; server { } }", "WEB-08") is PASS
    off = "http { server { location /up { client_max_body_size 0; } } }"
    assert one(tmp_path, off, "WEB-08") is FAIL
    assert nginx.parse_size("1m") == 1024 * 1024
    assert nginx.parse_size("8k") == 8192
    assert nginx.parse_size("x") is None


def test_workers_as_root_fail(tmp_path: Path) -> None:
    assert one(tmp_path, "user root;\nhttp { server { } }", "WEB-09") is FAIL
    assert one(tmp_path, "user nginx nginx;\nhttp { server { } }", "WEB-09") is PASS
    assert one(tmp_path, "http { server { } }", "WEB-09") is PASS
    main = write(tmp_path / "nginx.conf", "user www-data;\nevents {}\nhttp { server { } }")
    root_worker = fake_proc(
        tmp_path, (10, ["nginx: master process nginx"], 0), (11, ["nginx: worker process"], 0)
    )
    assert inspect(main, root_worker)["WEB-09"] is FAIL


def test_a_running_worker_under_another_account_passes(tmp_path: Path) -> None:
    main = write(tmp_path / "nginx.conf", "events {}\nhttp { server { } }")
    proc = fake_proc(
        tmp_path, (10, ["nginx: master process nginx"], 0), (11, ["nginx: worker process"], 33)
    )
    assert inspect(main, proc)["WEB-09"] is PASS


def test_proxy_settings_need_review(tmp_path: Path) -> None:
    body = "http { server { location / { proxy_pass http://127.0.0.1:8080; } } }"
    assert one(tmp_path, body, "WEB-10") is REVIEW
    assert one(tmp_path, "http { server { root /srv/x; } }", "WEB-10") is PASS


def test_default_and_system_roots_fail(tmp_path: Path) -> None:
    assert one(tmp_path, "http { server { root /var/www/html; } }", "WEB-11") is FAIL
    assert one(tmp_path, "http { server { root /usr/share/nginx/html/; } }", "WEB-11") is FAIL
    assert one(tmp_path, "http { server { root html; } }", "WEB-11") is FAIL
    assert one(tmp_path, "http { server { root /etc; } }", "WEB-11") is FAIL
    assert one(tmp_path, "http { server { root /srv/site/public; } }", "WEB-11") is PASS
    assert one(tmp_path, "http { server { } }", "WEB-11") is REVIEW


def test_symbolic_links_follow_the_inherited_setting(tmp_path: Path) -> None:
    assert one(tmp_path, "http { server { } }", "WEB-12") is FAIL
    assert one(tmp_path, "http { disable_symlinks on; server { } }", "WEB-12") is PASS
    assert one(tmp_path, "http { server { disable_symlinks if_not_owner; } }", "WEB-12") is PASS
    mixed = "http { server { disable_symlinks on; } server { } }"
    assert one(tmp_path, mixed, "WEB-12") is FAIL
    reopened = "http { disable_symlinks on; server { location /x { disable_symlinks off; } } }"
    assert one(tmp_path, reopened, "WEB-12") is FAIL
    assert one(tmp_path, "http { }", "WEB-12") is ItemStatus.UNKNOWN


def test_configuration_files_open_to_others_fail(tmp_path: Path) -> None:
    tmp_path.chmod(0o750)
    main = write(tmp_path / "nginx.conf", "events {}\nhttp { server { } }", mode=0o644)
    _, verdicts, _ = nginx.inspect(main, running=[], run_binary=False)
    verdict = by_code(verdicts)["WEB-14"]
    assert verdict.status is FAIL
    assert any("nginx.conf (-rw-r--r--" in line for line in verdict.evidence)
    main.chmod(0o640)
    assert inspect(main)["WEB-14"] is PASS


def test_aliases_need_review_and_ssi_fails(tmp_path: Path) -> None:
    body = "http { server { location /img/ { alias /srv/img/; ssi on; } } }"
    assert one(tmp_path, body, "WEB-17") is REVIEW
    assert one(tmp_path, body, "WEB-19") is FAIL
    assert one(tmp_path, "http { ssi off; server { } }", "WEB-19") is PASS


def test_log_files_open_to_others_fail(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir(mode=0o755)
    write(logs / "access.log", "", mode=0o640)
    body = (
        f"http {{ access_log {logs}/access.log; "
        "error_log syslog:server=unix:/dev/log; server { } }"
    )
    main = write(tmp_path / "nginx.conf", "events {}\n" + body)
    _, verdicts, _ = nginx.inspect(main, running=[], run_binary=False)
    verdict = by_code(verdicts)["WEB-26"]
    assert verdict.status is FAIL
    assert verdict.evidence == (f"{logs} (drwxr-xr-x {_owner(logs)})",)
    logs.chmod(0o750)
    assert inspect(main)["WEB-26"] is PASS
    assert one(tmp_path, "http { access_log off; server { } }", "WEB-26") is ItemStatus.UNKNOWN


def _owner(path: Path) -> str:
    return f"{path.owner()}:{path.group()}"


def test_the_patch_item_reports_the_version_it_is_given() -> None:
    verdict = nginx._patch("nginx/1.24.0")
    assert verdict.status is REVIEW
    assert any("nginx/1.24.0" in line for line in verdict.evidence)
    assert nginx._patch(None).evidence == ()


def test_sentences_are_english_when_asked(tmp_path: Path, english: None) -> None:
    main = write(tmp_path / "nginx.conf", "events {}\nhttp { server { ssi on; } }")
    _, verdicts, _ = nginx.inspect(main, running=[], run_binary=False)
    assert by_code(verdicts)["WEB-19"].summary == "SSI is on (ssi on)."


UNKNOWN = ItemStatus.UNKNOWN


def whole(tmp_path: Path, text: str, code: str) -> ItemStatus:
    """The verdict on one item for a configuration given in full."""
    return inspect(write(tmp_path / "nginx.conf", text))[code]


def test_a_file_included_in_two_places_counts_in_both(tmp_path: Path) -> None:
    write(tmp_path / "snippets" / "site.conf", "root /usr/share/nginx/html;\n")
    main = write(
        tmp_path / "nginx.conf",
        """
        events {}
        http {
            server { server_name a.test; include snippets/site.conf; }
            server { server_name b.test; include snippets/site.conf; }
        }
        """,
    )
    config = nginx.Config(main)
    assert len(config.find("root")) == 2
    assert config.gaps == []


def test_a_file_that_includes_itself_is_read_once(tmp_path: Path) -> None:
    main = write(tmp_path / "nginx.conf", "events {}\nhttp { include nginx.conf; }\n")
    assert len(nginx.Config(main).find("events")) == 1


def test_flags_are_read_in_any_case(tmp_path: Path) -> None:
    body = "events {}\nhttp { server { root /srv/a; ssi ON; disable_symlinks ON; } }\n"
    found = inspect(write(tmp_path / "nginx.conf", body))
    assert found["WEB-19"] is FAIL
    assert found["WEB-12"] is PASS


def test_the_lines_of_a_map_are_not_directives(tmp_path: Path) -> None:
    body = """
    events {}
    http {
        disable_symlinks on;
        map $uri $flag { default off; ssi on; user root; }
        server { root /srv/a; }
    }
    """
    main = write(tmp_path / "nginx.conf", body)
    assert nginx.Config(main).find("ssi") == []
    assert inspect(main)["WEB-19"] is PASS


def test_lua_comments_and_strings_do_not_end_the_block(tmp_path: Path) -> None:
    body = """
    events {}
    http {
        server {
            root /srv/a;
            content_by_lua_block {
                -- a brace in a comment }
                local text = [[ another } here ]]
                ngx.say("}")
            }
            ssi on;
        }
    }
    """
    assert whole(tmp_path, body, "WEB-19") is FAIL


def test_a_pass_is_held_back_when_an_included_directory_cannot_be_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    logs = tmp_path / "logs"
    logs.mkdir(mode=0o750)
    write(logs / "access.log", "")
    write(logs / "error.log", "")
    (tmp_path / "conf.d").mkdir()
    body = HARDENED % {"logs": logs} + "include conf.d/*.conf;\n"
    main = write(tmp_path / "nginx.conf", body)
    before = inspect(main)
    assert before["WEB-12"] is PASS and before["WEB-19"] is PASS

    closed = str(tmp_path / "conf.d")
    real = files.os.access
    monkeypatch.setattr(
        files.os, "access", lambda path, mode: str(path) != closed and real(path, mode)
    )
    _, verdicts, gaps = nginx.inspect(main, running=[], run_binary=False)
    after = statuses(verdicts)
    assert len(gaps) == 1 and "conf.d" in gaps[0]
    assert PASS not in after.values()
    assert after["WEB-12"] is UNKNOWN and after["WEB-19"] is UNKNOWN
    summary = by_code(verdicts)["WEB-12"].summary
    assert "conf.d" in summary


@pytest.mark.parametrize(
    "root",
    ["/usr/share/nginx/html/", "/usr/share/nginx//html", "/usr/share/nginx/./html", "html"],
)
def test_the_default_document_root_fails_however_it_is_spelled(tmp_path: Path, root: str) -> None:
    body = f"events {{}}\nhttp {{ server {{ root {root}; }} }}\n"
    assert whole(tmp_path, body, "WEB-11") is FAIL


def test_a_server_without_a_root_needs_review(tmp_path: Path) -> None:
    body = """
    events {}
    http {
        server { server_name a.test; root /srv/a; }
        server { server_name b.test; %s }
    }
    """
    # Requests outside /api, and the try_files lookup, fall to the default root.
    for rest in (
        "",
        "location /api { proxy_pass http://127.0.0.1:8080; }",
        "location / { try_files $uri $uri/ =404; }",
    ):
        assert whole(tmp_path, body % rest, "WEB-11") is REVIEW, rest
    for rest in (
        "root /srv/b;",
        "return 301 https://a.test$request_uri;",
        "location / { proxy_pass http://127.0.0.1:8080; }",
        "location / { root /srv/b; } location /api { proxy_pass http://127.0.0.1:8080; }",
    ):
        assert whole(tmp_path, body % rest, "WEB-11") is PASS, rest


def test_a_log_whose_place_is_not_known_is_not_a_pass(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir(mode=0o750)
    write(logs / "error.log", "")
    body = f"""
    error_log {logs}/error.log;
    events {{}}
    http {{ access_log /var/log/nginx/$host.access.log; server {{ root /srv/a; }} }}
    """
    assert whole(tmp_path, body, "WEB-26") is UNKNOWN
    fixed = body.replace("/var/log/nginx/$host.access.log", f"{logs}/access.log")
    write(logs / "access.log", "")
    assert whole(tmp_path, fixed, "WEB-26") is PASS
    (logs / "access.log").chmod(0o644)
    assert whole(tmp_path, body, "WEB-26") is UNKNOWN
    assert whole(tmp_path, fixed, "WEB-26") is FAIL


def test_user_zero_is_root(tmp_path: Path) -> None:
    assert (
        whole(tmp_path, "user 0;\nevents {}\nhttp { server { root /srv/a; } }\n", "WEB-09") is FAIL
    )


@pytest.mark.parametrize("root", ["sites/app", "/srv/www/$host", "/srv/no-such-directory-here"])
def test_a_root_that_cannot_be_looked_at_is_not_a_pass_on_file_modes(
    tmp_path: Path, root: str
) -> None:
    tmp_path.chmod(0o750)
    text = f"events {{}}\nhttp {{ server {{ root {root}; }} }}\n"
    assert whole(tmp_path, text, "WEB-14") is UNKNOWN


def test_the_html_directory_of_this_installation_is_a_default_root(tmp_path: Path) -> None:
    conf = tmp_path / "opt" / "nginx" / "conf"
    for root in (tmp_path / "opt" / "nginx" / "html", "/usr/local/openresty/nginx/html"):
        main = write(conf / "nginx.conf", f"events {{}}\nhttp {{ server {{ root {root}; }} }}\n")
        assert inspect(main)["WEB-11"] is FAIL, root


def test_a_server_that_only_hands_requests_on_passes_the_path_item(tmp_path: Path) -> None:
    text = """
    events {}
    http {
        server { listen 80; return 301 https://$host$request_uri; }
        server { listen 443; location / { proxy_pass http://127.0.0.1:8080; } }
    }
    """
    assert whole(tmp_path, text, "WEB-11") is PASS


def test_lua_long_brackets_of_any_level_are_skipped(tmp_path: Path) -> None:
    text = """
    events {}
    http {
        server {
            root /srv/a;
            content_by_lua_block {
                local a = [=[ it's } ]=]
                --[==[ a comment with ]] and } inside ]==]
                ngx.say(a)
            }
            ssi on;
            access_by_lua_block { local b = [=[ don't ]=] }
        }
    }
    """
    assert whole(tmp_path, text, "WEB-19") is FAIL


def test_a_closed_directory_matched_by_a_pattern_is_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(tmp_path / "sites-a" / "one.conf", "server { root /srv/a; }\n")
    write(tmp_path / "sites-b" / "two.conf", "server { root /srv/b; ssi on; }\n")
    main = write(
        tmp_path / "nginx.conf", f"events {{}}\nhttp {{ include {tmp_path}/sites-*/*.conf; }}\n"
    )
    assert inspect(main)["WEB-19"] is FAIL
    closed = str(tmp_path / "sites-b")
    real_access, real_glob = files.os.access, nginx.glob.glob
    monkeypatch.setattr(
        files.os, "access", lambda path, mode: str(path) != closed and real_access(path, mode)
    )
    # What glob does for a directory this account may not list: leave it out.
    monkeypatch.setattr(
        nginx.glob,
        "glob",
        lambda pattern: [name for name in real_glob(pattern) if not name.startswith(closed + "/")],
    )
    _, verdicts, gaps = nginx.inspect(main, running=[], run_binary=False)
    assert len(gaps) == 1 and "sites-b" in gaps[0]
    assert statuses(verdicts)["WEB-19"] is UNKNOWN


def test_a_file_that_may_not_be_looked_at_is_not_taken_for_a_fine_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    logs = tmp_path / "logs"
    logs.mkdir(mode=0o750)
    write(logs / "access.log", "")
    write(logs / "error.log", "")
    text = (
        f"error_log {logs}/error.log;\nevents {{}}\n"
        f"http {{ access_log {logs}/access.log; server {{ root /srv/a; }} }}\n"
    )
    main = write(tmp_path / "nginx.conf", text)
    assert inspect(main)["WEB-26"] is PASS
    real = files.os.stat

    def stat(path: object, *args: object, **kwargs: object) -> object:
        if str(path).endswith("access.log"):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(files.os, "stat", stat)
    assert inspect(main)["WEB-26"] is UNKNOWN

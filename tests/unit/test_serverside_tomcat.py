"""``webposture inspect`` on Tomcat: the files it reads and the guide items."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest
from serverside_helpers import by_code, fake_proc, write

from webposture.serverside import tomcat
from webposture.serverside.model import ItemStatus, Verdict
from webposture.serverside.processes import processes

FAIL, PASS, REVIEW = ItemStatus.FAIL, ItemStatus.PASS, ItemStatus.REVIEW
NOT_APPLICABLE = ItemStatus.NOT_APPLICABLE

SERVER = """<?xml version="1.0" encoding="UTF-8"?>
<Server port="8005" shutdown="SHUTDOWN">
  <GlobalNamingResources>
    <Resource name="UserDatabase" auth="Container" type="org.apache.catalina.UserDatabase"
              factory="org.apache.catalina.users.MemoryUserDatabaseFactory"
              pathname="conf/tomcat-users.xml" />
    %(resources)s
  </GlobalNamingResources>
  <Service name="Catalina">
    <Connector port="8080" protocol="HTTP/1.1" %(connector)s />
    <Engine name="Catalina" defaultHost="localhost">
      <Realm className="org.apache.catalina.realm.LockOutRealm">
        <Realm className="org.apache.catalina.realm.UserDatabaseRealm" resourceName="UserDatabase">
          %(handler)s
        </Realm>
      </Realm>
      %(realm)s
      <Host name="localhost" appBase="%(app_base)s" unpackWARs="true" autoDeploy="true">
        %(context)s
        <Valve className="org.apache.catalina.valves.AccessLogValve" directory="logs" />
      </Host>
    </Engine>
  </Service>
</Server>
"""

WEB = """<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee" version="6.0">
  <servlet><servlet-name>default</servlet-name>
    <servlet-class>org.apache.catalina.servlets.DefaultServlet</servlet-class></servlet>
  <servlet><servlet-name>jsp</servlet-name>
    <servlet-class>org.apache.jasper.servlet.JspServlet</servlet-class></servlet>
  %(servlets)s
  <servlet-mapping><servlet-name>default</servlet-name><url-pattern>/</url-pattern></servlet-mapping>
  <servlet-mapping><servlet-name>jsp</servlet-name>
    <url-pattern>*.jsp</url-pattern><url-pattern>*.jspx</url-pattern></servlet-mapping>
  <!-- <servlet-mapping><servlet-name>cgi</servlet-name>
       <url-pattern>/cgi-bin/*</url-pattern></servlet-mapping> -->
  %(mappings)s
</web-app>
"""

USERS = """<?xml version="1.0" encoding="UTF-8"?>
<tomcat-users xmlns="http://tomcat.apache.org/xml" version="1.0">
  <!-- <user username="admin" password="commented-out" roles="manager-gui"/> -->
  %(users)s
</tomcat-users>
"""


def build(
    tmp_path: Path,
    *,
    users: str = "",
    connector: str = "",
    resources: str = "",
    handler: str = "",
    realm: str = "",
    context: str = "",
    app_base: str = "webapps",
    servlets: str = "",
    mappings: str = "",
    mode: int = 0o640,
) -> Path:
    base = tmp_path / "tomcat"
    conf = base / "conf"
    conf.mkdir(parents=True, exist_ok=True)
    conf.chmod(0o750)
    values = {
        "resources": resources,
        "connector": connector,
        "handler": handler,
        "realm": realm,
        "context": context,
        "app_base": app_base,
    }
    write(conf / "server.xml", SERVER % values, mode)
    write(conf / "web.xml", WEB % {"servlets": servlets, "mappings": mappings}, mode)
    write(conf / "tomcat-users.xml", USERS % {"users": users}, 0o600)
    write(
        conf / "context.xml",
        "<Context><WatchedResource>WEB-INF/web.xml</WatchedResource></Context>",
        mode,
    )
    (base / "webapps").mkdir(mode=0o750, exist_ok=True)
    return base


def inspect(
    base: Path, proc: Path | None = None, units: tuple[str, ...] = ()
) -> dict[str, Verdict]:
    running = processes(proc) if proc else []
    _, verdicts, _ = tomcat.inspect(base, running=running, unit_directories=units)
    return by_code(verdicts)


def test_a_plain_installation(tmp_path: Path) -> None:
    found = inspect(build(tmp_path))
    assert len(found) == 19
    for code in ("WEB-01", "WEB-02", "WEB-03", "WEB-05", "WEB-06", "WEB-08", "WEB-10"):
        assert found[code].status is PASS, code
    for code in ("WEB-12", "WEB-13", "WEB-14", "WEB-15", "WEB-17", "WEB-19"):
        assert found[code].status is PASS, code
    assert found["WEB-23"].status is NOT_APPLICABLE
    for code in ("WEB-09", "WEB-11", "WEB-24", "WEB-25"):
        assert found[code].status is REVIEW, code
    assert found["WEB-26"].status is ItemStatus.UNKNOWN  # there is no logs directory


def test_default_administrator_names_fail(tmp_path: Path) -> None:
    users = '<user username="Admin" password="Xk3!vbnq92Lp" roles="manager-gui,admin-gui"/>'
    found = inspect(build(tmp_path, users=users))
    assert found["WEB-01"].status is FAIL
    assert "Admin" in found["WEB-01"].evidence[0]
    users = '<user username="ops-kim" password="Xk3!vbnq92Lp" roles="manager-script"/>'
    assert inspect(build(tmp_path, users=users))["WEB-01"].status is PASS
    # An account without an administrator role does not open the administration pages.
    users = '<user username="tomcat" password="tomcat" roles="tomcat"/>'
    assert inspect(build(tmp_path, users=users))["WEB-01"].status is PASS


def test_weak_administrator_passwords_fail_and_are_never_printed(tmp_path: Path) -> None:
    users = (
        '<user username="ops-kim" password="hunter2" roles="manager-gui"/>'
        '<user username="ops-lee" password="Xk3!vbnq92Lp" roles="manager-gui"/>'
    )
    base = build(tmp_path, users=users)
    info, verdicts, _ = tomcat.inspect(base, running=[], unit_directories=())
    found = by_code(verdicts)
    assert found["WEB-02"].status is FAIL
    assert len(found["WEB-02"].evidence) == 1 and "ops-kim" in found["WEB-02"].evidence[0]
    everything = repr(verdicts) + repr(info)
    assert "hunter2" not in everything
    assert "Xk3!vbnq92Lp" not in everything
    strong = '<user username="ops-lee" password="Xk3!vbnq92Lp" roles="manager-gui"/>'
    assert inspect(build(tmp_path, users=strong))["WEB-02"].status is PASS


@pytest.mark.parametrize(
    ("name", "password", "weak"),
    [
        ("ops", "", True),
        ("ops", "<must-be-changed>", True),
        ("ops", "s3cret", True),
        ("ops", "opsOPS!2027x", True),  # contains the account name
        ("ops", "qwmznxbv", True),  # eight characters, one kind
        ("ops", "Tr4velxq", False),  # eight characters, three kinds
        ("ops", "abcdefghij", True),  # ten characters but one kind
        ("ops", "kwjdnq-utmb", False),  # ten or more, two kinds
        ("ops", "Xk3!vbnq92Lp", False),
        ("ops", "Xk3!1234vbnq", True),  # a run of four
        ("ops", "Xk3!aaaavbnq", True),
        ("ops", "Xk3!dcbavbnq", True),
    ],
)
def test_the_password_rule(name: str, password: str, weak: bool) -> None:
    assert (tomcat.weak_reason(name, password) is not None) is weak


def test_digested_passwords_are_judged_by_algorithm(tmp_path: Path) -> None:
    users = (
        '<user username="ops-kim" password="5f4dcc3b5aa765d61d8327deb882cf99" roles="manager-gui"/>'
    )
    md5 = (
        '<CredentialHandler algorithm="MD5" '
        'className="org.apache.catalina.realm.MessageDigestCredentialHandler"/>'
    )
    sha = md5.replace("MD5", "SHA-512")
    assert inspect(build(tmp_path, users=users, handler=md5))["WEB-02"].status is FAIL
    assert inspect(build(tmp_path, users=users, handler=sha))["WEB-02"].status is PASS


def test_accounts_in_an_external_store_need_review(tmp_path: Path) -> None:
    realm = (
        '<Realm className="org.apache.catalina.realm.DataSourceRealm" dataSourceName="jdbc/auth"/>'
    )
    found = inspect(build(tmp_path, realm=realm))
    assert found["WEB-01"].status is REVIEW
    assert found["WEB-02"].status is REVIEW


def test_the_password_file_mode(tmp_path: Path) -> None:
    base = build(tmp_path)
    (base / "conf" / "tomcat-users.xml").chmod(0o640)
    assert inspect(base)["WEB-03"].status is FAIL
    (base / "conf" / "tomcat-users.xml").chmod(0o400)
    assert inspect(base)["WEB-03"].status is PASS
    (base / "conf" / "tomcat-users.xml").unlink()
    # The configuration names the file, so the accounts are somewhere that was not read.
    assert inspect(base)["WEB-03"].status is ItemStatus.UNKNOWN
    text = (base / "conf" / "server.xml").read_text(encoding="utf-8")
    write(base / "conf" / "server.xml", text.replace('pathname="conf/tomcat-users.xml"', ""))
    assert inspect(base)["WEB-03"].status is NOT_APPLICABLE


def test_cgi_and_ssi_mappings(tmp_path: Path) -> None:
    servlets = (
        "<servlet><servlet-name>cgi</servlet-name>"
        "<servlet-class>org.apache.catalina.servlets.CGIServlet</servlet-class></servlet>"
        "<servlet><servlet-name>ssi</servlet-name>"
        "<servlet-class>org.apache.catalina.ssi.SSIServlet</servlet-class></servlet>"
    )
    # Declared but not mapped: neither is in use.
    found = inspect(build(tmp_path, servlets=servlets))
    assert found["WEB-05"].status is PASS
    assert found["WEB-19"].status is PASS
    assert found["WEB-15"].status is PASS
    mappings = (
        "<servlet-mapping><servlet-name>cgi</servlet-name><url-pattern>/cgi-bin/*</url-pattern></servlet-mapping>"
        "<servlet-mapping><servlet-name>ssi</servlet-name><url-pattern>*.shtml</url-pattern></servlet-mapping>"
    )
    found = inspect(build(tmp_path, servlets=servlets, mappings=mappings))
    assert found["WEB-05"].status is REVIEW
    assert found["WEB-19"].status is FAIL
    assert found["WEB-15"].status is REVIEW
    assert any("/cgi-bin/*" in line for line in found["WEB-05"].evidence)


def test_the_ssi_filter_and_the_invoker(tmp_path: Path) -> None:
    servlets = (
        "<filter><filter-name>ssi</filter-name>"
        "<filter-class>org.apache.catalina.ssi.SSIFilter</filter-class></filter>"
    )
    mappings = (
        "<filter-mapping><filter-name>ssi</filter-name><url-pattern>*.shtml</url-pattern></filter-mapping>"
        "<servlet-mapping><servlet-name>invoker</servlet-name><url-pattern>/servlet/*</url-pattern></servlet-mapping>"
    )
    found = inspect(build(tmp_path, servlets=servlets, mappings=mappings))
    assert found["WEB-19"].status is FAIL
    assert found["WEB-15"].status is FAIL


def test_an_application_can_map_cgi_too(tmp_path: Path) -> None:
    base = build(tmp_path)
    app = WEB % {
        "servlets": "<servlet><servlet-name>legacy</servlet-name>"
        "<servlet-class>org.apache.catalina.servlets.CGIServlet</servlet-class></servlet>",
        "mappings": "<servlet-mapping><servlet-name>legacy</servlet-name>"
        "<url-pattern>/run/*</url-pattern></servlet-mapping>",
    }
    write(base / "webapps" / "shop" / "WEB-INF" / "web.xml", app)
    found = inspect(base)
    assert found["WEB-05"].status is REVIEW
    assert found["WEB-15"].status is PASS  # the item is about conf/web.xml


def test_allow_linking_fails_both_items(tmp_path: Path) -> None:
    base = build(tmp_path)
    write(base / "conf" / "context.xml", '<Context><Resources allowLinking="true"/></Context>')
    found = inspect(base)
    assert found["WEB-06"].status is FAIL
    assert found["WEB-12"].status is FAIL
    old_style = build(tmp_path, context='<Context path="/x" docBase="/srv/x" allowLinking="true"/>')
    assert inspect(old_style)["WEB-12"].status is FAIL
    base = build(tmp_path)
    write(
        base / "webapps" / "shop" / "META-INF" / "context.xml",
        '<Context><Resources allowLinking="TRUE"/></Context>',
    )
    assert inspect(base)["WEB-06"].status is FAIL


def test_post_size(tmp_path: Path) -> None:
    assert inspect(build(tmp_path, connector='maxPostSize="-1"'))["WEB-08"].status is FAIL
    assert inspect(build(tmp_path, connector='maxPostSize="0"'))["WEB-08"].status is REVIEW
    assert inspect(build(tmp_path, connector='maxPostSize="5242880"'))["WEB-08"].status is PASS


def test_the_account_from_a_process_or_a_unit(tmp_path: Path) -> None:
    base = build(tmp_path)
    command = [
        "/usr/bin/java",
        "-Dcatalina.base=/opt/tomcat",
        "org.apache.catalina.startup.Bootstrap",
        "start",
    ]
    assert inspect(base, fake_proc(tmp_path / "a", (7, command, 0)))["WEB-09"].status is FAIL
    assert inspect(base, fake_proc(tmp_path / "b", (7, command, 998)))["WEB-09"].status is PASS
    units = tmp_path / "units"
    write(
        units / "tomcat10.service", "[Service]\nUser=tomcat\nExecStart=/opt/tomcat/bin/startup.sh\n"
    )
    assert inspect(base, units=(str(units),))["WEB-09"].status is PASS
    write(units / "tomcat10.service", "[Service]\nExecStart=/opt/tomcat/bin/startup.sh\n")
    assert inspect(base, units=(str(units),))["WEB-09"].status is FAIL
    assert inspect(base, units=(str(tmp_path / "none"),))["WEB-09"].status is REVIEW


def test_proxy_attributes_need_review(tmp_path: Path) -> None:
    found = inspect(build(tmp_path, connector='proxyName="www.example.test" proxyPort="443"'))
    assert found["WEB-10"].status is REVIEW
    assert 'proxyName="www.example.test"' in found["WEB-10"].evidence[0]


def test_sample_applications_fail_the_path_item(tmp_path: Path) -> None:
    base = build(tmp_path)
    (base / "webapps" / "examples").mkdir()
    (base / "webapps" / "manager").mkdir()
    found = inspect(base)
    assert found["WEB-11"].status is FAIL
    assert any(line.endswith("examples") for line in found["WEB-11"].evidence)
    separate = build(tmp_path / "x", app_base="/srv/apps")
    assert inspect(separate)["WEB-11"].status is PASS
    context = build(tmp_path / "y", context='<Context path="" docBase="/srv/site"/>')
    found = inspect(context)
    assert found["WEB-11"].status is PASS
    assert found["WEB-17"].status is REVIEW


def test_a_packed_sample_war_still_fails_the_path_item(tmp_path: Path) -> None:
    # A sample application that is still a packed WAR (not yet unpacked) is served all the
    # same, so it must not read as "not there". In the default webapps layout a packed
    # docs.war would otherwise only reach REVIEW; detecting it makes the item FAIL.
    base = build(tmp_path)
    (base / "webapps" / "docs.war").write_bytes(b"PK\x03\x04")
    found = inspect(base)
    assert found["WEB-11"].status is FAIL
    assert any(line.endswith("docs.war") for line in found["WEB-11"].evidence)


def test_database_resources_need_a_closed_file(tmp_path: Path) -> None:
    resource = (
        '<Resource name="jdbc/Shop" auth="Container" type="javax.sql.DataSource" username="shop" '
        'password="db-secret-1" url="jdbc:mysql://db.internal:3306/shop"/>'
    )
    base = build(tmp_path, resources=resource)
    _, verdicts, _ = tomcat.inspect(base, running=[], unit_directories=())
    found = by_code(verdicts)
    assert found["WEB-13"].status is FAIL
    assert "db-secret-1" not in repr(verdicts)
    assert "db.internal" not in repr(verdicts)
    assert any('name="jdbc/Shop"' in line for line in found["WEB-13"].evidence)
    (base / "conf" / "server.xml").chmod(0o600)
    assert inspect(base)["WEB-13"].status is PASS


def test_configuration_open_to_others_fails(tmp_path: Path) -> None:
    assert inspect(build(tmp_path, mode=0o644))["WEB-14"].status is FAIL
    assert inspect(build(tmp_path, mode=0o640))["WEB-14"].status is PASS


def test_ldap_digest(tmp_path: Path) -> None:
    realm = (
        '<Realm className="org.apache.catalina.realm.JNDIRealm" '
        'connectionURL="ldap://ldap.internal:389" %s/>'
    )
    assert inspect(build(tmp_path, realm=realm % 'digest="SSHA"'))["WEB-23"].status is FAIL
    assert inspect(build(tmp_path, realm=realm % 'digest="SHA-256"'))["WEB-23"].status is PASS
    found = inspect(build(tmp_path, realm=realm % ""))["WEB-23"]
    assert found.status is REVIEW
    assert not any("ldap.internal" in line for line in found.evidence)


def test_log_directory(tmp_path: Path) -> None:
    base = build(tmp_path)
    logs = base / "logs"
    logs.mkdir(mode=0o750)
    write(logs / "catalina.out", "", mode=0o640)
    assert inspect(base)["WEB-26"].status is PASS
    (logs / "catalina.out").chmod(0o644)
    assert inspect(base)["WEB-26"].status is FAIL


def test_the_version_is_read_from_the_jar(tmp_path: Path) -> None:
    base = build(tmp_path)
    (base / "lib").mkdir()
    with zipfile.ZipFile(base / "lib" / "catalina.jar", "w") as jar:
        jar.writestr(
            "org/apache/catalina/util/ServerInfo.properties",
            "server.info=Apache Tomcat/10.1.99\nserver.number=10.1.99.0\n",
        )
    info, verdicts, _ = tomcat.inspect(base, running=[], unit_directories=())
    assert info.version == "Apache Tomcat/10.1.99"
    assert any("10.1.99" in line for line in by_code(verdicts)["WEB-25"].evidence)


def test_xml_with_a_dtd_is_refused(tmp_path: Path) -> None:
    base = build(tmp_path)
    write(
        base / "conf" / "server.xml",
        '<?xml version="1.0"?><!DOCTYPE Server [<!ENTITY x SYSTEM "file:///etc/passwd">]><Server>&x;</Server>',
    )
    with pytest.raises(tomcat.ConfigError):
        tomcat.inspect(base, running=[], unit_directories=())


def test_a_broken_secondary_file_is_reported_and_the_rest_is_read(tmp_path: Path) -> None:
    base = build(tmp_path)
    write(base / "conf" / "web.xml", "<web-app><servlet></web-app>")
    _, verdicts, problems = tomcat.inspect(base, running=[], unit_directories=())
    assert len(problems) == 1 and "web.xml" in problems[0]
    assert by_code(verdicts)["WEB-01"].status is PASS


def test_finding_the_base_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = build(tmp_path)
    monkeypatch.setenv("CATALINA_BASE", str(base))
    assert tomcat.find_base() == base


UNKNOWN = ItemStatus.UNKNOWN
ADMIN = '<user username="ops-kim" password="Xk3!vbnq92Lp" roles="manager-gui"/>'


def test_an_unreadable_user_file_holds_back_only_the_account_items(tmp_path: Path) -> None:
    base = build(tmp_path, users=ADMIN)
    write(base / "conf" / "tomcat-users.xml", "<tomcat-users><user", 0o600)
    _, verdicts, problems = tomcat.inspect(base, running=[], unit_directories=())
    found = by_code(verdicts)
    assert found["WEB-01"].status is UNKNOWN and found["WEB-02"].status is UNKNOWN
    assert "tomcat-users.xml" in found["WEB-01"].summary
    assert found["WEB-03"].status is PASS  # the mode of the file can still be read
    assert found["WEB-05"].status is PASS and found["WEB-12"].status is PASS
    assert len(problems) == 1


def test_an_unreadable_descriptor_holds_back_the_items_it_decides(tmp_path: Path) -> None:
    base = build(tmp_path)
    write(base / "webapps" / "shop" / "WEB-INF" / "web.xml", "<web-app><servlet>")
    found = inspect(base)
    for code in ("WEB-05", "WEB-19"):
        assert found[code].status is UNKNOWN, code
    # WEB-15 is about conf/web.xml, which was read.
    for code in ("WEB-01", "WEB-12", "WEB-15"):
        assert found[code].status is PASS, code
    # A finding in the part that was read still shows.
    write(
        base / "conf" / "web.xml",
        WEB
        % {
            "servlets": "<servlet><servlet-name>cgi</servlet-name>"
            "<servlet-class>org.apache.catalina.servlets.CGIServlet</servlet-class></servlet>",
            "mappings": "<servlet-mapping><servlet-name>cgi</servlet-name>"
            "<url-pattern>/cgi-bin/*</url-pattern></servlet-mapping>",
        },
    )
    assert inspect(base)["WEB-05"].status is REVIEW


def test_an_unreadable_context_file_holds_back_the_context_items(tmp_path: Path) -> None:
    base = build(tmp_path)
    write(base / "webapps" / "shop" / "META-INF" / "context.xml", "<Context")
    found = inspect(base)
    for code in ("WEB-06", "WEB-12", "WEB-13", "WEB-17"):
        assert found[code].status is UNKNOWN, code
    assert found["WEB-05"].status is PASS


def test_a_war_that_is_not_unpacked_is_a_gap(tmp_path: Path) -> None:
    base = build(tmp_path)
    (base / "webapps" / "shop.war").write_bytes(b"PK")
    _, verdicts, problems = tomcat.inspect(base, running=[], unit_directories=())
    assert by_code(verdicts)["WEB-05"].status is UNKNOWN
    assert any("shop.war" in problem for problem in problems)
    (base / "webapps" / "shop").mkdir()
    assert inspect(base)["WEB-05"].status is PASS


def test_a_document_type_is_read_but_entities_are_refused(tmp_path: Path) -> None:
    legacy = (
        '<?xml version="1.0" encoding="ISO-8859-1"?>\n'
        '<!DOCTYPE web-app PUBLIC "-//Sun Microsystems, Inc.//DTD Web Application 2.3//EN" '
        '"http://java.sun.com/dtd/web-app_2_3.dtd">\n'
        "<web-app><servlet><servlet-name>ssi</servlet-name>"
        "<servlet-class>org.apache.catalina.ssi.SSIServlet</servlet-class></servlet>"
        "<servlet-mapping><servlet-name>ssi</servlet-name><url-pattern>*.shtml</url-pattern>"
        "</servlet-mapping></web-app>"
    )
    base = build(tmp_path)
    write(base / "webapps" / "old" / "WEB-INF" / "web.xml", legacy)
    assert inspect(base)["WEB-19"].status is FAIL

    for text in (
        '<!DOCTYPE web-app [<!ENTITY x SYSTEM "file:///etc/passwd">]><web-app>&x;</web-app>',
        "<!DOCTYPE web-app [ <!ELEMENT web-app ANY> ]><web-app/>",
    ):
        path = write(tmp_path / "x.xml", text)
        with pytest.raises(tomcat.ConfigError, match="entity"):
            tomcat.read_xml(path)


def test_an_encoding_the_parser_cannot_read_is_a_gap_not_a_crash(tmp_path: Path) -> None:
    base = build(tmp_path)
    text = (
        '<?xml version="1.0" encoding="EUC-KR"?>\n'
        "<web-app><display-name>상점</display-name></web-app>"
    )
    path = base / "webapps" / "shop" / "WEB-INF" / "web.xml"
    path.parent.mkdir(parents=True)
    path.write_bytes(text.encode("euc-kr"))
    found = inspect(base)
    assert found["WEB-05"].status in {PASS, UNKNOWN}
    assert found["WEB-01"].status is PASS


def test_roles_given_through_a_group_count(tmp_path: Path) -> None:
    users = (
        '<group groupname="operators" roles="manager-gui"/>'
        '<user username="admin" password="Xk3!vbnq92Lp" groups="operators"/>'
    )
    assert inspect(build(tmp_path, users=users))["WEB-01"].status is FAIL


def test_the_user_file_is_the_one_the_configuration_names(tmp_path: Path) -> None:
    base = build(tmp_path)
    server = (base / "conf" / "server.xml").read_text(encoding="utf-8")
    write(
        base / "conf" / "server.xml", server.replace("conf/tomcat-users.xml", "conf/accounts.xml")
    )
    users = '<user username="admin" password="admin" roles="manager-gui"/>'
    write(base / "conf" / "accounts.xml", USERS % {"users": users}, 0o644)
    found = inspect(base)
    assert found["WEB-01"].status is FAIL
    assert found["WEB-02"].status is FAIL
    assert found["WEB-03"].status is FAIL
    assert "accounts.xml" in found["WEB-03"].evidence[0]


def test_a_digest_on_another_realm_says_nothing_about_the_user_file(tmp_path: Path) -> None:
    realm = (
        '<Realm className="org.apache.catalina.realm.DataSourceRealm" dataSourceName="jdbc/x">'
        '<CredentialHandler className="org.apache.catalina.realm.MessageDigestCredentialHandler"'
        ' algorithm="SHA-512"/></Realm>'
    )
    users = '<user username="ops-kim" password="hunter2" roles="manager-gui"/>'
    assert inspect(build(tmp_path, users=users, realm=realm))["WEB-02"].status is FAIL


def test_host_defaults_and_outside_applications_are_read(tmp_path: Path) -> None:
    base = build(tmp_path)
    write(
        base / "conf" / "Catalina" / "localhost" / "context.xml.default",
        '<Context><Resources allowLinking="true"/></Context>',
    )
    assert inspect(base)["WEB-12"].status is FAIL

    base = build(tmp_path / "second")
    outside = tmp_path / "srv" / "shop"
    write(
        outside / "WEB-INF" / "web.xml",
        "<web-app><servlet><servlet-name>cgi</servlet-name>"
        "<servlet-class>org.apache.catalina.servlets.CGIServlet</servlet-class></servlet>"
        "<servlet-mapping><servlet-name>cgi</servlet-name><url-pattern>/cgi/*</url-pattern>"
        "</servlet-mapping></web-app>",
    )
    write(base / "conf" / "Catalina" / "localhost" / "shop.xml", f'<Context docBase="{outside}"/>')
    verdict = inspect(base)["WEB-05"]
    assert verdict.status is REVIEW
    assert str(outside) in verdict.evidence[0]


@pytest.mark.parametrize(
    ("app_base", "context", "expected"),
    [
        ("webapps", "", REVIEW),
        ("./webapps", "", REVIEW),
        ("webapps/", "", REVIEW),
        ("/srv/apps", "", PASS),
        ("webapps", '<Context path="" docBase="/srv/site/root"/>', PASS),
        ("webapps", '<Context path="/shop" docBase="/srv/site/shop"/>', REVIEW),
    ],
)
def test_the_application_path_has_to_be_set_apart(
    tmp_path: Path, app_base: str, context: str, expected: ItemStatus
) -> None:
    base = build(tmp_path, app_base=app_base, context=context)
    assert inspect(base)["WEB-11"].status is expected
    absolute = build(tmp_path / "second", app_base=str(tmp_path / "second" / "tomcat" / "webapps"))
    assert inspect(absolute)["WEB-11"].status is REVIEW


def test_a_realm_that_connects_to_a_database_is_connection_information(tmp_path: Path) -> None:
    realm = (
        '<Realm className="org.apache.catalina.realm.JDBCRealm" driverName="org.h2.Driver"'
        ' connectionURL="jdbc:h2:mem:x" connectionName="sa" connectionPassword="Sup3rS3cret"/>'
    )
    base = build(tmp_path, realm=realm, mode=0o644)
    info, verdicts, problems = tomcat.inspect(base, running=[], unit_directories=())
    found = by_code(verdicts)
    assert found["WEB-13"].status is FAIL
    assert "Sup3rS3cret" not in repr(verdicts) + repr(info) + repr(problems)
    assert inspect(build(tmp_path / "second", realm=realm, mode=0o600))["WEB-13"].status is PASS


def test_resource_sets_are_listed_as_mapped_paths(tmp_path: Path) -> None:
    base = build(tmp_path)
    write(
        base / "webapps" / "shop" / "META-INF" / "context.xml",
        '<Context><Resources><PreResources base="/data/files" webAppMount="/files"'
        ' className="org.apache.catalina.webresources.DirResourceSet"/></Resources></Context>',
    )
    verdict = inspect(base)["WEB-17"]
    assert verdict.status is REVIEW
    assert "/data/files" in verdict.evidence[0]


def test_systemd_drop_ins_and_numeric_users_are_read(tmp_path: Path) -> None:
    base = build(tmp_path)
    units = tmp_path / "units"
    write(units / "tomcat10.service", "[Service]\nUser=tomcat\nExecStart=/x\n")
    assert inspect(base, units=(str(units),))["WEB-09"].status is PASS
    write(units / "tomcat10.service.d" / "override.conf", "[Service]\nUser=0\n")
    assert inspect(base, units=(str(units),))["WEB-09"].status is FAIL
    write(units / "tomcat10.service.d" / "override.conf", "[Service]\nUser=root\n")
    assert inspect(base, units=(str(units),))["WEB-09"].status is FAIL


def test_more_log_files_than_are_looked_at_is_not_a_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = build(tmp_path)
    logs = base / "logs"
    logs.mkdir(mode=0o750)
    for number in range(4):
        write(logs / f"access.{number}.log", "")
    assert inspect(base)["WEB-26"].status is PASS
    monkeypatch.setattr(tomcat, "MAX_LOG_FILES", 3)
    assert inspect(base)["WEB-26"].status is UNKNOWN
    (logs / "access.0.log").chmod(0o644)
    assert inspect(base)["WEB-26"].status is FAIL


def server_text(base: Path) -> str:
    return (base / "conf" / "server.xml").read_text(encoding="utf-8")


def test_catalina_properties_in_paths_are_filled_in(tmp_path: Path) -> None:
    users = '<user username="tomcat" password="tomcat" roles="manager-gui"/>'
    base = build(tmp_path, users=users, app_base="${catalina.base}/webapps")
    text = server_text(base).replace(
        'pathname="conf/tomcat-users.xml"', 'pathname="${catalina.base}/conf/tomcat-users.xml"'
    )
    write(base / "conf" / "server.xml", text)
    (base / "webapps" / "docs").mkdir()
    found = inspect(base)
    assert found["WEB-01"].status is FAIL and found["WEB-02"].status is FAIL
    assert found["WEB-03"].status is PASS
    assert found["WEB-11"].status is FAIL  # the docs application is found under the appBase


def test_a_path_with_an_unknown_property_is_a_gap(tmp_path: Path) -> None:
    base = build(tmp_path, app_base="${apps.dir}/webapps")
    text = server_text(base).replace("conf/tomcat-users.xml", "${users.dir}/users.xml")
    write(base / "conf" / "server.xml", text)
    found = inspect(base)
    for code in ("WEB-01", "WEB-02", "WEB-03", "WEB-05", "WEB-11", "WEB-14", "WEB-19"):
        assert found[code].status is UNKNOWN, code


def test_a_named_user_file_that_is_missing_is_a_gap(tmp_path: Path) -> None:
    base = build(tmp_path)
    write(base / "conf" / "server.xml", server_text(base).replace("tomcat-users", "accounts"))
    found = inspect(base)
    for code in ("WEB-01", "WEB-02", "WEB-03"):
        assert found[code].status is UNKNOWN, code
    assert "accounts.xml" in found["WEB-03"].summary


def test_only_the_root_application_moves_the_path_item(tmp_path: Path) -> None:
    base = build(tmp_path)
    host = base / "conf" / "Catalina" / "localhost"
    write(host / "app.xml", '<Context docBase="/srv/app"/>')
    assert inspect(base)["WEB-11"].status is REVIEW
    (tmp_path / "root").mkdir()
    write(host / "ROOT.xml", f'<Context docBase="{tmp_path / "root"}"/>')
    assert inspect(base)["WEB-11"].status is PASS


def test_a_doc_base_that_is_not_an_unpacked_directory_is_a_gap(tmp_path: Path) -> None:
    for name, doc_base in (("war", "/srv/apps/shop.war"), ("gone", "/srv/no-such-directory")):
        base = build(tmp_path / name)
        write(
            base / "conf" / "Catalina" / "localhost" / "shop.xml",
            f'<Context docBase="{doc_base}"/>',
        )
        found = inspect(base)
        for code in ("WEB-05", "WEB-06", "WEB-12", "WEB-19"):
            assert found[code].status is UNKNOWN, (name, code)
        assert found["WEB-15"].status is PASS


def test_a_plain_value_under_a_digest_setting_is_judged_as_a_password(tmp_path: Path) -> None:
    handler = (
        '<CredentialHandler className="org.apache.catalina.realm.MessageDigestCredentialHandler"'
        ' algorithm="SHA-256"/>'
    )
    weak = '<user username="ops-kim" password="tomcat" roles="manager-gui"/>'
    verdict = inspect(build(tmp_path, users=weak, handler=handler))["WEB-02"]
    assert verdict.status is FAIL
    assert "tomcat" not in " ".join(verdict.evidence).replace("ops-kim", "")
    digest = "a" * 64
    stored = f'<user username="ops-kim" password="{digest}" roles="manager-gui"/>'
    assert inspect(build(tmp_path, users=stored, handler=handler))["WEB-02"].status is PASS
    salted = '<user username="ops-kim" password="ab12$1000$cd34ef" roles="manager-gui"/>'
    assert inspect(build(tmp_path, users=salted, handler=handler))["WEB-02"].status is PASS


def test_a_servlet_declared_globally_and_mapped_by_an_application_is_found(
    tmp_path: Path,
) -> None:
    servlets = (
        "<servlet><servlet-name>ssi</servlet-name>"
        "<servlet-class>org.apache.catalina.ssi.SSIServlet</servlet-class></servlet>"
        "<servlet><servlet-name>cgi</servlet-name>"
        "<servlet-class>org.apache.catalina.servlets.CGIServlet</servlet-class></servlet>"
    )
    base = build(tmp_path, servlets=servlets)
    found = inspect(base)
    assert found["WEB-05"].status is PASS and found["WEB-19"].status is PASS
    write(
        base / "webapps" / "shop" / "WEB-INF" / "web.xml",
        "<web-app><servlet-mapping><servlet-name>ssi</servlet-name>"
        "<url-pattern>*.shtml</url-pattern></servlet-mapping>"
        "<servlet-mapping><servlet-name>cgi</servlet-name>"
        "<url-pattern>/cgi-bin/*</url-pattern></servlet-mapping></web-app>",
    )
    found = inspect(base)
    assert found["WEB-05"].status is REVIEW and found["WEB-19"].status is FAIL


def test_an_unreadable_context_file_may_hide_an_ldap_realm(tmp_path: Path) -> None:
    base = build(tmp_path)
    write(base / "webapps" / "shop" / "META-INF" / "context.xml", "<Context><Realm")
    assert inspect(base)["WEB-23"].status is UNKNOWN
    write(
        base / "webapps" / "shop" / "META-INF" / "context.xml",
        '<Context><Realm className="org.apache.catalina.realm.JNDIRealm" digest="MD5"/></Context>',
    )
    assert inspect(base)["WEB-23"].status is FAIL


def test_access_logs_and_context_files_are_found_wherever_they_are_set(tmp_path: Path) -> None:
    base = build(tmp_path)
    (base / "logs").mkdir(mode=0o750)
    elsewhere = tmp_path / "elsewhere"
    write(elsewhere / "access.log", "", mode=0o666)
    write(
        base / "conf" / "context.xml",
        '<Context><Valve className="org.apache.catalina.valves.AccessLogValve"'
        f' directory="{elsewhere}"/></Context>',
    )
    assert inspect(base)["WEB-26"].status is FAIL

    base = build(tmp_path / "second")
    text = server_text(base).replace(
        '<Host name="localhost"', '<Host xmlBase="ctx" name="localhost"'
    )
    write(base / "conf" / "server.xml", text)
    write(base / "ctx" / "shop.xml", '<Context><Resources allowLinking="true"/></Context>')
    found = inspect(base)
    assert found["WEB-06"].status is FAIL and found["WEB-12"].status is FAIL


def test_the_unit_user_is_read_with_spaces_around_the_sign(tmp_path: Path) -> None:
    units = tmp_path / "units"
    write(units / "tomcat.service", "[Service]\nUser = tomcat\n")
    assert inspect(build(tmp_path), units=(str(units),))["WEB-09"].status is PASS


def test_a_broken_archive_costs_only_the_version(tmp_path: Path) -> None:
    base = build(tmp_path)
    jar = base / "lib" / "catalina.jar"
    jar.parent.mkdir()
    with zipfile.ZipFile(jar, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("org/apache/catalina/util/ServerInfo.properties", "server.info=x" * 500)
    data = bytearray(jar.read_bytes())
    start = data.index(b"ServerInfo.properties") + len(b"ServerInfo.properties")
    data[start + 2 : start + 12] = b"\xff" * 10  # damage the compressed stream
    jar.write_bytes(bytes(data))
    info, verdicts, _ = tomcat.inspect(base, running=[], unit_directories=())
    assert info.version is None
    assert by_code(verdicts)["WEB-25"].status is REVIEW
    assert by_code(verdicts)["WEB-01"].status is PASS


def test_entities_are_refused_in_a_utf16_file_too(tmp_path: Path) -> None:
    text = '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>'
    path = tmp_path / "x.xml"
    path.write_bytes(text.encode("utf-16"))
    with pytest.raises(tomcat.ConfigError, match="entity"):
        tomcat.read_xml(path)


def test_a_file_this_account_may_not_look_at_is_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = build(tmp_path, users=ADMIN)
    real = tomcat.os.stat

    def stat(path: object, *args: object, **kwargs: object) -> object:
        if str(path).endswith("tomcat-users.xml"):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(tomcat.os, "stat", stat)
    found = inspect(base)
    for code in ("WEB-01", "WEB-02", "WEB-03"):
        assert found[code].status is UNKNOWN, code
    assert found["WEB-05"].status is PASS

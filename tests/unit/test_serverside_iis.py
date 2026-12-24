"""``webposture inspect`` on IIS: the XML it reads and the guide items it decides."""

from __future__ import annotations

from pathlib import Path

import pytest
from serverside_helpers import by_code, write

from webposture.serverside import iis
from webposture.serverside.iis import ConfigError
from webposture.serverside.model import ItemStatus, Verdict

FAIL, PASS, REVIEW = ItemStatus.FAIL, ItemStatus.PASS, ItemStatus.REVIEW
UNKNOWN = ItemStatus.UNKNOWN


def config(
    *,
    isapi: str = 'notListedIsapisAllowed="false" notListedCgisAllowed="false"',
    identity: str = "ApplicationPoolIdentity",
    physical: str = r"C:\sites\app",
    double_escaping: str = "false",
    request_limits: str = '<requestLimits maxAllowedContentLength="10485760" />',
    filtering_extra: str = "",
    handlers: str = "<handlers />",
    proxy: str = "",
) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="DefaultAppPool">
        <processModel identityType="{identity}" />
      </add>
    </applicationPools>
    <sites>
      <site name="Default Web Site" id="1">
        <application path="/">
          <virtualDirectory path="/" physicalPath="{physical}" />
        </application>
      </site>
    </sites>
  </system.applicationHost>
  <system.webServer>
    <security>
      <isapiCgiRestriction {isapi} />
      <requestFiltering allowDoubleEscaping="{double_escaping}">
        {request_limits}
        {filtering_extra}
      </requestFiltering>
    </security>
    {handlers}
    {proxy}
  </system.webServer>
</configuration>
"""


def inspect(
    tmp_path: Path, text: str, *, name: str = "applicationHost.config"
) -> dict[str, Verdict]:
    _info, verdicts, _problems = iis.inspect(write(tmp_path / name, text))
    return by_code(verdicts)


# --- the whole read ----------------------------------------------------------------------


def test_a_plain_installation(tmp_path: Path) -> None:
    found = inspect(tmp_path, config())
    # Every IIS-targeted item gets a verdict, and none is a crash.
    assert set(found) == {
        "WEB-02", "WEB-03", "WEB-05", "WEB-06", "WEB-08", "WEB-09", "WEB-10", "WEB-11",
        "WEB-12", "WEB-13", "WEB-14", "WEB-15", "WEB-19", "WEB-24", "WEB-25", "WEB-26",
    }  # fmt: skip
    assert all(v.server.value == "iis" for v in found.values())


def test_a_directory_is_read_as_well_as_a_file(tmp_path: Path) -> None:
    write(tmp_path / "iis" / "applicationHost.config", config())
    info, verdicts, _ = iis.inspect(tmp_path / "iis")
    assert by_code(verdicts)["WEB-05"].status is PASS
    assert info.config.endswith("applicationHost.config")


def test_an_unparseable_main_file_cannot_be_judged(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        iis.inspect(write(tmp_path / "applicationHost.config", "<configuration><oops"))


# --- the items it decides ----------------------------------------------------------------


def test_unlisted_isapi_cgi_allowed_fails(tmp_path: Path) -> None:
    found = inspect(tmp_path, config(isapi='notListedIsapisAllowed="true"'))
    assert found["WEB-05"].status is FAIL
    assert "notListedIsapisAllowed" in " ".join(found["WEB-05"].evidence)


def test_unlisted_isapi_cgi_blocked_passes(tmp_path: Path) -> None:
    assert inspect(tmp_path, config())["WEB-05"].status is PASS


def test_double_escaping_allowed_fails(tmp_path: Path) -> None:
    assert inspect(tmp_path, config(double_escaping="true"))["WEB-06"].status is FAIL


def test_a_high_privilege_pool_fails_and_the_identity_is_shown(tmp_path: Path) -> None:
    found = inspect(tmp_path, config(identity="LocalSystem"))
    assert found["WEB-09"].status is FAIL
    assert "LocalSystem" in " ".join(found["WEB-09"].evidence)


def test_a_low_privilege_pool_passes(tmp_path: Path) -> None:
    assert inspect(tmp_path, config(identity="ApplicationPoolIdentity"))["WEB-09"].status is PASS


def test_the_default_root_needs_review(tmp_path: Path) -> None:
    found = inspect(tmp_path, config(physical=r"%SystemDrive%\inetpub\wwwroot"))
    assert found["WEB-11"].status is REVIEW


def test_a_path_of_its_own_passes(tmp_path: Path) -> None:
    assert inspect(tmp_path, config(physical=r"D:\apps\shop"))["WEB-11"].status is PASS


def test_weakened_request_filtering_fails(tmp_path: Path) -> None:
    weakened = config(
        filtering_extra=(
            '<fileExtensions><add fileExtension=".config" allowed="true" /></fileExtensions>'
            '<hiddenSegments><remove segment="web.config" /></hiddenSegments>'
        )
    )
    assert inspect(tmp_path, weakened)["WEB-13"].status is FAIL


def test_a_proxy_that_is_on_needs_review(tmp_path: Path) -> None:
    found = inspect(tmp_path, config(proxy='<proxy enabled="true" />'))
    assert found["WEB-10"].status is REVIEW


def test_an_ssi_handler_needs_review(tmp_path: Path) -> None:
    handlers = '<handlers><add name="SSINC-stm" path="*.stm" verb="GET" /></handlers>'
    assert inspect(tmp_path, config(handlers=handlers))["WEB-19"].status is REVIEW


def test_a_removed_script_mapping_needs_review(tmp_path: Path) -> None:
    handlers = '<handlers><add name="htr" path="*.htr" verb="GET" /></handlers>'
    assert inspect(tmp_path, config(handlers=handlers))["WEB-15"].status is REVIEW


def test_logging_is_unknown_when_the_config_says_nothing(tmp_path: Path) -> None:
    assert inspect(tmp_path, config())["WEB-26"].status is UNKNOWN


def test_logging_with_a_directory_needs_review(tmp_path: Path) -> None:
    text = config().replace(
        '<application path="/">',
        '<logFile directory="D:\\logs" /><application path="/">',
    )
    found = inspect(tmp_path, text)
    assert found["WEB-26"].status is REVIEW
    assert "D:\\logs" in " ".join(found["WEB-26"].evidence)


# --- the review items that rest on Windows, not these files ------------------------------


@pytest.mark.parametrize("code", ["WEB-02", "WEB-03", "WEB-12", "WEB-14", "WEB-24", "WEB-25"])
def test_items_that_live_outside_the_config_need_review(tmp_path: Path, code: str) -> None:
    assert inspect(tmp_path, config())[code].status is REVIEW


# --- a site's web.config can override, so a server-wide pass is held back ------------------


def test_an_overridable_pass_is_a_review_when_no_web_config_is_read(tmp_path: Path) -> None:
    # No web.config beside applicationHost.config: the server-wide pass could be overridden.
    found = inspect(tmp_path, config())
    for code in ("WEB-06", "WEB-08", "WEB-13", "WEB-15", "WEB-19"):
        assert found[code].status is REVIEW, code


WEB_CONFIG = """<?xml version="1.0" encoding="UTF-8"?>
<configuration><system.webServer><security>
  <requestFiltering allowDoubleEscaping="false">
    <requestLimits maxAllowedContentLength="10485760" />
  </requestFiltering>
</security><handlers /></system.webServer></configuration>"""


def test_a_site_whose_own_web_config_is_read_lets_an_overridable_item_pass(tmp_path: Path) -> None:
    # The site's physical path resolves and holds its web.config, so the site is accounted
    # for and a server-wide pass can be trusted.
    site_root = tmp_path / "siteroot"
    write(site_root / "web.config", WEB_CONFIG)
    write(tmp_path / "applicationHost.config", config(physical=str(site_root)))
    found = by_code(iis.inspect(tmp_path)[1])
    assert found["WEB-06"].status is PASS
    assert found["WEB-08"].status is PASS
    assert found["WEB-13"].status is PASS


def test_a_pass_is_not_trusted_when_one_sites_web_config_is_unread(tmp_path: Path) -> None:
    # Two sites: the first's web.config is read, the second's physical path does not resolve.
    # The second could override the setting, so the server-wide pass is only "needs review".
    read_root = tmp_path / "read"
    write(read_root / "web.config", WEB_CONFIG)
    text = config(physical=str(read_root)).replace(
        "</sites>",
        '<site name="Other" id="2"><application path="/">'
        '<virtualDirectory path="/" physicalPath="C:\\elsewhere\\site2" />'
        "</application></site></sites>",
    )
    write(tmp_path / "applicationHost.config", text)
    found = by_code(iis.inspect(tmp_path)[1])
    for code in ("WEB-06", "WEB-08", "WEB-13"):
        assert found[code].status is REVIEW, code


def test_an_unparseable_web_config_is_a_gap_that_holds_back_a_pass(tmp_path: Path) -> None:
    site_root = tmp_path / "siteroot"
    write(site_root / "web.config", "<configuration><system.webServer")
    write(tmp_path / "applicationHost.config", config(physical=str(site_root)))
    _info, verdicts, problems = iis.inspect(tmp_path)
    assert problems  # the web.config failure is reported
    found = by_code(verdicts)
    # A gap holds every server-wide pass back to "could not check".
    assert found["WEB-05"].status is UNKNOWN


# --- the review's findings: regressions it would have caught -----------------------------


def test_removing_the_config_deny_fails_web_13(tmp_path: Path) -> None:
    # The default deny of .config can be undone by removing it, not only by adding it back.
    weakened = config(
        filtering_extra='<fileExtensions><remove fileExtension=".config" /></fileExtensions>'
    )
    assert inspect(tmp_path, weakened)["WEB-13"].status is FAIL


def test_a_weakening_in_a_second_security_block_is_still_caught(tmp_path: Path) -> None:
    # A benign requestFiltering followed by a weakened one must not hide behind the first.
    text = config().replace(
        "</security>",
        '</security><security><requestFiltering allowDoubleEscaping="true" /></security>',
    )
    assert inspect(tmp_path, text)["WEB-06"].status is FAIL


def test_a_specific_user_pool_needs_review(tmp_path: Path) -> None:
    found = inspect(tmp_path, config(identity="SpecificUser"))
    assert found["WEB-09"].status is REVIEW
    assert "SpecificUser" in " ".join(found["WEB-09"].evidence)


def test_a_doctype_is_refused(tmp_path: Path) -> None:
    # A DOCTYPE is the way in for XXE and entity-expansion; the reader refuses it outright.
    doctype = '<?xml version="1.0"?>\n<!DOCTYPE configuration [<!ENTITY x "y">]>\n' + config()
    with pytest.raises(ConfigError):
        iis.inspect(write(tmp_path / "applicationHost.config", doctype))


def test_an_empty_configuration_does_not_crash(tmp_path: Path) -> None:
    found = inspect(tmp_path, "<configuration />")
    assert found["WEB-09"].status is REVIEW  # no pools
    assert found["WEB-11"].status is REVIEW  # no sites
    assert found["WEB-26"].status is UNKNOWN  # no logging config

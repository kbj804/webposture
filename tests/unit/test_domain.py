import pytest

from webposture.ownership.domain import InvalidDomainError, parse_target


@pytest.mark.parametrize(
    ("raw", "host", "domain"),
    [
        ("example.com", "example.com", "example.com"),
        ("WWW.Example.COM.", "www.example.com", "example.com"),
        ("api.shop.example.co.kr", "api.shop.example.co.kr", "example.co.kr"),
        ("https://www.example.com/path?q=1", "www.example.com", "example.com"),
        ("한국.kr", "xn--3e0b707e.kr", "xn--3e0b707e.kr"),
        ("me.github.io", "me.github.io", "me.github.io"),
    ],
)
def test_parse_target(raw: str, host: str, domain: str) -> None:
    target = parse_target(raw)
    assert (target.host, target.domain) == (host, domain)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "co.kr",  # a public suffix is nobody's domain
        "com",
        "github.io",  # private suffix: also not registrable by one owner
        "localhost",
        "127.0.0.1",
        "10.0.0.5",
        "[::1]",
        "exa mple.com",
        "-bad.example.com",
        "example.com:8443",
        "example.com/path",
    ],
)
def test_parse_target_rejects(raw: str) -> None:
    with pytest.raises(InvalidDomainError):
        parse_target(raw)

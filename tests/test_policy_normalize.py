import pytest

from mcpgw.policy import normalize as n


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("/srv/files/a.txt", "/srv/files/a.txt"),
        ("/srv/files/../../etc/passwd", "/etc/passwd"),
        ("/srv/files/./x//y", "/srv/files/x/y"),
        ("/srv/files/%2e%2e/%2e%2e/etc/passwd", "/etc/passwd"),
        ("/srv/files/%252e%252e/x", "/srv/x"),  # double encoding
        ("\\srv\\files\\..\\..\\etc", "/etc"),
        ("//srv/files", "/srv/files"),
        ("／srv／files／．．／etc", "/srv/etc"),  # full-width characters
        ("/srv/fi​les/a", "/srv/files/a"),  # zero-width space
        ("a/../..", ".."),
        ("", ""),
    ],
)
def test_path_normalisation(raw: str, expected: str) -> None:
    assert n.path(raw) == expected


@pytest.mark.parametrize("raw", ["/srv/a\x00.txt", "/srv/a%00.txt", "%25252525252e"])
def test_path_rejects_nul_and_endless_encoding(raw: str) -> None:
    with pytest.raises(n.Suspicious):
        n.path(raw)


def test_is_under_resolves_before_comparing() -> None:
    assert n.is_under("/srv/files/a/b", "/srv/files")
    assert n.is_under("/srv/files", "/srv/files/")
    assert not n.is_under("/srv/files/../secret", "/srv/files")
    assert not n.is_under("/srv/files-evil/x", "/srv/files")  # sibling with the same prefix string
    assert not n.is_under("/srv/files/%2e%2e/secret", "/srv/files")


def test_url_parsing_and_userinfo_flag() -> None:
    u = n.url("HTTPS://Docs.Example.test:8443/a?b=c")
    assert (u.scheme, u.host, u.port, u.has_userinfo) == ("https", "docs.example.test", 8443, False)
    assert n.url("http://good.test@evil.test/").host == "evil.test"
    assert n.url("http://good.test@evil.test/").has_userinfo
    assert n.url("http://evil.test./").host == "evil.test"  # trailing dot
    assert n.url("http://ｅｖｉｌ.test/").host == "evil.test"  # full-width letters


@pytest.mark.parametrize("raw", ["not a url", "http://", "http://evil.test\\@good.test/", "http://h:99999/"])
def test_url_rejects_oddities(raw: str) -> None:
    with pytest.raises(n.Suspicious):
        n.url(raw)


def test_host_matching() -> None:
    assert n.host_matches("a.example.test", ["*.example.test"])
    assert not n.host_matches("example.test", ["*.example.test"])
    assert not n.host_matches("evilexample.test", ["*.example.test"])
    assert n.host_matches("example.test", ["example.test"])

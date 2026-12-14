"""M2: token checks, table-driven. Each row is one way a captured or forged token can fail."""

import pytest

from mcpgw.auth.tokens import JwtVerifier, Signer, TokenRejected

AUD = "http://gw.test/mcp"
NOW = 1_800_000_000.0


def setup() -> tuple[Signer, JwtVerifier]:
    s = Signer(issuer="http://as.test")
    return s, JwtVerifier(audience=AUD, issuers={s.issuer: {s.kid: s.public_key}}, required_scopes=["mcp"])


def tok(s: Signer, **kw):  # type: ignore[no-untyped-def]
    base = dict(subject="alice", client_id="agent-1", audience=AUD, scopes=["mcp"], now=NOW)
    return s.issue(**{**base, **kw})


def test_valid_token_is_accepted_and_carries_identity() -> None:
    s, v = setup()
    claims = v.check(tok(s), now=NOW + 10)
    assert claims["sub"] == "alice" and claims["client_id"] == "agent-1"


@pytest.mark.parametrize(
    ("make", "at", "reason"),
    [
        (lambda s: tok(s), NOW + 301 + 5, "expired"),
        (lambda s: tok(s, audience="http://other.test/mcp"), NOW, "audience"),
        (lambda s: tok(s, scopes=[]), NOW, "scope"),
        (lambda s: tok(s, lifetime=7200), NOW, "lifetime too long"),
        (lambda s: tok(s, now=NOW + 600), NOW, "not yet valid"),
        (
            lambda s: Signer(issuer=s.issuer, kid=s.kid).issue(
                subject="a", client_id="c", audience=AUD, scopes=["mcp"], now=NOW
            ),
            NOW,
            "invalid",
        ),
        (
            lambda s: Signer(issuer="http://evil.test").issue(
                subject="a", client_id="c", audience=AUD, scopes=["mcp"], now=NOW
            ),
            NOW,
            "unknown issuer",
        ),
        (
            lambda s: Signer(issuer=s.issuer).issue(subject="a", client_id="c", audience=AUD, scopes=["mcp"], now=NOW),
            NOW,
            "unknown key",
        ),
        (lambda s: "not.a.jwt", NOW, "malformed"),
        (lambda s: tok(s)[:-4] + "AAAA", NOW, "invalid"),
    ],
)
def test_bad_tokens_are_rejected(make, at, reason) -> None:  # type: ignore[no-untyped-def]
    s, v = setup()
    with pytest.raises(TokenRejected, match=reason):
        v.check(make(s), now=at)


def test_alg_none_is_rejected() -> None:
    import base64
    import json

    s, v = setup()
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    forged = b({"alg": "none", "kid": s.kid}) + "." + b({"iss": s.issuer, "aud": AUD, "sub": "root"}) + "."
    with pytest.raises(TokenRejected, match="algorithm"):
        v.check(forged, now=NOW)


def test_one_time_token_works_once_and_revoked_token_never() -> None:
    s, v = setup()
    t = tok(s, one_time=True)
    v.check(t, now=NOW)
    with pytest.raises(TokenRejected, match="replayed"):
        v.check(t, now=NOW + 1)
    t2 = tok(s)
    jti = v.check(t2, now=NOW)["jti"]
    v.revoke(jti, NOW + 400)
    with pytest.raises(TokenRejected, match="revoked"):
        v.check(t2, now=NOW + 1)


async def test_verify_token_returns_none_and_records_reason() -> None:
    s, v = setup()
    assert await v.verify_token("garbage") is None
    assert v.rejections[-1] == "malformed"
    got = await v.verify_token(s.issue(subject="a", client_id="c", audience=AUD, scopes=["mcp"]))
    assert got is not None and got.subject == "a" and got.resource == AUD

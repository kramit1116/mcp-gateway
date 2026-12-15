"""Access tokens: short-lived JWTs signed with Ed25519 (EdDSA), and their verification.

The verifier is the gateway's gate. It accepts a token only if the signature is valid, the issuer is configured,
the audience is exactly this gateway's resource URL (RFC 8707), the token is not expired or not yet valid, it was not
revoked, and, for one-time tokens, it has not been seen before.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from mcp.server.auth.provider import AccessToken

DEFAULT_LIFETIME = 300  # seconds
ALGORITHM = "EdDSA"
CLOCK_SKEW = 5  # seconds of leeway on exp and nbf


@dataclass
class Signer:
    """Issues tokens for one issuer. `kid` lets verifiers pick the key after a rotation."""

    issuer: str
    key: Ed25519PrivateKey = field(default_factory=Ed25519PrivateKey.generate)
    kid: str = field(default_factory=lambda: uuid.uuid4().hex[:8])

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self.key.public_key()

    def issue(
        self,
        *,
        subject: str,
        client_id: str,
        audience: str,
        scopes: list[str] | None = None,
        lifetime: int = DEFAULT_LIFETIME,
        one_time: bool = False,
        now: float | None = None,
        extra: dict[str, Any] | None = None,
    ) -> str:
        issued = int(time.time() if now is None else now)
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "sub": subject,
            "client_id": client_id,
            "aud": audience,
            "scope": " ".join(scopes or []),
            "iat": issued,
            "nbf": issued,
            "exp": issued + lifetime,
            "jti": uuid.uuid4().hex,
        }
        if one_time:
            claims["otu"] = True
        claims.update(extra or {})
        return jwt.encode(claims, self.key, algorithm=ALGORITHM, headers={"kid": self.kid})


class TokenRejected(Exception):
    """The reason is for logs and tests; the HTTP client only ever sees 401."""


class JwtVerifier:
    """Implements the SDK's `TokenVerifier`. Keys are given per issuer, by key id."""

    def __init__(
        self,
        *,
        audience: str,
        issuers: dict[str, dict[str, Ed25519PublicKey]],
        required_scopes: list[str] | None = None,
        max_lifetime: int = 3600,
    ) -> None:
        self.audience = audience
        self.issuers = issuers
        self.required_scopes = required_scopes or []
        self.max_lifetime = max_lifetime
        self._revoked: dict[str, float] = {}  # jti -> exp
        self._seen_one_time: dict[str, float] = {}
        self.rejections: list[str] = []  # reasons, newest last (bounded); exposed to tests and metrics

    def revoke(self, jti: str, until: float) -> None:
        self._revoked[jti] = until

    def _prune(self, now: float) -> None:
        for table in (self._revoked, self._seen_one_time):
            for jti in [j for j, exp in table.items() if exp < now]:
                del table[jti]

    def check(self, token: str, now: float | None = None) -> dict[str, Any]:
        """Return the claims of a valid token or raise `TokenRejected`."""
        now = time.time() if now is None else now
        try:
            header = jwt.get_unverified_header(token)
            unverified = jwt.decode(token, options={"verify_signature": False})
        except jwt.PyJWTError as e:
            raise TokenRejected("malformed") from e
        if header.get("alg") != ALGORITHM:
            raise TokenRejected("algorithm")
        issuer = unverified.get("iss")
        keys = self.issuers.get(issuer) if isinstance(issuer, str) else None
        if keys is None:
            raise TokenRejected("unknown issuer")
        key = keys.get(str(header.get("kid")))
        if key is None:
            raise TokenRejected("unknown key")
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key,
                algorithms=[ALGORITHM],
                audience=self.audience,
                issuer=issuer,
                leeway=CLOCK_SKEW,
                options={
                    "require": ["exp", "iat", "nbf", "aud", "iss", "sub", "jti"],
                    "verify_exp": False,
                    "verify_nbf": False,
                    "verify_iat": False,
                },
            )
        except jwt.InvalidAudienceError as e:
            raise TokenRejected("audience") from e
        except jwt.PyJWTError as e:
            raise TokenRejected("invalid") from e
        if claims["exp"] + CLOCK_SKEW < now:
            raise TokenRejected("expired")
        if claims["nbf"] - CLOCK_SKEW > now:
            raise TokenRejected("not yet valid")
        if claims["exp"] - claims["iat"] > self.max_lifetime:
            raise TokenRejected("lifetime too long")
        self._prune(now)
        jti = claims["jti"]
        if jti in self._revoked:
            raise TokenRejected("revoked")
        if claims.get("otu"):
            if jti in self._seen_one_time:
                raise TokenRejected("replayed")
            self._seen_one_time[jti] = claims["exp"] + CLOCK_SKEW
        scopes = str(claims.get("scope", "")).split()
        if not set(self.required_scopes) <= set(scopes):
            raise TokenRejected("scope")
        return claims

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            claims = self.check(token)
        except TokenRejected as e:
            from mcpgw import logs

            logs.event("token-rejected", reason=str(e))
            self.rejections.append(str(e))
            del self.rejections[:-1000]
            return None
        aud = claims["aud"]
        return AccessToken(
            token=token,
            client_id=str(claims.get("client_id", "")),
            scopes=str(claims.get("scope", "")).split(),
            expires_at=int(claims["exp"]),
            resource=aud if isinstance(aud, str) else self.audience,
            subject=str(claims["sub"]),
            claims=claims,
        )

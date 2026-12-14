"""A small development authorization server, for running the whole OAuth flow offline.

It plugs into the SDK's OAuth routes (authorization code with PKCE, dynamic client registration, token, revoke) and
issues the gateway's JWTs. It has no login page: `authorize` approves for the one configured user. A real
deployment points the gateway at any standards-based server instead; only `JwtVerifier` is needed for that.
"""

from __future__ import annotations

import secrets
import time

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    IdentityAssertionParams,
    RefreshToken,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from mcpgw.auth.tokens import DEFAULT_LIFETIME, Signer

CODE_LIFETIME = 60
REFRESH_LIFETIME = 24 * 3600


class DevAuthProvider:
    def __init__(
        self, signer: Signer, *, resource: str, user: str = "alice", scopes: tuple[str, ...] = ("mcp",)
    ) -> None:
        self.signer = signer
        self.resource = resource
        self.user = user
        self.scopes = list(scopes)
        self.clients: dict[str, OAuthClientInformationFull] = {}
        self.codes: dict[str, AuthorizationCode] = {}
        self.refresh: dict[str, RefreshToken] = {}

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        return self.clients.get(client_id)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if client_info.client_id is None:
            raise ValueError("client registration without client_id")
        self.clients[client_info.client_id] = client_info

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if params.resource is not None and params.resource != self.resource:
            raise TokenError("invalid_target", "resource indicator does not name this gateway")
        code = secrets.token_urlsafe(32)
        self.codes[code] = AuthorizationCode(
            code=code,
            scopes=params.scopes or self.scopes,
            expires_at=time.time() + CODE_LIFETIME,
            client_id=str(client.client_id),
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=self.resource,
            subject=self.user,
        )
        return construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state)

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        code = self.codes.get(authorization_code)
        if code is None or code.client_id != client.client_id or code.expires_at < time.time():
            return None
        return code

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        self.codes.pop(authorization_code.code, None)  # a code works once
        return self._mint(str(client.client_id), authorization_code.subject or self.user, authorization_code.scopes)

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        rt = self.refresh.get(refresh_token)
        if rt is None or rt.client_id != client.client_id or (rt.expires_at or 0) < time.time():
            return None
        return rt

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        self.refresh.pop(refresh_token.token, None)  # rotation: the old one stops working
        if scopes and not set(scopes) <= set(refresh_token.scopes):
            raise TokenError("invalid_scope", "cannot widen scope on refresh")
        return self._mint(str(client.client_id), refresh_token.subject or self.user, scopes or refresh_token.scopes)

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        self.refresh.pop(token.token, None)

    async def load_access_token(self, token: str) -> AccessToken | None:
        return None  # access tokens are checked by JwtVerifier, not by this provider

    async def exchange_identity_assertion(
        self, client: OAuthClientInformationFull, params: IdentityAssertionParams
    ) -> OAuthToken:
        raise TokenError("unsupported_grant_type", "identity assertion grants are not enabled")

    def _mint(self, client_id: str, subject: str, scopes: list[str]) -> OAuthToken:
        access = self.signer.issue(subject=subject, client_id=client_id, audience=self.resource, scopes=scopes)
        refresh = secrets.token_urlsafe(32)
        self.refresh[refresh] = RefreshToken(
            token=refresh,
            client_id=client_id,
            scopes=scopes,
            expires_at=int(time.time()) + REFRESH_LIFETIME,
            resource=self.resource,
            subject=subject,
        )
        return OAuthToken(
            access_token=access,
            expires_in=DEFAULT_LIFETIME,
            scope=" ".join(scopes),
            refresh_token=refresh,
        )

"""Wire the development authorization server and the verifier to a gateway on one public URL."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from starlette.applications import Starlette

from mcpgw.auth.devserver import DevAuthProvider
from mcpgw.auth.tokens import JwtVerifier, Signer
from mcpgw.gateway import Gateway


@dataclass
class DevAuth:
    base_url: str
    signer: Signer
    provider: DevAuthProvider
    verifier: JwtVerifier

    @property
    def resource(self) -> str:
        return f"{self.base_url}/mcp"


def dev_auth(base_url: str, *, user: str = "alice") -> DevAuth:
    """Issuer and resource are the same host: `<base_url>` issues tokens for `<base_url>/mcp`."""
    signer = Signer(issuer=base_url)
    resource = f"{base_url}/mcp"
    return DevAuth(
        base_url=base_url,
        signer=signer,
        provider=DevAuthProvider(signer, resource=resource, user=user),
        verifier=JwtVerifier(
            audience=resource, issuers={signer.issuer: {signer.kid: signer.public_key}}, required_scopes=["mcp"]
        ),
    )


def authenticated_app(gateway: Gateway, da: DevAuth) -> Starlette:
    settings: Any = AuthSettings(
        issuer_url=da.base_url,  # type: ignore[arg-type]
        resource_server_url=da.resource,  # type: ignore[arg-type]
        required_scopes=["mcp"],
        client_registration_options=ClientRegistrationOptions(
            enabled=True, valid_scopes=["mcp"], default_scopes=["mcp"]
        ),
        revocation_options=RevocationOptions(enabled=True),
        validate_token_resource=True,
    )
    return gateway.http_app(auth=settings, token_verifier=da.verifier, auth_server_provider=da.provider)

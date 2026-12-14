"""M2: the full OAuth 2.1 flow with the official SDK client, and the ways a token can be refused."""

from __future__ import annotations

import sys
from urllib.parse import parse_qs, urlparse

import httpx2
from mcp import Client
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientInformationFull, OAuthClientMetadata, OAuthToken

from mcpgw.auth.setup import authenticated_app, dev_auth
from mcpgw.gateway import Gateway
from mcpgw.upstream import UpstreamConfig

from .conftest import free_port


class MemoryStorage:
    def __init__(self) -> None:
        self.tokens: OAuthToken | None = None
        self.info: OAuthClientInformationFull | None = None

    async def get_tokens(self) -> OAuthToken | None:
        return self.tokens

    async def set_tokens(self, tokens: OAuthToken) -> None:
        self.tokens = tokens

    async def get_client_info(self) -> OAuthClientInformationFull | None:
        return self.info

    async def set_client_info(self, client_info: OAuthClientInformationFull) -> None:
        self.info = client_info


def echo_gateway() -> Gateway:
    return Gateway([UpstreamConfig(name="echo", command=sys.executable, args=("-m", "mcpgw.examples.servers", "echo"))])


def oauth_provider(base: str, storage: MemoryStorage) -> OAuthClientProvider:
    """A client that plays the browser by following the authorization redirect itself."""
    box: dict[str, str] = {}

    async def redirect(url: str) -> None:
        async with httpx2.AsyncClient(follow_redirects=False) as browser:
            resp = await browser.get(url)
        box["location"] = resp.headers["location"]

    async def callback() -> AuthorizationCodeResult:
        q = parse_qs(urlparse(box["location"]).query)
        return AuthorizationCodeResult(code=q["code"][0], state=q.get("state", [None])[0])

    meta = OAuthClientMetadata(
        client_name="test-agent",
        redirect_uris=["http://localhost:3000/callback"],  # type: ignore[list-item]
        grant_types=["authorization_code", "refresh_token"],
        scope="mcp",
    )
    return OAuthClientProvider(f"{base}/mcp", meta, storage, redirect, callback)


async def test_authorization_code_flow_with_pkce_then_tool_call() -> None:
    port = free_port()
    da = dev_auth(f"http://127.0.0.1:{port}")
    gw = echo_gateway()
    app = authenticated_app(gw, da)
    import uvicorn  # the issuer URL must match the port, so serve on the chosen one

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    import asyncio

    task = asyncio.create_task(server.serve())
    try:
        from .conftest import wait_port

        await wait_port(port)
        storage = MemoryStorage()
        http = httpx2.AsyncClient(auth=oauth_provider(da.base_url, storage))
        async with Client(streamable_http_client(da.resource, http_client=http)) as client:
            out = await client.call_tool("echo__echo", {"text": "authed"})
            assert out.content[0].text == "authed"  # type: ignore[union-attr]
        assert storage.tokens is not None and storage.info is not None
        claims = da.verifier.check(storage.tokens.access_token)
        assert claims["sub"] == "alice" and claims["aud"] == da.resource
        assert claims["client_id"] == storage.info.client_id
        assert claims["exp"] - claims["iat"] == 300
    finally:
        server.should_exit = True
        await task

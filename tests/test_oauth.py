"""M2: the full OAuth 2.1 flow with the official SDK client, and the ways a token can be refused."""

from __future__ import annotations

import sys
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from urllib.parse import parse_qs, urlparse

import httpx2
from mcp import Client
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientInformationFull, OAuthClientMetadata, OAuthToken

from mcpgw.auth.setup import DevAuth, authenticated_app, dev_auth
from mcpgw.auth.tokens import Signer
from mcpgw.gateway import Gateway
from mcpgw.policy.loader import allow_everything, parse
from mcpgw.upstream import UpstreamConfig

from .conftest import free_port, serve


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
    return Gateway(
        [UpstreamConfig(name="echo", command=sys.executable, args=("-m", "mcpgw.examples.servers", "echo"))],
        allow_everything(),
        trust_first_sync=True,
    )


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


@asynccontextmanager
async def running_gateway() -> AsyncIterator[DevAuth]:
    port = free_port()
    da = dev_auth(f"http://127.0.0.1:{port}")
    async with serve(authenticated_app(echo_gateway(), da), port):
        yield da


async def test_authorization_code_flow_with_pkce_then_tool_call() -> None:
    async with running_gateway() as da:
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


async def test_no_token_gets_401_that_points_at_the_resource_metadata() -> None:
    async with running_gateway() as da, httpx2.AsyncClient() as http:
        resp = await http.post(da.resource, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert resp.status_code == 401
        assert "resource_metadata" in resp.headers["www-authenticate"]
        prm = (await http.get(f"{da.base_url}/.well-known/oauth-protected-resource/mcp")).json()
        assert prm["resource"] == da.resource and [s.rstrip("/") for s in prm["authorization_servers"]] == [da.base_url]
        meta = (await http.get(f"{da.base_url}/.well-known/oauth-authorization-server")).json()
        assert "S256" in meta["code_challenge_methods_supported"]


def bad_tokens(da: DevAuth) -> dict[str, str]:
    mine = dict(subject="alice", client_id="agent", scopes=["mcp"])
    now = time.time()
    return {
        "expired": da.signer.issue(**mine, audience=da.resource, now=now - 3600),
        "wrong audience": da.signer.issue(**mine, audience="http://127.0.0.1:1/mcp"),
        "other issuer": Signer(issuer=da.base_url).issue(**mine, audience=da.resource),  # same name, different key
        "no scope": da.signer.issue(subject="a", client_id="c", scopes=[], audience=da.resource),
    }


async def test_expired_wrong_audience_forged_and_unscoped_tokens_get_401_and_never_reach_an_upstream() -> None:
    async with running_gateway() as da, httpx2.AsyncClient() as http:
        for reason, token in bad_tokens(da).items():
            resp = await http.post(
                da.resource,
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers={"Authorization": f"Bearer {token}"},
            )
            assert resp.status_code == 401, reason
        assert len(da.verifier.rejections) == 4
        good = da.signer.issue(subject="alice", client_id="agent", scopes=["mcp"], audience=da.resource)
        assert (await da.verifier.verify_token(good)) is not None


async def test_refresh_token_rotates_and_the_old_one_is_dead() -> None:
    async with running_gateway() as da:
        p = da.provider
        client = OAuthClientInformationFull(
            client_id="agent",
            redirect_uris=["http://localhost:3000/cb"],  # type: ignore[list-item]
        )
        await p.register_client(client)
        first = p._mint("agent", "alice", ["mcp"])
        rt = await p.load_refresh_token(client, first.refresh_token or "")
        assert rt is not None
        second = await p.exchange_refresh_token(client, rt, [])
        assert second.refresh_token != first.refresh_token
        assert await p.load_refresh_token(client, first.refresh_token or "") is None
        other = OAuthClientInformationFull(client_id="thief", redirect_uris=["http://localhost:3000/cb"])  # type: ignore[list-item]
        assert await p.load_refresh_token(other, second.refresh_token or "") is None  # bound to its client


async def test_policy_sees_the_user_and_agent_from_the_token() -> None:
    port = free_port()
    da = dev_auth(f"http://127.0.0.1:{port}", user="alice")
    policy = parse({"rules": [{"id": "bob-only", "effect": "allow", "users": ["bob"]}]})
    gw = Gateway(
        [UpstreamConfig(name="echo", command=sys.executable, args=("-m", "mcpgw.examples.servers", "echo"))],
        policy,
        trust_first_sync=True,
    )
    async with serve(authenticated_app(gw, da), port):
        storage = MemoryStorage()
        http = httpx2.AsyncClient(auth=oauth_provider(da.base_url, storage))
        async with Client(streamable_http_client(da.resource, http_client=http)) as client:
            assert (await client.list_tools()).tools == []  # alice may use nothing, so she sees nothing
            out = await client.call_tool("echo__echo", {"text": "x"})
            assert out.is_error
    rec = gw.records[-1]
    assert rec.user == "alice" and rec.agent == storage.info.client_id and rec.effect == "deny"  # type: ignore[union-attr]

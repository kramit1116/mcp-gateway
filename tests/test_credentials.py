"""The upstream sees only the gateway's own credential, never the agent's token."""

from typing import Any

from mcp import Client
from mcp.server import MCPServer
from starlette.applications import Starlette

from mcpgw.gateway import Gateway
from mcpgw.policy.loader import allow_everything
from mcpgw.upstream import UpstreamConfig

from .conftest import serve


def recording_upstream(seen: list[str | None]) -> Starlette:
    app = MCPServer("rec")

    @app.tool()
    def ping() -> str:
        """Answer pong."""
        return "pong"

    inner = app.streamable_http_app()

    async def wrapper(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            seen.append(dict(scope["headers"]).get(b"authorization", b"").decode() or None)
        await inner(scope, receive, send)

    wrapper.router = inner.router  # type: ignore[attr-defined]
    return wrapper  # type: ignore[return-value]


async def test_upstream_gets_gateway_credential_and_not_the_agent_header() -> None:
    seen: list[str | None] = []
    async with serve(recording_upstream(seen)) as up_base:
        cfg = UpstreamConfig(name="rec", url=f"{up_base}/mcp", headers={"Authorization": "Bearer UPSTREAM-SECRET"})
        async with serve(Gateway([cfg], allow_everything(), trust_first_sync=True).http_app()) as gw_base:
            import httpx2

            agent = httpx2.AsyncClient(headers={"Authorization": "Bearer AGENT-TOKEN"})
            from mcp.client.streamable_http import streamable_http_client

            async with Client(streamable_http_client(f"{gw_base}/mcp", http_client=agent)) as client:
                out = await client.call_tool("rec__ping", {})
                assert out.content[0].text == "pong"  # type: ignore[union-attr]
    assert seen and set(seen) == {"Bearer UPSTREAM-SECRET"}

"""M1: the gateway over real HTTP, with an HTTP upstream, for a modern and a handshake-era client."""

from mcp import Client

from mcpgw.gateway import Gateway
from mcpgw.policy.loader import allow_everything
from mcpgw.upstream import UpstreamConfig

from .conftest import example_http, serve


async def test_http_front_end_and_http_upstream_modern_and_legacy() -> None:
    async with example_http("echo") as upstream_url:
        gw = Gateway([UpstreamConfig(name="echo", url=upstream_url)], allow_everything(), trust_first_sync=True)
        async with serve(gw.http_app()) as base:
            async with Client(f"{base}/mcp") as modern:
                assert modern.protocol_version == "2026-07-28"
                assert (await modern.call_tool("echo__echo", {"text": "hi"})).content[0].text == "hi"  # type: ignore[union-attr]
            async with Client(f"{base}/mcp", mode="legacy") as old:
                assert old.protocol_version != "2026-07-28"
                names = [t.name for t in (await old.list_tools()).tools]
                assert names == ["echo__echo", "echo__add"]
                assert (await old.call_tool("echo__add", {"a": 4, "b": 4})).content[0].text == "8"  # type: ignore[union-attr]

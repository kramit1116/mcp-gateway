"""M1: official SDK clients list and call tools through the gateway, in both protocol eras."""

import sys

import pytest
from mcp import Client

from mcpgw.gateway import Gateway
from mcpgw.policy.loader import allow_everything
from mcpgw.upstream import UpstreamConfig


def stdio(name: str) -> UpstreamConfig:
    return UpstreamConfig(name=name, command=sys.executable, args=("-m", "mcpgw.examples.servers", name))


def two() -> Gateway:
    # Not a pytest fixture: the SDK's stdio client keeps an anyio task group open, which must be entered and left
    # in the same task, and async fixtures run setup and teardown in different tasks.
    return Gateway([stdio("echo"), stdio("tickets")], allow_everything(), trust_first_sync=True)


@pytest.mark.parametrize("mode", ["legacy", "auto"])
async def test_tools_are_merged_and_namespaced(mode: str) -> None:
    async with two().running() as gw, Client(gw.server, mode=mode) as client:
        names = {t.name for t in (await client.list_tools()).tools}
    assert {"echo__echo", "echo__add"} <= names
    assert any(n.startswith("tickets__") for n in names)
    assert all("__" in n for n in names)


@pytest.mark.parametrize("mode", ["legacy", "auto"])
async def test_call_is_forwarded_to_the_right_upstream(mode: str) -> None:
    async with two().running() as gw, Client(gw.server, mode=mode) as client:
        out = await client.call_tool("echo__add", {"a": 2, "b": 5})
    assert out.content[0].text == "7"  # type: ignore[union-attr]


async def test_unknown_and_unqualified_tools_are_errors() -> None:
    async with two().running() as gw, Client(gw.server) as client:
        for name in ("add", "nope__add", "echo__nope", "__", ""):
            out = await client.call_tool(name, {})
            assert out.is_error, name


async def test_same_tool_name_in_two_upstreams_does_not_collide() -> None:
    echo2 = UpstreamConfig(name="echo2", command=sys.executable, args=("-m", "mcpgw.examples.servers", "echo"))
    cfgs = [stdio("echo"), echo2]
    async with Gateway(cfgs, allow_everything(), trust_first_sync=True).running() as gw, Client(gw.server) as client:
        names = [t.name for t in (await client.list_tools()).tools]
        assert "echo__echo" in names and "echo2__echo" in names
        assert (await client.call_tool("echo2__echo", {"text": "x"})).content[0].text == "x"  # type: ignore[union-attr]


def test_upstream_config_validation() -> None:
    with pytest.raises(ValueError):
        UpstreamConfig(name="a__b", command="x")
    with pytest.raises(ValueError):
        UpstreamConfig(name="a")
    with pytest.raises(ValueError):
        UpstreamConfig(name="a", command="x", url="http://x")
    with pytest.raises(ValueError):
        Gateway([stdio("echo"), stdio("echo")], trust_first_sync=True)

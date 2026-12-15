"""Finding 6: decisions, pin changes, audit failures and token rejections leave structured log lines."""

import json
import logging
import sys

from mcp import Client

from mcpgw.gateway import Gateway
from mcpgw.policy.loader import allow_everything
from mcpgw.upstream import UpstreamConfig


def lines(caplog) -> list[dict]:  # type: ignore[no-untyped-def]
    return [json.loads(r.message) for r in caplog.records if r.name == "mcpgw"]


async def test_a_denied_and_an_allowed_call_are_logged_with_fields(caplog) -> None:  # type: ignore[no-untyped-def]
    caplog.set_level(logging.INFO, logger="mcpgw")
    cfg = UpstreamConfig(name="echo", command=sys.executable, args=("-m", "mcpgw.examples.servers", "echo"))
    gw = Gateway([cfg], allow_everything(), trust_first_sync=True)
    async with gw.running(), Client(gw.server) as c:
        await c.call_tool("echo__echo", {"text": "hi SECRETARGUMENT"})
        await c.call_tool("nope__x", {})
    calls = [e for e in lines(caplog) if e["event"] == "call"]
    assert [e["outcome"] for e in calls] == ["forwarded", "denied"]
    first = calls[0]
    assert {"user", "agent", "tool", "effect", "rule", "outcome", "ms", "request"} <= set(first)
    assert "SECRETARGUMENT" not in json.dumps(lines(caplog))


async def test_rejected_token_is_logged(caplog) -> None:  # type: ignore[no-untyped-def]
    from tests.test_tokens import setup

    caplog.set_level(logging.INFO, logger="mcpgw")
    _, v = setup()
    assert await v.verify_token("garbage") is None
    assert any(e["event"] == "token-rejected" for e in lines(caplog))

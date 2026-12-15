"""M5: every call leaves a decision entry before and an outcome entry after; no log, no call."""

import sys
from pathlib import Path

from mcp import Client

from mcpgw.audit import AuditLog, load_or_create_key, verify
from mcpgw.gateway import Gateway
from mcpgw.policy.loader import parse
from mcpgw.upstream import UpstreamConfig


def echo() -> UpstreamConfig:
    return UpstreamConfig(name="echo", command=sys.executable, args=("-m", "mcpgw.examples.servers", "echo"))


POLICY = parse({"rules": [{"id": "echo", "effect": "allow", "tools": ["echo__*"]}]})


async def test_decision_then_outcome_with_redacted_arguments(tmp_path: Path) -> None:
    key = load_or_create_key(tmp_path / "k")
    log = AuditLog(tmp_path / "a.db", key)
    gw = Gateway([echo()], POLICY, trust_first_sync=True, audit=log)
    async with gw.running(), Client(gw.server) as c:
        await c.call_tool("echo__echo", {"text": "my key is AKIAIOSFODNN7EXAMPLE"})
        await c.call_tool("mail__send_mail", {})  # no such tool: unknown tools are denied and logged too
    entries = log.entries()
    assert [e.kind for e in entries] == ["decision", "outcome", "decision", "outcome"]
    first, second = entries[0], entries[1]
    assert first.kind == "decision" and first.body["tool"] == "echo__echo" and first.body["effect"] == "allow"
    assert "AKIA" not in str(first.body) and "[REDACTED:aws-access-key]" in first.body["arguments"]["text"]
    assert second.kind == "outcome" and second.body["request"] == first.seq and second.body["outcome"] == "forwarded"
    assert second.body["redactions"] >= 1
    assert verify(tmp_path / "a.db", key.public_key()).ok


async def test_denied_calls_are_logged_with_the_rule(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a.db", load_or_create_key(tmp_path / "k"))
    gw = Gateway(
        [echo()],
        parse({"rules": [{"id": "no-add", "effect": "deny", "tools": ["echo__add"]}]}),
        trust_first_sync=True,
        audit=log,
    )
    async with gw.running(), Client(gw.server) as c:
        await c.call_tool("echo__add", {"a": 1, "b": 2})
    decision = log.entries()[0]
    assert decision.body["effect"] == "deny" and decision.body["rule"] == "no-add" and decision.body["user"] == "local"


async def test_a_broken_log_stops_the_calls_and_marks_the_gateway_degraded(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a.db", load_or_create_key(tmp_path / "k"))
    gw = Gateway([echo()], POLICY, trust_first_sync=True, audit=log)
    async with gw.running(), Client(gw.server) as c:
        assert not (await c.call_tool("echo__echo", {"text": "before"})).is_error
        log.close()  # the database goes away
        out = await c.call_tool("echo__echo", {"text": "after"})
        assert out.is_error and "audit log" in out.content[0].text  # type: ignore[union-attr]
        assert gw.degraded
        # and the upstream was never reached for the second call
        assert [r.tool for r in gw.records] == ["echo__echo"]

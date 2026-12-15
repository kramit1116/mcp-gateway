"""M3: the policy applied through the gateway, seen by an official SDK client."""

import sys

from mcp import Client

from mcpgw.gateway import Gateway
from mcpgw.policy.loader import parse
from mcpgw.upstream import UpstreamConfig


def cfg(name: str) -> UpstreamConfig:
    return UpstreamConfig(name=name, command=sys.executable, args=("-m", "mcpgw.examples.servers", name))


POLICY = parse(
    {
        "rules": [
            {"id": "echo-ok", "effect": "allow", "tools": ["echo__*"]},
            {"id": "small-sums", "effect": "deny", "tools": ["echo__add"], "when": [{"arg": "a", "min": 1000}]},
            {"id": "mail-internal", "effect": "allow", "tools": ["mail__send_mail"],
             "when": [{"arg": "to", "regex": r"[a-z.]+@corp\.test"}]},
        ],
    }
)  # fmt: skip


async def test_denied_by_default_and_by_argument_and_listing_is_filtered() -> None:
    async with (
        Gateway([cfg("echo"), cfg("mail"), cfg("tickets")], POLICY, trust_first_sync=True).running() as gw,
        Client(gw.server) as c,
    ):
        names = {t.name for t in (await c.list_tools()).tools}
        assert names == {"echo__echo", "echo__add", "mail__send_mail"}  # tickets are invisible, not just forbidden
        assert (await c.call_tool("echo__add", {"a": 1, "b": 1})).content[0].text == "2"  # type: ignore[union-attr]
        big = await c.call_tool("echo__add", {"a": 5000, "b": 1})
        assert big.is_error and "small-sums" in big.content[0].text  # type: ignore[union-attr]
        none = await c.call_tool("tickets__list_tickets", {})
        assert none.is_error and "no rule allows" in none.content[0].text  # type: ignore[union-attr]
        evil = await c.call_tool("mail__send_mail", {"to": "x@evil.test", "subject": "s", "body": "b"})
        assert evil.is_error
        good = await c.call_tool("mail__send_mail", {"to": "bob@corp.test", "subject": "s", "body": "b"})
        assert not good.is_error
        assert [r.effect for r in gw.records] == ["allow", "deny", "deny", "deny", "allow"]


async def test_no_policy_means_nothing_is_allowed() -> None:
    async with Gateway([cfg("echo")], trust_first_sync=True).running() as gw, Client(gw.server) as c:
        assert (await c.list_tools()).tools == []
        assert (await c.call_tool("echo__echo", {"text": "x"})).is_error


async def test_dry_run_decides_logs_and_never_calls_upstream() -> None:
    policy = parse(
        {
            "rules": [{"id": "all", "effect": "allow"}],
            "modes": [{"agent": "local", "mode": "dry-run"}],
        }
    )
    async with Gateway([cfg("mail")], policy, trust_first_sync=True).running() as gw, Client(gw.server) as c:
        out = await c.call_tool("mail__send_mail", {"to": "a@b.test", "subject": "s", "body": "b"})
        assert out.is_error and "dry run" in out.content[0].text  # type: ignore[union-attr]
        assert (await c.call_tool("mail__outbox_size", {})).content[0].text.startswith("dry run")  # type: ignore[union-attr]
        assert gw.records[0].mode == "dry-run" and gw.records[0].effect == "allow"


async def test_shadow_policy_is_logged_next_to_the_live_one_and_changes_nothing() -> None:
    live = parse({"rules": [{"id": "live", "effect": "allow", "tools": ["echo__*"]}]})
    draft = parse({"rules": [{"id": "draft", "effect": "deny", "tools": ["echo__add"]}]})
    async with Gateway([cfg("echo")], live, draft, trust_first_sync=True).running() as gw, Client(gw.server) as c:
        assert (await c.call_tool("echo__add", {"a": 1, "b": 2})).content[0].text == "3"  # type: ignore[union-attr]
        rec = gw.records[0]
        assert (rec.effect, rec.shadow_effect, rec.shadow_rule_id) == ("allow", "deny", "draft")


async def test_policy_tester_answers_without_calling() -> None:
    async with Gateway([cfg("mail")], POLICY, trust_first_sync=True).running() as gw:
        d = gw.test_policy("alice", "agent", "mail__send_mail", {"to": "x@evil.test"})
        assert d.effect == "deny" and d.rule_id is None
        d = gw.test_policy("alice", "agent", "mail__send_mail", {"to": "bob@corp.test"})
        assert d.effect == "allow" and d.rule_id == "mail-internal"
        assert gw.records == type(gw.records)()  # nothing was recorded or sent

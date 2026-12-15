"""M4: approvals, limits, budgets and redaction through the gateway."""

import asyncio
import sys
import uuid
from pathlib import Path

from mcp import Client

from mcpgw.gateway import Gateway
from mcpgw.limits import Budget, Limiter, RateLimit
from mcpgw.policy.loader import parse
from mcpgw.upstream import UpstreamConfig


def cfg(name: str, **kw) -> UpstreamConfig:  # type: ignore[no-untyped-def]
    return UpstreamConfig(name=name, command=sys.executable, args=("-m", "mcpgw.examples.servers", name), **kw)


ALL = parse({"rules": [{"id": "all", "effect": "allow"}]})
MAIL = {"to": "bob@corp.test", "subject": "s", "body": "b"}
NEEDS_OK = parse(
    {"rules": [{"id": "ok", "effect": "allow"}, {"id": "ask", "effect": "approve", "tools": ["mail__send_mail"]}]}
)


async def test_risky_call_is_held_then_runs_once_after_approval() -> None:
    async with Gateway([cfg("mail")], NEEDS_OK, trust_first_sync=True).running() as gw, Client(gw.server) as c:
        held = await c.call_tool("mail__send_mail", MAIL)
        assert held.is_error and "approval required" in held.content[0].text  # type: ignore[union-attr]
        (pending,) = gw.approvals.pending()
        assert pending.preview == MAIL
        again = await c.call_tool("mail__send_mail", MAIL)  # asking again does not create a second request
        assert again.is_error and len(gw.approvals.pending()) == 1
        gw.approvals.decide(pending.id, True, "admin")
        assert not (await c.call_tool("mail__send_mail", MAIL)).is_error
        assert (await c.call_tool("mail__outbox_size", {})).content[0].text == "1"  # type: ignore[union-attr]
        assert (await c.call_tool("mail__send_mail", MAIL)).is_error  # single use: the second send is held again
        assert [r.outcome for r in gw.records if r.tool == "mail__send_mail"] == ["held", "held", "forwarded", "held"]


async def test_approval_does_not_cover_changed_arguments() -> None:
    async with Gateway([cfg("mail")], NEEDS_OK, trust_first_sync=True).running() as gw, Client(gw.server) as c:
        await c.call_tool("mail__send_mail", MAIL)
        gw.approvals.decide(gw.approvals.pending()[0].id, True, "admin")
        changed = await c.call_tool("mail__send_mail", {**MAIL, "to": "evil@evil.test"})
        assert changed.is_error and len(gw.approvals.pending()) == 1  # a new request for the new arguments
        assert (await c.call_tool("mail__outbox_size", {})).content[0].text == "0"  # type: ignore[union-attr]


async def test_denied_approval_and_waiting_for_a_decision() -> None:
    async with (
        Gateway([cfg("mail")], NEEDS_OK, approval_wait=5, trust_first_sync=True).running() as gw,
        Client(gw.server) as c,
    ):

        async def decide(approve: bool) -> None:
            while not gw.approvals.pending():
                await asyncio.sleep(0.02)
            gw.approvals.decide(gw.approvals.pending()[0].id, approve, "admin")

        waiter = asyncio.create_task(decide(True))
        ok = await c.call_tool("mail__send_mail", MAIL)  # stays open until the person approves
        await waiter
        assert not ok.is_error
        waiter = asyncio.create_task(decide(False))
        no = await c.call_tool("mail__send_mail", {**MAIL, "subject": "other"})
        await waiter
        assert no.is_error and "refused" in no.content[0].text  # type: ignore[union-attr]


async def test_dry_run_with_approval_rule_still_does_not_call() -> None:
    policy = parse({"rules": [{"id": "ask", "effect": "approve"}], "modes": [{"agent": "local", "mode": "dry-run"}]})
    async with Gateway([cfg("mail")], policy, trust_first_sync=True).running() as gw, Client(gw.server) as c:
        out = await c.call_tool("mail__send_mail", MAIL)
        assert out.is_error and "would need a person" in out.content[0].text  # type: ignore[union-attr]
        assert gw.approvals.pending() == []  # a dry run leaves no entry in the admin queue


async def test_rate_limit_and_budget_refuse_with_a_reason() -> None:
    limiter = Limiter(
        rate_limits=(RateLimit("user", per_second=0.001, burst=2),), budgets=(Budget(("echo__add",), calls_per_day=1),)
    )
    async with (
        Gateway([cfg("echo")], ALL, limiter=limiter, trust_first_sync=True).running() as gw,
        Client(gw.server) as c,
    ):
        assert not (await c.call_tool("echo__add", {"a": 1, "b": 1})).is_error
        budget = await c.call_tool("echo__add", {"a": 1, "b": 1})
        assert budget.is_error and "budget" in budget.content[0].text  # type: ignore[union-attr]
        assert not (await c.call_tool("echo__echo", {"text": "x"})).is_error  # second token of the burst
        limited = await c.call_tool("echo__echo", {"text": "x"})
        assert limited.is_error and "rate limit" in limited.content[0].text  # type: ignore[union-attr]
        assert [r.outcome for r in gw.records] == ["forwarded", "rate-limited", "forwarded", "rate-limited"]
        assert limiter.hits == 2


async def test_secrets_are_redacted_in_tool_output_and_upstream_credentials_never_reach_the_agent() -> None:
    upstream = cfg("echo", env={"UPSTREAM_TOKEN": "up-s3cret-VALUE-123"})
    async with Gateway([upstream], ALL, trust_first_sync=True).running() as gw, Client(gw.server) as c:
        out = await c.call_tool("echo__echo", {"text": "token is up-s3cret-VALUE-123 and key AKIAIOSFODNN7EXAMPLE"})
        text = out.content[0].text  # type: ignore[union-attr]
        assert "up-s3cret" not in text and "AKIA" not in text
        assert text == "token is [REDACTED:known-secret] and key [REDACTED:aws-access-key]"
        assert gw.records[-1].redactions >= 2


async def test_secrets_the_agent_sends_are_redacted_before_the_tool_sees_them(tmp_path: Path) -> None:
    name = f"redact-{uuid.uuid4().hex}.txt"
    async with Gateway([cfg("files")], ALL, trust_first_sync=True).running() as gw, Client(gw.server) as c:
        await c.call_tool("files__write_file", {"path": name, "content": "key=AKIAIOSFODNN7EXAMPLE end"})
        stored = (Path("/tmp/mcpgw-files") / name).read_text()
        (Path("/tmp/mcpgw-files") / name).unlink()
    assert stored == "key=[REDACTED:aws-access-key] end"


async def test_upstream_failure_is_reported_without_internals() -> None:
    gw = Gateway([cfg("echo")], ALL, trust_first_sync=True)
    async with gw.running(), Client(gw.server) as c:

        async def boom(tool: str, arguments: dict | None) -> None:  # type: ignore[type-arg]
            raise ConnectionError("db password is hunter2 at 10.0.0.5")

        gw.upstreams["echo"].call_tool = boom  # type: ignore[method-assign,assignment]
        out = await c.call_tool("echo__echo", {"text": "x"})
        text = out.content[0].text  # type: ignore[union-attr]
        assert out.is_error and "failed" in text and "hunter2" not in text and "10.0.0.5" not in text
        assert gw.records[-1].outcome == "upstream-error"


async def test_every_content_type_is_redacted() -> None:
    import mcp_types as types

    from mcpgw.gateway import Gateway
    from mcpgw.policy.loader import allow_everything

    key = "AKIAIOSFODNN7EXAMPLE"
    gw = Gateway([], allow_everything())
    result = types.CallToolResult(
        content=[
            types.TextContent(text=f"text {key}"),
            types.EmbeddedResource(resource=types.TextResourceContents(uri="file:///cfg", text=f"aws_key={key}")),
            types.ResourceLink(uri=f"https://x.test/?k={key}", name=f"n-{key}"),
        ],
        structured_content={"k": key},
        meta={"note": key},
    )
    out = gw._clean_result(result).model_dump_json()
    assert key not in out and out.count("REDACTED") >= 5


def test_upstream_names_cannot_break_namespacing() -> None:
    import pytest

    from mcpgw.upstream import UpstreamConfig

    for bad in ("mail_", "_mail", "Mail", "a__b", "", "a b"):
        with pytest.raises(ValueError):
            UpstreamConfig(name=bad, command="x")
    UpstreamConfig(name="mail-2", command="x")


async def test_rate_limited_call_keeps_its_approval() -> None:
    policy = parse({"rules": [{"id": "ask", "effect": "approve"}]})
    limiter = Limiter(rate_limits=(RateLimit("user", per_second=0.001, burst=1),))
    async with (
        Gateway([cfg("mail")], policy, limiter=limiter, trust_first_sync=True).running() as gw,
        Client(gw.server) as c,
    ):
        gw.limiter.check("local", "local", "mail__send_mail")  # use up the only token
        await c.call_tool("mail__send_mail", MAIL)
        gw.approvals.decide(gw.approvals.pending()[0].id, True, "admin")
        out = await c.call_tool("mail__send_mail", MAIL)
        assert "rate limit" in out.content[0].text  # type: ignore[union-attr]
        assert gw.approvals.consume("local", "local", "mail__send_mail", MAIL) is not None  # still usable


async def test_secret_dictionary_keys_are_redacted_too() -> None:
    import mcp_types as types

    from mcpgw.gateway import Gateway
    from mcpgw.policy.loader import allow_everything

    key = "AKIAIOSFODNN7EXAMPLE"
    gw = Gateway([], allow_everything())
    result = types.CallToolResult(
        content=[types.TextContent(text="ok")], structured_content={key: "x"}, meta={key: "y"}
    )
    assert key not in gw._clean_result(result).model_dump_json()

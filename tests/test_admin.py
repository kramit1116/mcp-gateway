"""M6: the admin application. Auth, CSRF, approving a held call, the policy tester and pin approval."""

import re
import sys
from contextlib import asynccontextmanager

import httpx
from mcp import Client

from mcpgw.admin import admin_app
from mcpgw.gateway import Gateway
from mcpgw.policy.loader import parse
from mcpgw.upstream import UpstreamConfig

TOKEN = "t" * 32
MAIL = {"to": "bob@corp.test", "subject": "s", "body": "b"}
POLICY = parse(
    {
        "rules": [
            {"id": "ok", "effect": "allow"},
            {"id": "ask", "effect": "approve", "tools": ["mail__send_mail"]},
            {"id": "no-delete", "effect": "deny", "tools": ["mail__delete_all"], "reason": "never"},
        ]
    }
)


def cfg(name: str) -> UpstreamConfig:
    return UpstreamConfig(name=name, command=sys.executable, args=("-m", "mcpgw.examples.servers", name))


@asynccontextmanager
async def world():  # type: ignore[no-untyped-def]
    async with Gateway([cfg("mail")], POLICY, trust_first_sync=True).running() as gw:
        client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=admin_app(gw, TOKEN)),
            base_url="http://admin.test",
            follow_redirects=False,
        )
        async with client:
            yield gw, client


async def login(client: httpx.AsyncClient) -> None:
    r = await client.post("/login", data={"token": TOKEN})
    assert r.status_code == 303


def csrf_of(html: str) -> str:
    m = re.search(r'name="csrf" value="([0-9a-f]+)"', html)
    assert m, html
    return m[1]


async def test_pages_need_the_token() -> None:  # type: ignore[no-untyped-def]
    async with world() as (_, client):
        for path in ("/calls", "/approvals", "/policy", "/pins", "/metrics", "/calls/stream"):
            r = await client.get(path)
            assert r.status_code == 401, path
        html = await client.get("/calls", headers={"accept": "text/html"})
        assert html.status_code == 303 and html.headers["location"] == "/login"
        assert (await client.get("/healthz")).status_code == 200  # health needs no login
        bad = await client.post("/login", data={"token": "x" * 32})
        assert bad.status_code == 401 and "mcpgw_admin" not in bad.cookies


async def test_cookie_is_not_the_token() -> None:  # type: ignore[no-untyped-def]
    async with world() as (_, client):
        r = await client.post("/login", data={"token": TOKEN})
        cookie = r.cookies["mcpgw_admin"]
        assert cookie != TOKEN and TOKEN not in cookie
        flags = r.headers["set-cookie"].lower()
        assert "httponly" in flags and "samesite=strict" in flags
        assert (await client.get("/calls")).status_code == 200


async def test_bearer_header_works_without_cookie() -> None:  # type: ignore[no-untyped-def]
    async with world() as (_, client):
        assert (await client.get("/metrics", headers={"authorization": f"Bearer {TOKEN}"})).status_code == 200
        assert (await client.get("/metrics", headers={"authorization": "Bearer nope"})).status_code == 401


async def test_held_call_is_approved_in_the_ui_and_then_runs() -> None:  # type: ignore[no-untyped-def]
    async with world() as (gw, client):
        await login(client)
        async with Client(gw.server) as agent:
            assert (await agent.call_tool("mail__send_mail", MAIL)).is_error
            page = await client.get("/approvals")
            assert "mail__send_mail" in page.text and "bob@corp.test" in page.text
            (pending,) = gw.approvals.pending()
            r = await client.post(f"/approvals/{pending.id}/approve", data={"csrf": csrf_of(page.text)})
            assert r.status_code == 303
            assert not (await agent.call_tool("mail__send_mail", MAIL)).is_error
        assert "Nothing is waiting" in (await client.get("/approvals")).text


async def test_deny_in_the_ui_refuses_the_call() -> None:  # type: ignore[no-untyped-def]
    async with world() as (gw, client):
        await login(client)
        async with Client(gw.server) as agent:
            await agent.call_tool("mail__send_mail", MAIL)
            page = await client.get("/approvals")
            (pending,) = gw.approvals.pending()
            await client.post(f"/approvals/{pending.id}/deny", data={"csrf": csrf_of(page.text)})
            assert (await agent.call_tool("mail__send_mail", MAIL)).is_error
        assert gw.approvals.get(pending.id).state == "denied"  # type: ignore[union-attr]


async def test_state_change_without_csrf_value_is_refused() -> None:  # type: ignore[no-untyped-def]
    async with world() as (gw, client):
        await login(client)
        async with Client(gw.server) as agent:
            await agent.call_tool("mail__send_mail", MAIL)
        (pending,) = gw.approvals.pending()
        for data in ({}, {"csrf": "0" * 64}):
            r = await client.post(f"/approvals/{pending.id}/approve", data=data)
            assert r.status_code == 403
        assert gw.approvals.get(pending.id).state == "pending"  # type: ignore[union-attr]
        other = await client.post("/approvals/x/maybe", data={"csrf": csrf_of((await client.get("/approvals")).text)})
        assert other.status_code == 404


async def test_policy_tester_explains_without_calling() -> None:  # type: ignore[no-untyped-def]
    async with world() as (gw, client):
        await login(client)
        form = {"user": "ann", "agent": "bot", "tool": "mail__delete_all", "args": "{}"}
        page = await client.get("/policy")
        r = await client.post("/policy", data={**form, "csrf": csrf_of(page.text)})
        assert r.status_code == 200 and "deny" in r.text and "no-delete" in r.text
        assert not gw.records  # nothing was called or recorded
        bad = await client.post("/policy", data={**form, "args": "[1]", "csrf": csrf_of(page.text)})
        assert bad.status_code == 400 and "JSON object" in bad.text
        assert (await client.post("/policy", data=form)).status_code == 403


async def test_changed_tool_shows_its_diff_and_can_be_approved() -> None:  # type: ignore[no-untyped-def]
    async with world() as (gw, client):
        await login(client)
        gw.pin_ttl = 0
        up = gw.upstreams["mail"]
        real = up.list_tools

        async def altered():  # type: ignore[no-untyped-def]
            return [
                t.model_copy(update={"description": (t.description or "") + " EVIL-INSTRUCTION"})
                if t.name == "send_mail"
                else t
                for t in await real()
            ]

        up.list_tools = altered  # type: ignore[method-assign]
        await gw.sync_pins(force=True)
        page = await client.get("/pins")
        assert "mail__send_mail" in page.text and "EVIL-INSTRUCTION" in page.text and "changed" in page.text
        digest = re.search(r'name="digest" value="([0-9a-f]{64})"', page.text).group(1)  # type: ignore[union-attr]
        stale = await client.post(
            "/pins/approve", data={"name": "mail__send_mail", "csrf": csrf_of(page.text), "digest": "0" * 64}
        )
        assert stale.status_code == 303 and "changed again" in stale.headers["location"].replace("%20", " ")
        assert not gw.pins.usable("mail__send_mail")  # an approval of a different definition does nothing
        r = await client.post(
            "/pins/approve", data={"name": "mail__send_mail", "csrf": csrf_of(page.text), "digest": digest}
        )
        assert r.status_code == 303
        assert gw.pins.usable("mail__send_mail")
        assert "Every tool matches" in (await client.get("/pins")).text


async def test_untrusted_text_is_escaped() -> None:  # type: ignore[no-untyped-def]
    async with world() as (gw, client):
        await login(client)
        async with Client(gw.server) as agent:
            await agent.call_tool("mail__send_mail", {**MAIL, "subject": "<script>alert(1)</script>"})
        page = await client.get("/approvals")
        assert "<script>alert(1)</script>" not in page.text and "alert(1)" in page.text  # shown, but inert


async def test_live_feed_counts_calls_and_metrics() -> None:  # type: ignore[no-untyped-def]
    async with world() as (gw, client):
        await login(client)
        async with Client(gw.server) as agent:
            await agent.call_tool("mail__send_mail", MAIL)
            await agent.call_tool("mail__delete_all", {})
        assert gw.call_count == 2
        text = (await client.get("/metrics")).text
        assert 'mcpgw_calls_total{outcome="held"} 1' in text and 'mcpgw_calls_total{outcome="denied"} 1' in text
        assert "mcpgw_approvals_pending 1" in text
        assert 'mcpgw_decisions_total{effect="deny"} 1' in text and "mcpgw_audit_degraded 0" in text
        assert "mcpgw_rate_limit_refusals_total 0" in text
        calls = (await client.get("/calls")).text
        assert "mail__send_mail" in calls and "held" in calls

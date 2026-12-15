"""The gateway's MCP front end: one server that lists and calls tools of all upstreams.

Agents connect here with any official client; the SDK serves both protocol eras (the initialize handshake and the
stateless 2026-07-28 revision). Later milestones put authentication, policy and audit in front of `call_tool`.
"""

from __future__ import annotations

import time
from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from typing import Any

import mcp_types as types
from mcp.server import ServerRequestContext
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import OAuthAuthorizationServerProvider, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.lowlevel import Server
from starlette.applications import Starlette

from mcpgw.approvals import ApprovalStore
from mcpgw.limits import Limiter
from mcpgw.policy.engine import Call, Decision, Policy
from mcpgw.redact import Redactor
from mcpgw.upstream import Upstream, UpstreamConfig, qualify, split

LOCAL = ("local", "local")  # identity when the front end has no authentication (stdio, or HTTP without OAuth)


@dataclass(frozen=True)
class Record:
    """What happened to one call. Becomes the audit entry in M5."""

    time: float
    user: str
    agent: str
    tool: str
    effect: str
    mode: str
    rule_id: str | None
    reason: str
    shadow_effect: str | None = None
    shadow_rule_id: str | None = None
    approval_id: str | None = None
    outcome: str = ""  # forwarded, held, denied, dry-run, rate-limited, upstream-error
    redactions: int = 0


def identity() -> tuple[str, str]:
    """(user, agent) of the caller: the token's subject and OAuth client id."""
    token = get_access_token()
    if token is None:
        return LOCAL
    return token.subject or "unknown", token.client_id


class Gateway:
    def __init__(
        self,
        configs: list[UpstreamConfig],
        policy: Policy | None = None,
        shadow_policy: Policy | None = None,
        *,
        approvals: ApprovalStore | None = None,
        limiter: Limiter | None = None,
        redactor: Redactor | None = None,
        approval_wait: float = 0.0,
    ) -> None:
        """`policy=None` means no rules at all, so every call is denied: access is something you configure."""
        self.policy = policy or Policy(rules=())
        self.shadow_policy = shadow_policy
        self.records: deque[Record] = deque(maxlen=10_000)
        self.approvals = approvals or ApprovalStore()
        self.limiter = limiter or Limiter()
        self.approval_wait = approval_wait  # seconds a call may stay open waiting for a person; 0 = answer at once
        self.redactor = redactor or Redactor()
        for c in configs:  # the upstream credentials must never reach an agent, so they are known secrets
            for value in c.headers.values():
                self.redactor.add_secret(value)
                self.redactor.add_secret(value.removeprefix("Bearer ").strip())
            for value in c.env.values():
                self.redactor.add_secret(value)
        names = [c.name for c in configs]
        if len(set(names)) != len(names):
            raise ValueError("upstream names must be unique")
        self.upstreams = {c.name: Upstream(c) for c in configs}
        self.server: Server[Any] = Server(
            "mcpgw",
            version="0.1.0",
            on_list_tools=self._list_tools,
            on_call_tool=self._call_tool,
        )

    @asynccontextmanager
    async def running(self) -> AsyncIterator[Gateway]:
        """Connect every upstream, and disconnect them on exit."""
        connected: list[Upstream] = []
        try:
            for up in self.upstreams.values():
                await up.connect()
                connected.append(up)
            yield self
        finally:
            for up in reversed(connected):
                await up.close()

    def test_policy(self, user: str, agent: str, tool: str, arguments: dict[str, Any] | None = None) -> Decision:
        """The policy tester: what would happen to this call, without making it."""
        return self.policy.decide(Call(user, agent, tool, arguments or {}))

    async def tools(self) -> list[types.Tool]:
        merged: list[types.Tool] = []
        for up in self.upstreams.values():
            for tool in await up.list_tools():
                merged.append(tool.model_copy(update={"name": qualify(up.name, tool.name)}))
        return merged

    async def _list_tools(
        self, ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        user, agent = identity()
        visible = [t for t in await self.tools() if self.policy.may_use(user, agent, t.name)]
        return types.ListToolsResult(tools=visible)

    async def _call_tool(
        self, ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        parts = split(params.name)
        if parts is None or parts[0] not in self.upstreams:
            return _error(f"unknown tool {params.name!r}")
        upstream, tool = parts
        user, agent = identity()
        arguments = params.arguments or {}
        call = Call(user, agent, params.name, arguments)
        decision = self.policy.decide(call)
        shadow = self.shadow_policy.decide(call) if self.shadow_policy else None
        record = Record(
            time=time.time(),
            user=user,
            agent=agent,
            tool=params.name,
            effect=decision.effect,
            mode=decision.mode,
            rule_id=decision.rule_id,
            reason=decision.reason,
            shadow_effect=shadow.effect if shadow else None,
            shadow_rule_id=shadow.rule_id if shadow else None,
        )

        def finish(outcome: str, result: types.CallToolResult, **changes: Any) -> types.CallToolResult:
            self.records.append(replace(record, outcome=outcome, **changes))
            return result

        if decision.effect == "deny":
            return finish("denied", _error(f"denied: {decision.reason}"))
        if decision.effect == "approve":
            used = self.approvals.consume(user, agent, params.name, arguments)
            if used is None:
                pending = self.approvals.request(
                    user, agent, params.name, arguments, self.redactor.json(dict(arguments))
                )
                if self.approval_wait > 0 and decision.mode == "enforce":
                    await self.approvals.wait(pending, self.approval_wait)
                    used = self.approvals.consume(user, agent, params.name, arguments)
                if used is None:
                    state = self.approvals.get(pending.id)
                    if state is not None and state.state == "denied":
                        return finish("denied", _error("denied: a person refused this call"), approval_id=pending.id)
                    return finish(
                        "held",
                        _error(
                            f"approval required: ask a person to approve request {pending.id}, then retry the same call"
                        ),
                        approval_id=pending.id,
                    )
            record = replace(record, approval_id=used.id)
        if decision.mode == "dry-run":
            return finish(
                "dry-run", _error(f"dry run: would be allowed by rule {decision.rule_id}; nothing was called")
            )
        verdict = self.limiter.check(user, agent, params.name)
        if not verdict.ok:
            return finish("rate-limited", _error(f"{verdict.reason}; retry in {verdict.retry_after:.0f}s"))
        before = self.redactor.total
        clean_args = self.redactor.json(dict(arguments))
        try:
            result = await self.upstreams[upstream].call_tool(tool, clean_args)
        except Exception as e:  # an upstream failure must not leak its internals or take the gateway down
            return finish("upstream-error", _error(f"upstream {upstream} failed ({type(e).__name__})"))
        result = self._clean_result(result)
        return finish("forwarded", result, redactions=self.redactor.total - before)

    def _clean_result(self, result: types.CallToolResult) -> types.CallToolResult:
        content = []
        for block in result.content:
            if isinstance(block, types.TextContent):
                block = block.model_copy(update={"text": self.redactor.text(block.text)})
            content.append(block)
        structured = self.redactor.json(result.structured_content) if result.structured_content is not None else None
        return result.model_copy(update={"content": content, "structured_content": structured})

    def http_app(
        self,
        path: str = "/mcp",
        *,
        auth: AuthSettings | None = None,
        token_verifier: TokenVerifier | None = None,
        auth_server_provider: OAuthAuthorizationServerProvider[Any, Any, Any] | None = None,
    ) -> Starlette:
        """The streamable HTTP application. Upstreams are connected for the lifetime of the app.

        With `auth` and `token_verifier` every request needs a valid bearer token, and the app publishes Protected
        Resource Metadata. `auth_server_provider` additionally serves a development authorization server.
        """
        inner = self.server.streamable_http_app(
            streamable_http_path=path,
            auth=auth,
            token_verifier=token_verifier,
            auth_server_provider=auth_server_provider,
        )
        inner_lifespan = inner.router.lifespan_context

        @asynccontextmanager
        async def lifespan(app: Starlette) -> AsyncIterator[None]:
            async with self.running(), inner_lifespan(app):
                yield

        inner.router.lifespan_context = lifespan
        return inner


def _error(message: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(text=message)], is_error=True)

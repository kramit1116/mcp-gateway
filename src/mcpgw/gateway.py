"""The gateway's MCP front end: one server that lists and calls tools of all upstreams.

Agents connect here with any official client; the SDK serves both protocol eras (the initialize handshake and the
stateless 2026-07-28 revision). Later milestones put authentication, policy and audit in front of `call_tool`.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import mcp_types as types
from mcp.server import ServerRequestContext
from mcp.server.auth.provider import OAuthAuthorizationServerProvider, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.lowlevel import Server
from starlette.applications import Starlette

from mcpgw.upstream import Upstream, UpstreamConfig, qualify, split


class Gateway:
    def __init__(self, configs: list[UpstreamConfig]) -> None:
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

    async def tools(self) -> list[types.Tool]:
        merged: list[types.Tool] = []
        for up in self.upstreams.values():
            for tool in await up.list_tools():
                merged.append(tool.model_copy(update={"name": qualify(up.name, tool.name)}))
        return merged

    async def _list_tools(
        self, ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=await self.tools())

    async def _call_tool(
        self, ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        parts = split(params.name)
        if parts is None or parts[0] not in self.upstreams:
            return _error(f"unknown tool {params.name!r}")
        upstream, tool = parts
        return await self.upstreams[upstream].call_tool(tool, params.arguments)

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

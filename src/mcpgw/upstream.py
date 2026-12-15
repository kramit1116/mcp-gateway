"""Upstream connectors: the gateway's own MCP clients, one per configured tool server.

The gateway talks to upstreams with the official SDK client over streamable HTTP or stdio. Nothing the agent
sent (its token, its headers) is passed on; an upstream sees only the credentials in its own configuration.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from typing import Any

import httpx2
import mcp_types as types
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from mcp.client.streamable_http import streamable_http_client

SEPARATOR = "__"


@dataclass(frozen=True)
class UpstreamConfig:
    """One tool server. `name` becomes the prefix of its tools, so it must not contain the separator."""

    name: str
    url: str | None = None
    command: str | None = None
    args: tuple[str, ...] = ()
    env: Mapping[str, str] = field(default_factory=dict)
    headers: Mapping[str, str] = field(default_factory=dict)  # upstream credentials, never shown to agents

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", self.name):
            raise ValueError(f"upstream name {self.name!r} must be lowercase letters, digits and single hyphens")
        if not self.name or SEPARATOR in self.name:
            raise ValueError(f"upstream name {self.name!r} must be non-empty and must not contain {SEPARATOR!r}")
        if (self.url is None) == (self.command is None):
            raise ValueError(f"upstream {self.name!r} needs exactly one of url or command")


def qualify(upstream: str, tool: str) -> str:
    return f"{upstream}{SEPARATOR}{tool}"


def split(qualified: str) -> tuple[str, str] | None:
    upstream, sep, tool = qualified.partition(SEPARATOR)
    if not sep or not upstream or not tool:
        return None
    return upstream, tool


class Upstream:
    """A connected tool server."""

    def __init__(self, config: UpstreamConfig) -> None:
        self.config = config
        self._stack = AsyncExitStack()
        self._client: Client | None = None

    @property
    def name(self) -> str:
        return self.config.name

    async def connect(self) -> None:
        cfg = self.config
        target: Any
        if cfg.command is not None:
            target = StdioServerParameters(command=cfg.command, args=list(cfg.args), env=dict(cfg.env) or None)
        else:
            assert cfg.url is not None
            if cfg.headers:
                # The credential is attached on the gateway's own connection; agent headers never get this far.
                http = await self._stack.enter_async_context(httpx2.AsyncClient(headers=dict(cfg.headers)))
                target = streamable_http_client(cfg.url, http_client=http)
            else:
                target = cfg.url
        self._client = await self._stack.enter_async_context(Client(target))

    async def close(self) -> None:
        await self._stack.aclose()
        self._client = None

    @property
    def client(self) -> Client:
        if self._client is None:
            raise RuntimeError(f"upstream {self.name!r} is not connected")
        return self._client

    async def list_tools(self) -> list[types.Tool]:
        tools: list[types.Tool] = []
        cursor: str | None = None
        while True:
            page = await self.client.list_tools(cursor=cursor)
            tools.extend(page.tools)
            cursor = page.next_cursor
            if not cursor:
                return tools

    async def call_tool(self, tool: str, arguments: dict[str, Any] | None) -> types.CallToolResult:
        return await self.client.call_tool(tool, arguments)

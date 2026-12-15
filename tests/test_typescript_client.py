"""M1: the official TypeScript SDK client works against the gateway.

Needs node and `npm ci` in tests/ts; skipped when they are missing so a bare checkout still passes the suite.
"""

import asyncio
import json
import shutil
from pathlib import Path

import pytest

from mcpgw.gateway import Gateway
from mcpgw.policy.loader import allow_everything
from mcpgw.upstream import UpstreamConfig

from .conftest import example_http, serve

TS = Path(__file__).parent / "ts"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None or not (TS / "node_modules").exists(), reason="node or tests/ts/node_modules missing"
)


async def test_typescript_sdk_client_lists_and_calls_through_the_gateway() -> None:
    async with example_http("echo") as upstream_url:
        gw = Gateway([UpstreamConfig(name="echo", url=upstream_url)], allow_everything(), trust_first_sync=True)
        async with serve(gw.http_app()) as base:
            proc = await asyncio.create_subprocess_exec(
                "node", "client.mjs", f"{base}/mcp", cwd=TS,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )  # fmt: skip
            out, err = await asyncio.wait_for(proc.communicate(), 30)
    assert proc.returncode == 0, err.decode()
    result = json.loads(out)
    assert result["tools"] == ["echo__echo", "echo__add"]
    assert result["sum"] == "5"
    print("TypeScript client negotiated", result["protocol"])

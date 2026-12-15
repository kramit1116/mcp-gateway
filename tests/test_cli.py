"""The gateway as a program: stdio front end driven by the official client."""

import sys
from pathlib import Path

from mcp import Client
from mcp.client.stdio import StdioServerParameters


async def test_gateway_over_stdio_from_a_config_file(tmp_path: Path) -> None:
    cfg = tmp_path / "gw.yaml"
    cfg.write_text(
        f"upstreams:\n  - name: echo\n    command: {sys.executable}\n    args: [-m, mcpgw.examples.servers, echo]\n"
    )
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "mcpgw", "--config", str(cfg), "--allow-all", "--trust-first-sync"]
    )
    async with Client(params) as client:
        assert [t.name for t in (await client.list_tools()).tools] == ["echo__echo", "echo__add"]
        assert (await client.call_tool("echo__echo", {"text": "yo"})).content[0].text == "yo"  # type: ignore[union-attr]

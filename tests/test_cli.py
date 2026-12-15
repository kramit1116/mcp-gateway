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


async def test_data_dir_keeps_a_verifiable_audit_log(tmp_path: Path) -> None:
    import subprocess

    cfg = tmp_path / "gw.yaml"
    cfg.write_text(
        f"upstreams:\n  - name: echo\n    command: {sys.executable}\n    args: [-m, mcpgw.examples.servers, echo]\n"
    )
    data = tmp_path / "data"
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcpgw", "--config", str(cfg), "--allow-all", "--trust-first-sync", "--data-dir", str(data)],
    )
    async with Client(params) as client:
        await client.call_tool("echo__echo", {"text": "hi"})
    ok = subprocess.run(
        [sys.executable, "-m", "mcpgw.audit", str(data / "audit.db"), "--public-key", str(data / "audit.pub")],
        capture_output=True, text=True,
    )  # fmt: skip
    assert ok.returncode == 0 and "2 entries, OK" in ok.stdout, ok.stdout + ok.stderr
    import sqlite3

    con = sqlite3.connect(data / "audit.db")
    con.execute("UPDATE audit SET body='{}' WHERE seq=1")
    con.commit()
    bad = subprocess.run(
        [sys.executable, "-m", "mcpgw.audit", str(data / "audit.db"), "--public-key", str(data / "audit.pub")],
        capture_output=True, text=True,
    )  # fmt: skip
    assert bad.returncode == 1 and "TAMPERING DETECTED" in bad.stdout

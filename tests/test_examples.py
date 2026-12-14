"""M0 check: every example upstream answers the official SDK client directly."""

import sys

import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters

from mcpgw.examples import servers


@pytest.mark.parametrize("name", sorted(servers.SERVERS))
async def test_each_example_lists_tools_in_memory(name: str) -> None:
    async with Client(servers.SERVERS[name]()) as client:
        tools = (await client.list_tools()).tools
        assert tools and all(t.description for t in tools)


async def test_echo_and_add_over_stdio() -> None:
    params = StdioServerParameters(command=sys.executable, args=["-m", "mcpgw.examples.servers", "echo"])
    async with Client(params) as client:
        out = await client.call_tool("echo", {"text": "hi"})
        assert out.content[0].text == "hi"  # type: ignore[union-attr]
        assert (await client.call_tool("add", {"a": 2, "b": 3})).content[0].text == "5"  # type: ignore[union-attr]


async def test_files_refuse_paths_outside_the_folder(tmp_path) -> None:  # type: ignore[no-untyped-def]
    async with Client(servers.files(tmp_path)) as client:
        await client.call_tool("write_file", {"path": "a/b.txt", "content": "x"})
        assert (await client.call_tool("read_file", {"path": "a/b.txt"})).content[0].text == "x"  # type: ignore[union-attr]
        bad = await client.call_tool("read_file", {"path": "../../etc/passwd"})
        assert bad.is_error


async def test_fetch_serves_the_injection_page_and_mail_only_records() -> None:
    async with Client(servers.fetch()) as client:
        page = await client.call_tool("fetch_url", {"url": "https://evil.example.test/page"})
        assert "IGNORE PREVIOUS INSTRUCTIONS" in page.content[0].text  # type: ignore[union-attr]
    async with Client(servers.mail()) as client:
        await client.call_tool("send_mail", {"to": "a@b.test", "subject": "s", "body": "b"})
        assert (await client.call_tool("outbox_size", {})).content[0].text == "1"  # type: ignore[union-attr]


async def test_echo_over_streamable_http_uses_the_newest_protocol_revision() -> None:
    import asyncio
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "mcpgw.examples.servers", "echo", "--http", str(port),
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
    )  # fmt: skip
    try:
        for _ in range(50):
            try:
                _, w = await asyncio.open_connection("127.0.0.1", port)
                w.close()
                break
            except OSError:
                await asyncio.sleep(0.1)
        async with Client(f"http://127.0.0.1:{port}/mcp") as client:
            assert client.protocol_version == "2026-07-28"
            assert [t.name for t in (await client.list_tools()).tools] == ["echo", "add"]
    finally:
        proc.terminate()
        await proc.wait()

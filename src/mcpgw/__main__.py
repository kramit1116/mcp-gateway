"""Run the gateway: `python -m mcpgw --config gateway.yaml [--http PORT]` (stdio when no port is given)."""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

import uvicorn
from mcp.server.stdio import stdio_server

from mcpgw.config import load
from mcpgw.gateway import Gateway


async def serve_stdio(gateway: Gateway) -> None:
    async with gateway.running(), stdio_server() as (read, write):
        await gateway.server.run(read, write, gateway.server.create_initialization_options())


def main() -> None:
    ap = argparse.ArgumentParser(prog="mcpgw", description=__doc__)
    ap.add_argument("--config", type=Path, required=True)
    ap.add_argument("--http", type=int, metavar="PORT", help="serve streamable HTTP on this port instead of stdio")
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args()
    gateway = Gateway(load(a.config))
    if a.http is None:
        asyncio.run(serve_stdio(gateway))
    else:
        uvicorn.run(gateway.http_app(), host=a.host, port=a.http, log_level="info")


if __name__ == "__main__":
    main()

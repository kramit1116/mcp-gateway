"""Run the gateway: `python -m mcpgw --config gateway.yaml [--http PORT]` (stdio when no port is given)."""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

import uvicorn
from mcp.server.stdio import stdio_server

from mcpgw.auth.setup import authenticated_app, dev_auth
from mcpgw.config import load
from mcpgw.credentials import CredentialStore
from mcpgw.gateway import Gateway


async def serve_stdio(gateway: Gateway) -> None:
    async with gateway.running(), stdio_server() as (read, write):
        await gateway.server.run(read, write, gateway.server.create_initialization_options())


def main() -> None:
    ap = argparse.ArgumentParser(prog="mcpgw", description=__doc__)
    ap.add_argument("--config", type=Path, required=True)
    ap.add_argument("--http", type=int, metavar="PORT", help="serve streamable HTTP on this port instead of stdio")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--credentials", type=Path, help="encrypted credential store; the key is in MCPGW_CREDENTIAL_KEY")
    ap.add_argument(
        "--dev-auth",
        metavar="BASE_URL",
        help="require tokens and serve a development authorization server; BASE_URL is the public URL",
    )
    a = ap.parse_args()
    store = CredentialStore.from_environment(a.credentials) if a.credentials else None
    gateway = Gateway(load(a.config, store=store))
    if a.http is None:
        asyncio.run(serve_stdio(gateway))
    else:
        app = authenticated_app(gateway, dev_auth(a.dev_auth)) if a.dev_auth else gateway.http_app()
        uvicorn.run(app, host=a.host, port=a.http, log_level="info")


if __name__ == "__main__":
    main()

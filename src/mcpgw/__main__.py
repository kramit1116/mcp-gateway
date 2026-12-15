"""Run the gateway: `python -m mcpgw --config gateway.yaml [--http PORT]` (stdio when no port is given)."""

from __future__ import annotations

import argparse
import asyncio
import os
from pathlib import Path
from typing import Any

import uvicorn
from mcp.server.stdio import stdio_server

from mcpgw import logs
from mcpgw.admin import admin_app
from mcpgw.audit import AuditLog, load_or_create_key, public_pem
from mcpgw.auth.setup import authenticated_app, dev_auth
from mcpgw.config import load
from mcpgw.credentials import CredentialStore
from mcpgw.gateway import Gateway
from mcpgw.pins import PinStore
from mcpgw.policy.loader import allow_everything, load_limits
from mcpgw.policy.loader import load as load_policy


def open_audit(data_dir: Path, key_path: Path | None = None) -> AuditLog:
    data_dir.mkdir(parents=True, exist_ok=True)
    key = load_or_create_key(key_path or data_dir / "audit.key")
    (data_dir / "audit.pub").write_bytes(public_pem(key))
    return AuditLog(data_dir / "audit.db", key)


async def serve_stdio(gateway: Gateway) -> None:
    async with gateway.running(), stdio_server() as (read, write):
        await gateway.server.run(read, write, gateway.server.create_initialization_options())


async def serve_both(app: Any, admin: Any, host: str, port: int, admin_port: int) -> None:
    """The MCP endpoint and the admin UI in one process (they share the gateway's state), on two ports."""
    servers = [
        uvicorn.Server(uvicorn.Config(app, host=host, port=port, log_level="info")),
        uvicorn.Server(uvicorn.Config(admin, host=host, port=admin_port, log_level="info")),
    ]
    await asyncio.gather(*(s.serve() for s in servers))


def main() -> None:
    ap = argparse.ArgumentParser(prog="mcpgw", description=__doc__)
    ap.add_argument("--config", type=Path, required=True)
    ap.add_argument("--http", type=int, metavar="PORT", help="serve streamable HTTP on this port instead of stdio")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--policy", type=Path, help="policy YAML; without one every call is denied")
    ap.add_argument("--shadow-policy", type=Path, help="draft policy, evaluated and logged next to the live one")
    ap.add_argument(
        "--approval-wait", type=float, default=0.0, help="seconds a call waits for a person (0: answer at once)"
    )
    ap.add_argument("--data-dir", type=Path, help="keeps audit.db, audit.key and pins.json; default: in memory only")
    ap.add_argument(
        "--trust-first-sync", action="store_true", help="approve the tools of an upstream the first time it is seen"
    )
    ap.add_argument(
        "--audit-key", type=Path, help="signing key of the audit log; keep it outside --data-dir (default: inside)"
    )
    ap.add_argument("--admin-port", type=int, help="serve the admin UI on this port (needs MCPGW_ADMIN_TOKEN)")
    ap.add_argument("--allow-all", action="store_true", help="local experiments only: allow every call")
    ap.add_argument("--credentials", type=Path, help="encrypted credential store; the key is in MCPGW_CREDENTIAL_KEY")
    ap.add_argument(
        "--dev-auth",
        metavar="BASE_URL",
        help="require tokens and serve a development authorization server; BASE_URL is the public URL",
    )
    a = ap.parse_args()
    logs.setup()
    store = CredentialStore.from_environment(a.credentials) if a.credentials else None
    if a.allow_all and a.policy:
        ap.error("--allow-all and --policy exclude each other")
    policy = allow_everything() if a.allow_all else load_policy(a.policy) if a.policy else None
    shadow = load_policy(a.shadow_policy) if a.shadow_policy else None
    limiter = load_limits(a.policy) if a.policy else None  # limits live in the same file as the rules
    gateway = Gateway(
        load(a.config, store=store),
        policy,
        shadow,
        limiter=limiter,
        approval_wait=a.approval_wait,
        pins=PinStore(a.data_dir / "pins.json" if a.data_dir else None),
        audit=open_audit(a.data_dir, a.audit_key) if a.data_dir else None,
        trust_first_sync=a.trust_first_sync,
    )
    if a.http is None:
        asyncio.run(serve_stdio(gateway))
    else:
        app = authenticated_app(gateway, dev_auth(a.dev_auth)) if a.dev_auth else gateway.http_app()
        if a.admin_port is None:
            uvicorn.run(app, host=a.host, port=a.http, log_level="info")
        else:
            token = os.environ.get("MCPGW_ADMIN_TOKEN", "")
            if len(token) < 16:
                ap.error("--admin-port needs MCPGW_ADMIN_TOKEN, at least 16 characters")
            asyncio.run(serve_both(app, admin_app(gateway, token), a.host, a.http, a.admin_port))


if __name__ == "__main__":
    main()

"""The admin application.

Authentication is one static token (`MCPGW_ADMIN_TOKEN`), compared in constant time. A browser logs in once with a form
and receives a cookie that holds a keyed hash of the token, never the token. The cookie is HttpOnly and SameSite=Strict;
every state-changing form also carries a CSRF value derived from the token, so a page on another site cannot approve a
call. This is enough for one operator behind a trusted network or reverse proxy; it is not a multi-user login, and the
README says so. The admin app does not share a port with the MCP endpoint, so agent tokens never reach it.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time
from collections import Counter
from collections.abc import AsyncIterator
from dataclasses import asdict
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from mcpgw.gateway import Gateway, Record

HERE = Path(__file__).parent
COOKIE = "mcpgw_admin"
ADMIN = "admin"


def _mac(token: str, purpose: str) -> str:
    return hmac.new(token.encode(), purpose.encode(), hashlib.sha256).hexdigest()


class Admin:
    def __init__(self, gateway: Gateway, token: str) -> None:
        if len(token) < 16:
            raise ValueError("the admin token must be at least 16 characters")
        self.gw = gateway
        self.token = token
        self.env = Environment(
            loader=FileSystemLoader(HERE / "templates"), autoescape=select_autoescape(["html"]), trim_blocks=True
        )
        self.env.filters["utc"] = lambda t: time.strftime("%H:%M:%S", time.gmtime(float(t)))

    # --- authentication -------------------------------------------------------------------------------------
    def authenticated(self, request: Request) -> bool:
        header = request.headers.get("authorization", "")
        if header.lower().startswith("bearer "):
            return hmac.compare_digest(header[7:].strip().encode(), self.token.encode())
        cookie = request.cookies.get(COOKIE, "")
        return hmac.compare_digest(cookie.encode(), _mac(self.token, "session").encode())

    def csrf(self) -> str:
        return _mac(self.token, "csrf")

    def render(self, request: Request, name: str, status: int = 200, **ctx: Any) -> HTMLResponse:
        page = self.env.get_template(name).render(csrf=self.csrf(), path=request.url.path, **ctx)
        return HTMLResponse(page, status_code=status, headers={"Cache-Control": "no-store"})

    def guard(self, request: Request) -> Response | None:
        if not self.authenticated(request):
            if request.method == "GET" and "text/html" in request.headers.get("accept", ""):
                return RedirectResponse("/login", status_code=303)
            return PlainTextResponse("unauthorized", status_code=401)
        return None

    async def form(self, request: Request) -> dict[str, str] | None:
        """The submitted form, or None when the CSRF value is wrong."""
        data = {k: str(v) for k, v in (await request.form()).items()}
        if not hmac.compare_digest(data.get("csrf", "").encode(), self.csrf().encode()):
            return None
        return data

    # --- pages ----------------------------------------------------------------------------------------------
    async def login(self, request: Request) -> Response:
        if request.method == "POST":
            data = {k: str(v) for k, v in (await request.form()).items()}
            if hmac.compare_digest(data.get("token", "").encode(), self.token.encode()):
                resp = RedirectResponse("/calls", status_code=303)
                resp.set_cookie(COOKIE, _mac(self.token, "session"), httponly=True, samesite="strict", max_age=8 * 3600)
                return resp
            await asyncio.sleep(0.5)  # a small delay slows guessing
            return self.render(request, "login.html", 401, error="That token is not right.")
        return self.render(request, "login.html")

    async def logout(self, request: Request) -> Response:
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(COOKIE)
        return resp

    async def home(self, request: Request) -> Response:
        return RedirectResponse("/calls", status_code=303)

    async def calls(self, request: Request) -> Response:
        if (r := self.guard(request)) is not None:
            return r
        recent = [asdict(x) for x in list(self.gw.records)[-200:]][::-1]
        return self.render(request, "calls.html", records=recent, nav="calls", counts=_counts(self.gw.records))

    async def stream(self, request: Request) -> Response:
        if (r := self.guard(request)) is not None:
            return r
        from sse_starlette.sse import EventSourceResponse

        async def events() -> AsyncIterator[dict[str, str]]:
            last = self.gw.call_count
            while not await request.is_disconnected():
                now = self.gw.call_count
                if now != last:
                    fresh = list(self.gw.records)[-min(now - last, len(self.gw.records)) :]
                    for rec in fresh:
                        yield {"event": "call", "data": json.dumps(asdict(rec))}
                    last = now
                await asyncio.sleep(0.4)

        return EventSourceResponse(events(), ping=15)

    async def approvals(self, request: Request) -> Response:
        if (r := self.guard(request)) is not None:
            return r
        items = sorted(self.gw.approvals.all(), key=lambda a: -a.created)
        flash = request.query_params.get("done", "")
        return self.render(request, "approvals.html", items=items, nav="approvals", flash=flash, now=time.time())

    async def decide(self, request: Request) -> Response:
        if (r := self.guard(request)) is not None:
            return r
        if await self.form(request) is None:
            return PlainTextResponse("bad form token", status_code=403)
        if request.path_params["verdict"] not in ("approve", "deny"):
            return PlainTextResponse("not found", status_code=404)
        approve = request.path_params["verdict"] == "approve"
        try:
            self.gw.approvals.decide(request.path_params["id"], approve, ADMIN)
        except (KeyError, ValueError) as e:
            return RedirectResponse(f"/approvals?done={'error: ' + str(e)}", status_code=303)
        return RedirectResponse("/approvals?done=" + ("approved" if approve else "denied"), status_code=303)

    async def policy(self, request: Request) -> Response:
        if (r := self.guard(request)) is not None:
            return r
        ctx: dict[str, Any] = {"nav": "policy", "form": {"user": "", "agent": "", "tool": "", "args": "{}"}}
        if request.method == "POST":
            data = await self.form(request)
            if data is None:
                return PlainTextResponse("bad form token", status_code=403)
            ctx["form"] = {k: data.get(k, "") for k in ("user", "agent", "tool", "args")}
            try:
                args = json.loads(data.get("args") or "{}")
                if not isinstance(args, dict):
                    raise ValueError("the arguments must be a JSON object")
                who = (data["user"].strip(), data["agent"].strip(), data["tool"].strip())
                if not all(who):
                    raise ValueError("user, agent and tool are all needed")
                ctx["decision"] = self.gw.test_policy(*who, args)
            except (ValueError, KeyError) as e:
                ctx["error"] = f"Cannot test: {e}"
                return self.render(request, "policy.html", 400, **ctx)
        return self.render(request, "policy.html", **ctx)

    async def pins(self, request: Request) -> Response:
        if (r := self.guard(request)) is not None:
            return r
        pending = [
            {
                "name": p.name,
                "status": p.status,
                "diff": self.gw.pins.diff(p.name),
                "digest": self.gw.pins.current_digest(p.name),
            }
            for p in self.gw.pins.pending()
        ]
        approved = sorted(n for n, p in self.gw.pins.pins.items() if p.status == "approved")
        gone = sorted(n for n, p in self.gw.pins.pins.items() if p.status == "gone")
        return self.render(
            request, "pins.html", nav="pins", pending=pending, approved=approved, gone=gone,
            flash=request.query_params.get("done", ""),
        )  # fmt: skip

    async def pin_approve(self, request: Request) -> Response:
        if (r := self.guard(request)) is not None:
            return r
        data = await self.form(request)
        if data is None:
            return PlainTextResponse("bad form token", status_code=403)
        try:
            self.gw.pins.approve(data.get("name", ""), ADMIN, expect_digest=data.get("digest", ""))
        except (KeyError, ValueError) as e:
            return RedirectResponse(f"/pins?done=error: {e}", status_code=303)
        return RedirectResponse("/pins?done=approved", status_code=303)

    # --- health ---------------------------------------------------------------------------------------------
    async def healthz(self, request: Request) -> Response:
        return JSONResponse({"status": "ok"})

    async def readyz(self, request: Request) -> Response:
        checks = {"audit_writable": not self.gw.degraded, "upstreams": len(self.gw.upstreams)}
        return JSONResponse({"ready": not self.gw.degraded, **checks}, status_code=503 if self.gw.degraded else 200)

    async def metrics(self, request: Request) -> Response:
        if (r := self.guard(request)) is not None:
            return r
        lines = ["# TYPE mcpgw_calls_total counter"]
        for outcome, n in sorted(Counter(x.outcome for x in self.gw.records).items()):
            lines.append(f'mcpgw_calls_total{{outcome="{outcome}"}} {n}')
        lines += [
            "# TYPE mcpgw_approvals_pending gauge",
            f"mcpgw_approvals_pending {len(self.gw.approvals.pending())}",
            "# TYPE mcpgw_pins_pending gauge",
            f"mcpgw_pins_pending {len(self.gw.pins.pending())}",
            "# TYPE mcpgw_rate_limit_refusals_total counter",
            f"mcpgw_rate_limit_refusals_total {self.gw.limiter.hits}",
            "# TYPE mcpgw_audit_degraded gauge",
            f"mcpgw_audit_degraded {int(self.gw.degraded)}",
            "# TYPE mcpgw_redactions_total counter",
        ]
        for kind, n in sorted(self.gw.redactor.hits.items()):
            lines.append(f'mcpgw_redactions_total{{kind="{kind}"}} {n}')
        by_effect = Counter(x.effect for x in self.gw.records)
        lines.append("# TYPE mcpgw_decisions_total counter")
        for effect, n in sorted(by_effect.items()):
            lines.append(f'mcpgw_decisions_total{{effect="{effect}"}} {n}')
        return PlainTextResponse("\n".join(lines) + "\n")


def _counts(records: Any) -> dict[str, int]:
    c = Counter(r.outcome for r in records)
    return {k: c.get(k, 0) for k in ("forwarded", "held", "denied", "dry-run", "rate-limited", "pin-blocked")}


def admin_app(gateway: Gateway, token: str) -> Starlette:
    a = Admin(gateway, token)
    routes = [
        Route("/", a.home),
        Route("/login", a.login, methods=["GET", "POST"]),
        Route("/logout", a.logout, methods=["POST"]),
        Route("/calls", a.calls),
        Route("/calls/stream", a.stream),
        Route("/approvals", a.approvals),
        Route("/approvals/{id}/{verdict:str}", a.decide, methods=["POST"]),
        Route("/policy", a.policy, methods=["GET", "POST"]),
        Route("/pins", a.pins),
        Route("/pins/approve", a.pin_approve, methods=["POST"]),
        Route("/healthz", a.healthz),
        Route("/readyz", a.readyz),
        Route("/metrics", a.metrics),
        Mount("/static", StaticFiles(directory=HERE / "static"), name="static"),
    ]
    return Starlette(routes=routes)


__all__ = ["Admin", "Record", "admin_app"]

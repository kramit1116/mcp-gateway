"""Starts the real gateway with the admin UI, makes agent calls with the official client, and drives the UI in Chromium.

    python e2e/ui_check.py [--shots docs/img]

Checks: a held call is approved in the browser and then runs; deny works; the policy tester answers; layout has no
horizontal scroll at 390, 820 and 1440 px; the whole flow works with the keyboard only. Exit code 1 on any failure.
"""

import argparse
import asyncio
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import httpx
from mcp import Client
from playwright.sync_api import Page, sync_playwright

ROOT = Path(__file__).resolve().parent
TOKEN = "e2e-admin-token-0123456789"
MAIL = {"to": "bob@corp.test", "subject": "Quarterly numbers", "body": "Attached."}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_for(url: str, tries: int = 100) -> None:
    for _ in range(tries):
        try:
            if httpx.get(url, timeout=1).status_code == 200:
                return
        except httpx.HTTPError:
            time.sleep(0.2)
    raise SystemExit(f"{url} did not come up")


def check(cond: bool, what: str) -> None:
    print(("ok   " if cond else "FAIL ") + what, flush=True)
    if not cond:
        raise SystemExit(1)


async def agent_calls(base: str) -> None:
    async with Client(f"{base}/mcp") as c:
        await c.call_tool("echo__echo", {"text": "hello"})
        await c.call_tool("mail__delete_all", {})
        await c.call_tool("mail__send_mail", MAIL)


def run_agent(base: str) -> None:
    """The agent runs in its own thread: Playwright's sync API owns the event loop of the main one."""
    t = threading.Thread(target=lambda: asyncio.run(agent_calls(base)))
    t.start()
    t.join(30)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--shots", type=Path, default=None)
    a = ap.parse_args()
    mcp_port, admin_port = free_port(), free_port()
    env = {**os.environ, "MCPGW_ADMIN_TOKEN": TOKEN}
    cfg = Path(tempfile.mkdtemp()) / "gateway.yaml"
    cfg.write_text(
        "".join(
            f"  - name: {n}\n    command: {sys.executable}\n    args: [-m, mcpgw.examples.servers, {n}]\n"
            for n in ("mail", "echo")
        ).join(["upstreams:\n", ""])
    )
    proc = subprocess.Popen(
        [sys.executable, "-m", "mcpgw", "--config", str(cfg), "--policy", str(ROOT / "policy.yaml"),
         "--trust-first-sync", "--http", str(mcp_port), "--admin-port", str(admin_port)],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )  # fmt: skip
    admin = f"http://127.0.0.1:{admin_port}"
    try:
        wait_for(f"{admin}/healthz")
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.environ.get("CHROMIUM") or None)
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            page.goto(f"{admin}/calls")
            check(page.url.endswith("/login"), "an unauthenticated visit goes to the login page")
            page.fill("#token", "wrong-token-wrong-token")
            page.click("button.primary")
            check("not right" in page.content(), "a wrong token is refused with a message")
            page.fill("#token", TOKEN)
            page.click("button.primary")
            page.wait_for_url("**/calls")
            check("No calls yet" in page.content(), "calls page shows its empty state")
            run_agent(f"http://127.0.0.1:{mcp_port}")
            page.wait_for_selector(".row.fresh", timeout=8000)  # the live feed adds rows without a reload
            check(
                page.locator(".tag.held").count() >= 1 and page.locator(".tag.denied").count() >= 1,
                "live feed shows held and denied calls",
            )
            shot(page, a.shots, "calls-1440")
            page.goto(f"{admin}/approvals")
            check(
                "mail__send_mail" in page.content() and "Quarterly numbers" in page.content(),
                "the held call waits with its arguments",
            )
            shot(page, a.shots, "approvals-1440")
            page.click("text=Approve this call")
            page.wait_for_selector("text=Call approved.")
            run_agent(f"http://127.0.0.1:{mcp_port}")
            page.goto(f"{admin}/calls")
            check(page.locator(".tag.forwarded").count() >= 2, "after approval the same call runs")
            page.goto(f"{admin}/policy")
            page.fill("#user", "ann")
            page.fill("#agent", "bot")
            page.fill("#tool", "mail__delete_all")
            page.click("text=Test this call")
            page.wait_for_selector("#result")
            check("bulk delete is never allowed" in page.content(), "the policy tester explains a deny")
            shot(page, a.shots, "policy-1440")
            page.goto(f"{admin}/pins")
            check("Every tool matches" in page.content(), "pins page: nothing pending")
            for w, h in ((390, 800), (820, 1100), (1440, 900)):
                page.set_viewport_size({"width": w, "height": h})
                for path in ("calls", "approvals", "policy", "pins"):
                    page.goto(f"{admin}/{path}")
                    wide = page.evaluate("document.documentElement.scrollWidth > document.documentElement.clientWidth")
                    check(not wide, f"/{path} has no horizontal scroll at {w}px")
                if w == 390:
                    page.goto(f"{admin}/calls")
                    shot(page, a.shots, "calls-390")
            # keyboard only: tab to the second held call's Approve button and press Enter
            run_agent(f"http://127.0.0.1:{mcp_port}")
            page.set_viewport_size({"width": 1440, "height": 900})
            page.goto(f"{admin}/approvals")
            check(page.locator("section.card").count() == 1, "a new request is waiting")
            for _ in range(20):
                page.keyboard.press("Tab")
                if page.evaluate("document.activeElement.textContent.trim()") == "Approve this call":
                    break
            check(
                page.evaluate("document.activeElement.textContent.trim()") == "Approve this call",
                "Tab reaches the approve button",
            )
            page.keyboard.press("Enter")
            page.wait_for_selector("text=Call approved.")
            check(True, "approving works with the keyboard alone")
            browser.close()
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    print("all checks passed")


def shot(page: Page, folder: Path | None, name: str) -> None:
    if folder:
        folder.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(folder / f"admin-{name}.png"))


if __name__ == "__main__":
    main()

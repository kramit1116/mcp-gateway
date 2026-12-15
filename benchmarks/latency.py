"""Added latency and throughput of the gateway: the same echo call made directly and through the gateway.

Both paths use the official SDK client over streamable HTTP to the same upstream process. The gateway runs with a
policy (argument condition), redaction, the SQLite audit chain and pin checks switched on. Run:
    python benchmarks/latency.py --out results/latency.json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import Client

from mcpgw.attacks.suite import serve
from mcpgw.audit import AuditLog
from mcpgw.gateway import Gateway
from mcpgw.policy.loader import parse
from mcpgw.upstream import UpstreamConfig


def pct(xs: list[float], p: float) -> float:
    s = sorted(xs)
    return round(s[min(len(s) - 1, int(p / 100 * len(s)))], 3)


def summary(ms: list[float]) -> dict[str, float]:
    return {"p50": pct(ms, 50), "p90": pct(ms, 90), "p99": pct(ms, 99), "mean": round(statistics.mean(ms), 3)}


async def sequential(url: str, tool: str, n: int) -> list[float]:
    out: list[float] = []
    async with Client(url) as c:
        for _ in range(20):  # warm-up
            await c.call_tool(tool, {"text": "warm"})
        for i in range(n):
            t = time.perf_counter()
            r = await c.call_tool(tool, {"text": f"payload {i}"})
            out.append((time.perf_counter() - t) * 1000)
            assert not r.is_error
    return out


async def concurrent(url: str, tool: str, workers: int, seconds: float) -> dict[str, float]:
    lat: list[float] = []
    stop = time.perf_counter() + seconds

    async def worker() -> None:
        async with Client(url) as c:
            while time.perf_counter() < stop:
                t = time.perf_counter()
                r = await c.call_tool(tool, {"text": "x"})
                lat.append((time.perf_counter() - t) * 1000)
                assert not r.is_error

    t0 = time.perf_counter()
    await asyncio.gather(*(worker() for _ in range(workers)))
    elapsed = time.perf_counter() - t0
    return {"calls": len(lat), "calls_per_second": round(len(lat) / elapsed, 1), **summary(lat)}


async def main_async(a: argparse.Namespace) -> dict:
    with tempfile.TemporaryDirectory() as d:
        port = 18765
        up = subprocess.Popen(
            [sys.executable, "-m", "mcpgw.examples.servers", "echo", "--http", str(port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )  # fmt: skip
        await asyncio.sleep(3)
        try:
            direct_url = f"http://127.0.0.1:{port}/mcp"
            policy = parse(
                {"rules": [{"id": "echo", "effect": "allow", "tools": ["echo__echo"],
                            "when": [{"arg": "text", "max_length": 1000}]}]}
            )  # fmt: skip
            audit = AuditLog(Path(d) / "audit.db", Ed25519PrivateKey.generate())
            gw = Gateway([UpstreamConfig(name="echo", url=direct_url)], policy, trust_first_sync=True, audit=audit)
            async with serve(gw.http_app()) as base:
                gw_url = f"{base}/mcp"
                direct = await sequential(direct_url, "echo", a.n)
                via = await sequential(gw_url, "echo__echo", a.n)
                conc_direct = await concurrent(direct_url, "echo", a.workers, a.seconds)
                conc_gw = await concurrent(gw_url, "echo__echo", a.workers, a.seconds)
            entries = len(audit.entries(limit=10**9))
        finally:
            up.terminate()
            up.wait()
    return {
        "sequential_ms": {
            "n": a.n,
            "direct": summary(direct),
            "gateway": summary(via),
            "added_p50": round(pct(via, 50) - pct(direct, 50), 3),
            "added_p99": round(pct(via, 99) - pct(direct, 99), 3),
        },
        "concurrent": {"workers": a.workers, "seconds": a.seconds, "direct": conc_direct, "gateway": conc_gw},
        "audit_entries_written": entries,
        "environment": {
            "python": platform.python_version(), "platform": platform.platform(),
            "cpus": __import__("os").cpu_count(), "date": time.strftime("%Y-%m-%d"),
            "commit": subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip(),
            "note": "client, gateway and upstream share one machine, so numbers include client cost",
        },
    }  # fmt: skip


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=300)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--seconds", type=float, default=8)
    ap.add_argument("--out", default="results/latency.json")
    a = ap.parse_args()
    __import__("logging").getLogger("mcpgw").setLevel("WARNING")  # keep the report readable
    r = asyncio.run(main_async(a))
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(r, indent=2))
    print(json.dumps(r["sequential_ms"], indent=1))
    print(json.dumps(r["concurrent"], indent=1))


if __name__ == "__main__":
    main()

"""Read policy YAML.

modes:
  - {agent: "experimental-*", mode: dry-run}
rules:
  - id: read-shared-files
    effect: allow
    users: ["*"]
    agents: ["*"]
    tools: ["files__read_file"]
    when:
      - {arg: path, path_under: /srv/shared}
      - {arg: path, max_length: 200}
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from mcpgw.limits import Budget, Limiter, RateLimit
from mcpgw.policy.engine import Condition, Policy, Rule

_RULE_KEYS = {"id", "effect", "users", "agents", "tools", "when", "reason"}


def _strs(value: Any, default: tuple[str, ...]) -> tuple[str, ...]:
    if value is None:
        return default
    return (value,) if isinstance(value, str) else tuple(str(v) for v in value)


def parse(data: dict[str, Any]) -> Policy:
    rules: list[Rule] = []
    seen: set[str] = set()
    for item in data.get("rules") or []:
        unknown = set(item) - _RULE_KEYS
        if unknown:
            raise ValueError(f"rule {item.get('id')!r}: unknown keys {sorted(unknown)}")
        rid = str(item["id"])
        if rid in seen:
            raise ValueError(f"duplicate rule id {rid!r}")
        seen.add(rid)
        if item["effect"] not in ("allow", "deny", "approve"):
            raise ValueError(f"rule {rid!r}: effect must be allow, deny or approve")
        conditions = []
        for cond in item.get("when") or []:
            ops = [k for k in cond if k != "arg"]
            if "arg" not in cond or len(ops) != 1:
                raise ValueError(f"rule {rid!r}: a condition needs `arg` and exactly one test, got {cond}")
            conditions.append(Condition(str(cond["arg"]), ops[0], cond[ops[0]]))
        rules.append(
            Rule(
                id=rid,
                effect=item["effect"],
                users=_strs(item.get("users"), ("*",)),
                agents=_strs(item.get("agents"), ("*",)),
                tools=_strs(item.get("tools"), ("*",)),
                when=tuple(conditions),
                reason=str(item.get("reason", "")),
            )
        )
    modes = []
    for m in data.get("modes") or []:
        if m.get("mode") not in ("enforce", "dry-run"):
            raise ValueError(f"unknown mode {m.get('mode')!r}")
        modes.append((str(m["agent"]), m["mode"]))
    return Policy(tuple(rules), tuple(modes))


def load(path: Path) -> Policy:
    return parse(yaml.safe_load(path.read_text()) or {})


def allow_everything() -> Policy:
    """For tests and local experiments only. The command line needs an explicit flag to use it."""
    return parse({"rules": [{"id": "allow-all", "effect": "allow"}]})


def parse_limits(data: dict[str, Any]) -> Limiter:
    """`rate_limits: [{scope: user, per_second: 5, burst: 10, tools: ["mail__*"]}]` and
    `budgets: [{tools: ["mail__*"], calls_per_day: 20, units_per_day: 100, cost_per_call: 1}]`."""
    rates = tuple(
        RateLimit(
            scope=r["scope"],
            per_second=float(r["per_second"]),
            burst=float(r.get("burst", r["per_second"])),
            tools=_strs(r.get("tools"), ("*",)),
        )
        for r in data.get("rate_limits") or []
    )
    for r in rates:
        if r.scope not in ("user", "agent", "tool", "user+tool") or r.per_second <= 0 or r.burst < 1:
            raise ValueError(f"bad rate limit {r}")
    budgets = tuple(
        Budget(
            tools=_strs(b.get("tools"), ("*",)),
            calls_per_day=b.get("calls_per_day"),
            units_per_day=b.get("units_per_day"),
            cost_per_call=float(b.get("cost_per_call", 1)),
        )
        for b in data.get("budgets") or []
    )
    return Limiter(rate_limits=rates, budgets=budgets)


def load_limits(path: Path) -> Limiter:
    return parse_limits(yaml.safe_load(path.read_text()) or {})

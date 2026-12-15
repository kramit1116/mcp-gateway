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

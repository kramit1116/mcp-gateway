"""Tool pinning: a tool is usable only while its definition is the one an admin approved.

The digest covers everything an agent's model reads or relies on: name, description, input and output schema and
annotations. A new tool, or a tool whose digest changed, is hidden from agents and its calls are refused until an
admin approves it. This is the defence against a tool server that changes a description later ("rug pull").
"""

from __future__ import annotations

import difflib
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import mcp_types as types

Status = Literal["approved", "new", "changed", "gone"]


def definition(tool: types.Tool) -> dict[str, Any]:
    return {
        "name": tool.name,
        "title": tool.title,
        "description": tool.description,
        "input_schema": tool.input_schema,
        "output_schema": tool.output_schema,
        "annotations": tool.annotations.model_dump(mode="json", exclude_none=True) if tool.annotations else None,
    }


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, indent=1, ensure_ascii=False)


def digest(tool: types.Tool) -> str:
    return hashlib.sha256(canonical(definition(tool)).encode()).hexdigest()


@dataclass
class Pin:
    name: str  # qualified: upstream__tool
    current: dict[str, Any] | None = None  # last definition seen from the upstream
    approved: dict[str, Any] | None = None  # the definition an admin accepted
    approved_by: str | None = None

    @property
    def status(self) -> Status:
        if self.current is None:
            return "gone"
        if self.approved is None:
            return "new"
        return "approved" if canonical(self.current) == canonical(self.approved) else "changed"


@dataclass
class PinStore:
    path: Path | None = None
    pins: dict[str, Pin] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.path and self.path.exists():
            for name, item in json.loads(self.path.read_text()).items():
                self.pins[name] = Pin(name, None, item["approved"], item.get("approved_by"))

    def _save(self) -> None:
        if self.path:
            data = {
                n: {"approved": p.approved, "approved_by": p.approved_by} for n, p in self.pins.items() if p.approved
            }
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=1, sort_keys=True))
            tmp.replace(self.path)

    def observe(self, upstream: str, tools: list[types.Tool], qualify: Any) -> list[tuple[str, Status]]:
        """Record what the upstream offers now. Returns (tool, status) for everything that is not simply approved."""
        seen: set[str] = set()
        problems: list[tuple[str, Status]] = []
        for tool in tools:
            name = qualify(upstream, tool.name)
            seen.add(name)
            pin = self.pins.setdefault(name, Pin(name))
            pin.current = definition(tool)
            if pin.status != "approved":
                problems.append((name, pin.status))
        for name, pin in self.pins.items():
            if name.startswith(f"{upstream}__") and name not in seen:
                pin.current = None
                problems.append((name, "gone"))
        return problems

    def status(self, name: str) -> Status | None:
        pin = self.pins.get(name)
        return pin.status if pin else None

    def usable(self, name: str) -> bool:
        return self.status(name) == "approved"

    def current_digest(self, name: str) -> str | None:
        pin = self.pins.get(name)
        if pin is None or pin.current is None:
            return None
        return hashlib.sha256(canonical(pin.current).encode()).hexdigest()

    def approve(self, name: str, by: str, *, expect_digest: str | None = None) -> None:
        """Approve the current definition. With `expect_digest`, only if it is still the one the admin was shown."""
        pin = self.pins[name]
        if pin.current is None:
            raise ValueError(f"{name} is not offered by its upstream any more")
        if expect_digest is not None and expect_digest != self.current_digest(name):
            raise ValueError(f"{name} changed again since you read it: review the new diff")
        pin.approved, pin.approved_by = pin.current, by
        self._save()

    def approve_upstream(self, upstream: str, by: str) -> list[str]:
        """Approve everything an upstream offers right now: the explicit first-sync step."""
        names = [n for n, p in self.pins.items() if n.startswith(f"{upstream}__") and p.current is not None]
        for n in names:
            self.approve(n, by)
        return names

    def diff(self, name: str) -> str:
        """Unified diff from the approved definition to the current one (empty when equal)."""
        pin = self.pins[name]
        old = canonical(pin.approved).splitlines() if pin.approved else []
        new = canonical(pin.current).splitlines() if pin.current else []
        return "\n".join(difflib.unified_diff(old, new, "approved", "current", lineterm="", n=2))

    def pending(self) -> list[Pin]:
        return [p for p in self.pins.values() if p.status in ("new", "changed")]

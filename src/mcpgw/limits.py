"""Rate limits (token buckets) and daily budgets, in process.

Counters live in memory, so they reset on restart and are per gateway instance. That is the stated limit of the single
instance design; several instances would share the counters in Redis.
"""

from __future__ import annotations

import fnmatch
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

Scope = Literal["user", "agent", "tool", "user+tool"]


@dataclass(frozen=True)
class RateLimit:
    scope: Scope
    per_second: float
    burst: float
    tools: tuple[str, ...] = ("*",)


@dataclass(frozen=True)
class Budget:
    """Per user and day: at most `calls_per_day` calls and `units_per_day` cost units over the matching tools."""

    tools: tuple[str, ...]
    calls_per_day: int | None = None
    units_per_day: float | None = None
    cost_per_call: float = 1.0


@dataclass
class _Bucket:
    tokens: float
    updated: float


@dataclass(frozen=True)
class Verdict:
    ok: bool
    reason: str = ""
    retry_after: float = 0.0


OK = Verdict(True)


@dataclass
class Limiter:
    rate_limits: tuple[RateLimit, ...] = ()
    budgets: tuple[Budget, ...] = ()
    clock: Callable[[], float] = time.time
    hits: int = 0  # refusals so far, for metrics
    _buckets: dict[tuple[Any, ...], _Bucket] = field(default_factory=dict)
    _spent: dict[tuple[Any, ...], list[float]] = field(
        default_factory=dict
    )  # (day, user, budget index) -> [calls, units]

    def check(self, user: str, agent: str, tool: str) -> Verdict:
        """Charge one call. Either every limit passes and is charged, or nothing is charged."""
        now = self.clock()
        buckets: list[tuple[tuple[Any, ...], RateLimit]] = []
        for i, rl in enumerate(self.rate_limits):
            if not any(fnmatch.fnmatchcase(tool, p) for p in rl.tools):
                continue
            who = {"user": (user,), "agent": (agent,), "tool": (tool,), "user+tool": (user, tool)}[rl.scope]
            key = (i, *who)
            b = self._buckets.setdefault(key, _Bucket(rl.burst, now))
            b.tokens = min(rl.burst, b.tokens + (now - b.updated) * rl.per_second)
            b.updated = now
            if b.tokens < 1:
                self.hits += 1
                wait = (1 - b.tokens) / rl.per_second
                return Verdict(False, f"rate limit ({rl.scope}) exceeded", wait)
            buckets.append((key, rl))
        day = int(now // 86400)
        charges: list[tuple[tuple[Any, ...], Budget]] = []
        for i, bud in enumerate(self.budgets):
            if not any(fnmatch.fnmatchcase(tool, p) for p in bud.tools):
                continue
            key = (day, user, i)
            calls, units = self._spent.get(key, [0, 0.0])
            if bud.calls_per_day is not None and calls + 1 > bud.calls_per_day:
                self.hits += 1
                return Verdict(False, "daily call budget used up", (day + 1) * 86400 - now)
            if bud.units_per_day is not None and units + bud.cost_per_call > bud.units_per_day:
                self.hits += 1
                return Verdict(False, "daily cost budget used up", (day + 1) * 86400 - now)
            charges.append((key, bud))
        for key, _ in buckets:
            self._buckets[key].tokens -= 1
        for key, bud in charges:
            spent = self._spent.setdefault(key, [0, 0.0])
            spent[0] += 1
            spent[1] += bud.cost_per_call
        self._forget_old_days(day)
        return OK

    def _forget_old_days(self, day: int) -> None:
        for key in [k for k in self._spent if k[0] != day]:
            del self._spent[key]

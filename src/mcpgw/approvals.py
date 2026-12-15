"""Human approval for risky calls.

An approval names exactly one call: user, agent, tool and the SHA-256 of the canonical arguments. It works once, and
only until it expires. If the agent retries with other arguments, that is a different call and needs its own approval.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

State = Literal["pending", "approved", "denied", "used", "expired"]


def args_hash(arguments: Mapping[str, Any]) -> str:
    canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass
class Approval:
    id: str
    user: str
    agent: str
    tool: str
    digest: str
    preview: dict[str, Any]  # redacted arguments, what the approver sees
    created: float
    expires: float
    state: State = "pending"
    decided_by: str | None = None
    event: asyncio.Event = field(default_factory=asyncio.Event, repr=False)


class ApprovalStore:
    def __init__(self, *, ttl: float = 900.0, clock: Callable[[], float] = time.time) -> None:
        self.ttl = ttl
        self.clock = clock
        self._items: dict[str, Approval] = {}

    def _refresh(self, a: Approval) -> Approval:
        if a.state in ("pending", "approved") and a.expires < self.clock():
            a.state = "expired"
            a.event.set()
        return a

    def request(
        self, user: str, agent: str, tool: str, arguments: Mapping[str, Any], preview: dict[str, Any]
    ) -> Approval:
        """The pending approval for this exact call; the same call asked twice shares one."""
        digest = args_hash(arguments)
        for a in self._items.values():
            if (a.user, a.agent, a.tool, a.digest) == (user, agent, tool, digest) and self._refresh(
                a
            ).state == "pending":
                return a
        now = self.clock()
        a = Approval(secrets.token_urlsafe(9), user, agent, tool, digest, preview, now, now + self.ttl)
        self._items[a.id] = a
        return a

    def consume(self, user: str, agent: str, tool: str, arguments: Mapping[str, Any]) -> Approval | None:
        """Use up an approval that matches this call exactly, or return None."""
        digest = args_hash(arguments)
        for a in self._items.values():
            if (a.user, a.agent, a.tool, a.digest) == (user, agent, tool, digest) and self._refresh(
                a
            ).state == "approved":
                a.state = "used"
                return a
        return None

    def decide(self, approval_id: str, approve: bool, by: str) -> Approval:
        a = self._items.get(approval_id)
        if a is None:
            raise KeyError(approval_id)
        if self._refresh(a).state != "pending":
            raise ValueError(f"approval is already {a.state}")
        a.state = "approved" if approve else "denied"
        a.decided_by = by
        a.event.set()
        return a

    def get(self, approval_id: str) -> Approval | None:
        a = self._items.get(approval_id)
        return self._refresh(a) if a else None

    def pending(self) -> list[Approval]:
        return [a for a in self._items.values() if self._refresh(a).state == "pending"]

    def all(self) -> list[Approval]:
        return [self._refresh(a) for a in self._items.values()]

    async def wait(self, a: Approval, timeout: float) -> State:
        try:
            await asyncio.wait_for(a.event.wait(), timeout)
        except TimeoutError:
            pass
        return self._refresh(a).state

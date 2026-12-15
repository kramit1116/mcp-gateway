"""The policy engine: deny by default, deny beats approve beats allow.

A rule matches a call when user, agent and tool globs match and every condition holds on the normalised arguments.
A condition on an argument that is missing, of the wrong type or cannot be normalised does not hold, so such a call
never matches an allow rule. Rules are data (YAML); this module has no side effects.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Literal

from mcpgw.policy import normalize

Effect = Literal["allow", "deny", "approve"]
Mode = Literal["enforce", "dry-run"]
_STRICTNESS = {"allow": 0, "approve": 1, "deny": 2}


@dataclass(frozen=True)
class Condition:
    """One test on one argument. `arg` is a dotted path (`options.0.url`)."""

    arg: str
    op: str
    value: Any
    fail_closed: bool = False  # set by the rule: True for deny and approve rules

    OPS = frozenset(
        {
            "equals",
            "in",
            "regex",
            "min",
            "max",
            "max_length",
            "url_host_in",
            "path_under",
            "not_url_userinfo",
            "present",
        }
    )

    def __post_init__(self) -> None:
        if self.op not in self.OPS:
            raise ValueError(f"unknown condition {self.op!r}")
        if self.op == "regex":
            try:
                re.compile(self.value)
            except re.error as e:
                raise ValueError(f"bad regular expression {self.value!r}: {e}") from e

    def holds(self, args: Mapping[str, Any]) -> bool:
        found, value = lookup(args, self.arg)
        if self.op == "present":
            return found == bool(self.value)
        if not found:
            return False
        try:
            return self._test(value)
        except normalize.Suspicious:
            return self.fail_closed  # a value too strange to check: a restricting rule applies, an allow rule does not

    def _test(self, value: Any) -> bool:
        op = self.op
        if op == "equals":
            if isinstance(value, bool) != isinstance(self.value, bool):
                return False  # True must not equal 1
            return bool(value == self.value)
        if op == "in":
            return bool(value in self.value)
        if op in ("min", "max"):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise normalize.Suspicious("not a number")
            return bool(value >= self.value if op == "min" else value <= self.value)
        if not isinstance(value, str):
            raise normalize.Suspicious("not a string")
        if op == "max_length":
            return bool(len(value) <= self.value)
        if op == "regex":
            return re.fullmatch(self.value, normalize.text(value), re.DOTALL) is not None
        if op == "path_under":
            return any(normalize.is_under(value, prefix) for prefix in _as_list(self.value))
        parsed = normalize.url(value)
        if op == "url_host_in":
            if parsed.has_userinfo:  # `https://a@evil.test/`: allow rules do not match it, deny rules do
                raise normalize.Suspicious("user-info in URL")
            return normalize.host_matches(parsed.host, _as_list(self.value))
        if op == "not_url_userinfo":
            return not parsed.has_userinfo
        raise AssertionError(op)  # pragma: no cover


def _as_list(value: Any) -> list[str]:
    return [value] if isinstance(value, str) else list(value)


def lookup(args: Mapping[str, Any], dotted: str) -> tuple[bool, Any]:
    cur: Any = args
    for part in dotted.split("."):
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return False, None
    return True, cur


@dataclass(frozen=True)
class Rule:
    id: str
    effect: Effect
    users: tuple[str, ...] = ("*",)
    agents: tuple[str, ...] = ("*",)
    tools: tuple[str, ...] = ("*",)
    when: tuple[Condition, ...] = ()
    reason: str = ""

    def __post_init__(self) -> None:
        if self.effect != "allow":  # deny and approve rules must not be escaped by an argument the checks cannot read
            object.__setattr__(
                self, "when", tuple(c if c.fail_closed else replace(c, fail_closed=True) for c in self.when)
            )

    def matches(self, call: Call) -> bool:
        return (
            _glob(self.users, call.user)
            and _glob(self.agents, call.agent)
            and _glob(self.tools, call.tool)
            and all(c.holds(call.arguments) for c in self.when)
        )


def _glob(patterns: tuple[str, ...], value: str) -> bool:
    return any(fnmatch.fnmatchcase(value, p) for p in patterns)


@dataclass(frozen=True)
class Call:
    user: str
    agent: str
    tool: str  # qualified: `upstream__tool`
    arguments: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Decision:
    effect: Effect
    rule_id: str | None  # None means the default deny
    reason: str
    matched: tuple[str, ...] = ()  # every rule that matched, for the policy tester and the audit log
    mode: Mode = "enforce"

    @property
    def runs(self) -> bool:
        """Whether the call goes upstream right away."""
        return self.effect == "allow" and self.mode == "enforce"


@dataclass(frozen=True)
class Policy:
    rules: tuple[Rule, ...]
    modes: tuple[tuple[str, Mode], ...] = ()  # (agent glob, mode); the first match wins, default enforce

    def mode_for(self, agent: str) -> Mode:
        for pattern, mode in self.modes:
            if fnmatch.fnmatchcase(agent, pattern):
                return mode
        return "enforce"

    def may_use(self, user: str, agent: str, tool: str) -> bool:
        """Whether the caller could ever be allowed to call the tool, ignoring arguments. Used to filter tools/list."""
        glob_match = [r for r in self.rules if _glob(r.users, user) and _glob(r.agents, agent) and _glob(r.tools, tool)]
        if any(r.effect == "deny" and not r.when for r in glob_match):
            return False
        return any(r.effect != "deny" for r in glob_match)

    def decide(self, call: Call, *, force_dry_run: bool = False) -> Decision:
        matched = [r for r in self.rules if r.matches(call)]
        mode = self.mode_for(call.agent)
        if force_dry_run:  # a request may ask to be stricter, never looser
            mode = "dry-run"
        if not matched:
            return Decision("deny", None, "no rule allows this call", mode=mode)
        top = max(matched, key=lambda r: _STRICTNESS[r.effect])
        return Decision(
            top.effect,
            top.id,
            top.reason or f"rule {top.id}",
            matched=tuple(r.id for r in matched),
            mode=mode,
        )

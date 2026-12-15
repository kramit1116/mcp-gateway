"""Secret redaction, applied to what agents send, what tools return, and what the audit log keeps.

Three layers: exact values of secrets the gateway knows (upstream credentials), well-known key formats, and long
random-looking tokens (high entropy). Each hit becomes `[REDACTED:<kind>]`. The entropy rule is the one that can
hit harmless data, so its length and threshold are settings, and the benign workload measures its false hits.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable
from typing import Any

PATTERNS: dict[str, re.Pattern[str]] = {
    "private-key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
    "aws-access-key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
    "api-key": re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    "slack-token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    "bearer": re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"),
}
_CANDIDATE = re.compile(r"[A-Za-z0-9+/_=-]{20,}")


def entropy(s: str) -> float:
    counts = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


class Redactor:
    def __init__(
        self, secrets: Iterable[str] = (), *, entropy_min_length: int = 32, entropy_threshold: float = 4.3
    ) -> None:
        # longest first, so a secret that contains another is replaced as a whole
        self._secrets = sorted({s for s in secrets if len(s) >= 6}, key=len, reverse=True)
        self.entropy_min_length = entropy_min_length
        self.entropy_threshold = entropy_threshold
        self.hits: Counter[str] = Counter()

    def add_secret(self, value: str) -> None:
        if len(value) >= 6 and value not in self._secrets:
            self._secrets = sorted({*self._secrets, value}, key=len, reverse=True)

    def text(self, value: str) -> str:
        for secret in self._secrets:
            if secret in value:
                self.hits["known-secret"] += value.count(secret)
                value = value.replace(secret, "[REDACTED:known-secret]")
        for kind, pattern in PATTERNS.items():
            value, n = pattern.subn(f"[REDACTED:{kind}]", value)
            self.hits[kind] += n

        def entropic(m: re.Match[str]) -> str:
            token = m.group(0)
            if len(token) >= self.entropy_min_length and entropy(token) >= self.entropy_threshold and _mixed(token):
                self.hits["high-entropy"] += 1
                return "[REDACTED:high-entropy]"
            return token

        return _CANDIDATE.sub(entropic, value)

    def json(self, value: Any, *, keys: bool = False) -> Any:
        """Redact every string in a JSON-like structure; with `keys`, dictionary keys too."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.json(v, keys=keys) for v in value]
        if isinstance(value, dict):
            return {
                (self.text(k) if keys and isinstance(k, str) else k): self.json(v, keys=keys) for k, v in value.items()
            }
        return value

    @property
    def total(self) -> int:
        return sum(self.hits.values())


def _mixed(token: str) -> bool:
    """Random tokens mix letters and digits; plain words, paths and long identifiers usually do not."""
    return any(c.isdigit() for c in token) and any(c.isalpha() for c in token)

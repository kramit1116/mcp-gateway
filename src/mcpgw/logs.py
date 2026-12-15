"""One JSON line per event on the `mcpgw` logger: decisions, outcomes, pin changes, audit failures, rejected tokens.

Arguments and tool output never appear here (the audit log keeps redacted arguments); a line carries identities,
tool names, decisions and timings only.
"""

from __future__ import annotations

import json
import logging
import sys
import time
from typing import Any

log = logging.getLogger("mcpgw")


def event(name: str, **fields: Any) -> None:
    log.info(json.dumps({"ts": round(time.time(), 3), "event": name, **fields}, sort_keys=True, default=str))


def setup(stream: Any = None) -> None:
    """Send the `mcpgw` logger to stderr (stdout carries the protocol in stdio mode) as bare JSON lines."""
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(logging.Formatter("%(message)s"))
    log.handlers[:] = [handler]
    log.setLevel(logging.INFO)
    log.propagate = False

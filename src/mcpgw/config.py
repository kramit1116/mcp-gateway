"""Gateway configuration from YAML.

    upstreams:
      - name: echo
        command: python
        args: [-m, mcpgw.examples.servers, echo]
      - name: tickets
        url: http://127.0.0.1:9000/mcp
        headers: {Authorization: "Bearer ${TICKETS_TOKEN}"}   # ${VAR} is read from the environment

Secrets belong in the environment, not in the file.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml

from mcpgw.upstream import UpstreamConfig

_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand(value: str, env: dict[str, str]) -> str:
    def sub(m: re.Match[str]) -> str:
        if m.group(1) not in env:
            raise ValueError(f"environment variable {m.group(1)} is not set")
        return env[m.group(1)]

    return _VAR.sub(sub, value)


def parse_upstreams(data: dict[str, Any], env: dict[str, str] | None = None) -> list[UpstreamConfig]:
    env = dict(os.environ) if env is None else env
    out: list[UpstreamConfig] = []
    for item in data.get("upstreams") or []:
        unknown = set(item) - {"name", "url", "command", "args", "env", "headers"}
        if unknown:
            raise ValueError(f"upstream {item.get('name')!r}: unknown keys {sorted(unknown)}")
        out.append(
            UpstreamConfig(
                name=item["name"],
                url=item.get("url"),
                command=item.get("command"),
                args=tuple(str(a) for a in item.get("args", [])),
                env={k: _expand(str(v), env) for k, v in item.get("env", {}).items()},
                headers={k: _expand(str(v), env) for k, v in item.get("headers", {}).items()},
            )
        )
    return out


def load(path: Path, env: dict[str, str] | None = None) -> list[UpstreamConfig]:
    return parse_upstreams(yaml.safe_load(path.read_text()) or {}, env)

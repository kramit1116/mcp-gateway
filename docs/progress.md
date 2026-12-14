# Progress

## Done
- Design written (docs/design.md).
- M0: package `mcpgw` (Python >=3.12, `mcp==2.3.0` pinned), ruff/mypy strict/pytest via `make check` (use `.venv`, created with
  `uv venv --seed`), example upstreams in `src/mcpgw/examples/servers.py` (echo, files, tickets, mail, fetch; stdio or `--http PORT`).
  `tests/test_examples.py` checks them with the official SDK client in memory, over stdio and over streamable HTTP
  (the SDK client negotiates protocol 2026-07-28 against the SDK server).

- M1 done: `mcpgw.gateway.Gateway` (lowlevel SDK `Server`, serves both eras), `mcpgw.upstream` (stdio and streamable HTTP
  upstreams, `<upstream>__<tool>` names, per-upstream credential headers via httpx2 client), `mcpgw.config` (YAML, `${VAR}`),
  `python -m mcpgw --config f.yaml [--http PORT]`. Tests: both eras in memory and over HTTP, official TypeScript client 1.32.2
  (tests/ts, `npm ci` there; negotiates 2025-11-25), upstream credential isolation, stdio front end.
  Gotcha: async pytest fixtures must not hold SDK clients/stdio (anyio task groups); use context managers inside the test.

## Next
- M2: OAuth. SDK already has `streamable_http_app(auth=AuthSettings, token_verifier=...)` and protected-resource routes
  (`mcp.server.auth`); use them with an own JWT verifier (PyJWT is installed; add to dependencies; Authlib for the dev AS).
  Needs: dev AS (auth code + PKCE, client metadata documents), JWT checks (iss, aud=gateway URL, exp, jti replay), upstream credential
  store (AES-GCM), test with SDK client OAuth flow, replay/wrong-audience/expired rejected.
- Then M3.. as in docs/design.md section 9.

## Known problems
- modelcontextprotocol.io is blocked in the build session; spec facts were taken from the official SDK package (mcp 2.3.0). Re-check against the spec text in the SDK repositories at M1.

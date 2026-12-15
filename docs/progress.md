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

- M2 done: `mcpgw.auth.tokens` (Ed25519 JWT, `JwtVerifier`: iss, aud, exp, nbf, lifetime cap, scope, revocation, one-time jti),
  `mcpgw.auth.devserver` (SDK OAuth provider: code+PKCE, dynamic registration, rotating refresh), `mcpgw.auth.setup`
  (`dev_auth`, `authenticated_app`), `mcpgw.credentials` (AES-GCM store, name bound as AAD), config `credential:` refs,
  CLI `--credentials --dev-auth`. Tests: SDK OAuth client full flow, 401 cases, metadata, refresh rotation, credential isolation.

- M3 done: `mcpgw.policy` (normalize.py, engine.py, loader.py). `Gateway(configs, policy, shadow_policy)`: no policy = deny all;
  `identity()` from the token (subject, client_id) or LOCAL; tools/list filtered by `Policy.may_use`; `Record` ring buffer
  `gateway.records` (replaced by the audit chain in M5); `approve` effect currently returns an error (M4 replaces it);
  `test_policy()` is the policy tester (HTTP route comes with the admin UI). CLI: `--policy --shadow-policy --allow-all`.
  Not yet done from M3's check: smuggling tests at the HTTP layer (header/body mismatch, duplicate JSON keys) - the SDK rejects
  duplicated routing headers itself; add explicit tests in the M7 attack suite and record what the SDK does vs what we add.

## Next
- M4: approvals (bound to user+agent+tool+sha256 of canonical args, single use, expiry; modern era: tool error naming the pending
  id, retry after approval; legacy era can use the same flow), rate limits (token bucket per user/agent/tool), daily budgets,
  redaction both ways (exact upstream secrets, key-format regexes, high-entropy tokens) applied to requests, responses and records.
  Put them in `mcpgw/approvals.py`, `mcpgw/limits.py`, `mcpgw/redact.py`; hook in `Gateway._call_tool` in the order
  policy -> approval -> dry-run -> rate/budget -> redact request -> forward -> redact response.
- Then M5.. as in docs/design.md section 9.

## Known problems
- modelcontextprotocol.io is blocked in the build session; spec facts were taken from the official SDK package (mcp 2.3.0). Re-check against the spec text in the SDK repositories at M1.

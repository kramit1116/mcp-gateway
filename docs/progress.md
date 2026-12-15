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

- M4 done: `mcpgw.approvals` (ApprovalStore: request/consume/decide/wait, hash of canonical args, single use, ttl),
  `mcpgw.limits` (Limiter: token buckets per user/agent/tool/user+tool, daily budgets by calls and cost units, all-or-nothing
  charge), `mcpgw.redact` (Redactor: exact secrets, key formats, entropy), all wired in `Gateway._call_tool` in the order
  policy -> approval -> dry-run -> limits -> redact request -> forward -> redact response; upstream exceptions become a generic
  error (outcome `upstream-error`). `Record` has approval_id, outcome, redactions. YAML `rate_limits:` and `budgets:` sit in the
  policy file (`policy.loader.parse_limits`). 143 tests pass.
  Known gaps: the `Record` keeps no arguments/outputs yet (audit entries in M5 store redacted ones); redaction hit counts are
  not yet exported as metrics (M8); approvals are in memory (lost on restart; say so in README limits).

## Next
- M5: tool pinning (`mcpgw/pins.py`: hash of canonical name+description+inputSchema+outputSchema+annotations per upstream tool;
  first sync approvable as a whole; new/changed tools hidden from tools/list and calls blocked until admin approves; diff view data)
  and the audit chain (`mcpgw/audit.py`: append-only, prev hash + content hash over canonical JSON, Ed25519-signed checkpoints
  every N entries, verifier CLI detecting edit/delete/reorder/truncation; log decision BEFORE forwarding and outcome after; if
  the log cannot be written the call is refused). Design says Postgres; check `pg_isready`/psql in the session, otherwise
  SQLite behind a small interface and say so in docs/design.md (one writer, so SQLite WAL is defensible for a single instance).
- Then M6.. as in docs/design.md section 9.

## Known problems
- modelcontextprotocol.io is blocked in the build session; spec facts were taken from the official SDK package (mcp 2.3.0). Re-check against the spec text in the SDK repositories at M1.

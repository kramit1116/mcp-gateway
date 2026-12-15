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

- M5 done: `mcpgw.pins` (PinStore: digest of name/title/description/schemas/annotations, new/changed/gone, approve,
  approve_upstream, diff, JSON persistence; Gateway refreshes with `pin_ttl`, default 10 s, and checks again at call time;
  `trust_first_sync` approves an upstream's first listing), `mcpgw.audit` (SQLite WAL hash chain, Ed25519 checkpoints every N,
  `verify`, `mcpgw-audit` CLI, `checkpoint_now` export for truncation detection). Gateway writes a `decision` entry before acting
  and an `outcome` entry after; AuditError -> call refused and `gateway.degraded` set. Postgres replaced by SQLite (decision in
  docs/design.md section 10). CLI: `--data-dir` (audit.db, audit.key, audit.pub, pins.json), `--trust-first-sync`.
  Unknown tool names are logged and denied.

- M6 done: `mcpgw.admin` (Starlette + Jinja2, no htmx: plain forms and a 40-line EventSource script, so nothing is vendored). Own port
  (`--admin-port`, token in `MCPGW_ADMIN_TOKEN`, at least 16 chars, constant-time compare, HttpOnly SameSite=Strict cookie holding a keyed hash,
  CSRF value on every form). Screens: calls (live SSE), approvals, policy tester, tool pins with diff. `/healthz`, `/readyz`, `/metrics`.
  `Gateway.call_count` added for the live feed. `tests/test_admin.py` (10 tests) and `e2e/ui_check.py` (real server, Chromium: approve, deny,
  tester, no horizontal scroll at 390/820/1440, keyboard-only approval; screenshots in docs/img). 182 tests pass.
  Run the browser check: `CHROMIUM=<chrome binary> python e2e/ui_check.py --shots docs/img` (needs `pip install playwright`).
  Limits to put in the README: one shared admin token, no per-person identity in approvals (`decided_by` is always "admin"), approvals in memory.

- M7: attack suite (prompt injection through tool output, confused deputy, token replay, argument smuggling), benign workload for the false-block rate,
  `docs/threat-model.md`, `results/attacks.json`. See docs/design.md sections on M7.
- M8: compose, metrics for redaction hits, latency/throughput benchmarks, README with diagram, CI on `claude/ci`.

## Known problems
- modelcontextprotocol.io is blocked in the build session; spec facts were taken from the official SDK package (mcp 2.3.0).
- The admin metrics endpoint is minimal (calls by outcome, pending approvals and pins); M8 extends it.

- M7 done: `mcpgw.attacks` (14 scenarios, `results/attacks.json`, `tests/test_attacks.py`), `docs/threat-model.md`. 0/100 benign calls blocked after fixing two mistakes in the example policy (see threat model).
  Header/body mismatch and duplicate JSON keys are rejected by the SDK front end (400) before policy; the suite records the message.
- M8: compose, metrics for redaction hits, latency/throughput benchmarks, README with diagram and screenshot, CI on `claude/ci`, then M-final docs.

- M8 (most): benchmarks/latency.py + results/latency.json, extra metrics, Dockerfile + compose + deploy/ configs (config run locally, image not built: docker build blocked here), CI workflow, README, design section 10.
## Known problems
- Image never built in the session; TS client test skipped locally.
- CI green on claude/ci (run 49455008370, at 06f9f5a): lint, mypy, tests incl. TypeScript client, attack suite, docker compose up.

## Fix round 1 (review 298fa32)
- Findings 1-8 fixed with regression tests (flip server, audit rewrite, fail-closed deny, all block types redacted, digest-bound pin approval, JSON logs, upstream names, dry run/approval/rate limit order, compose token). Finding 9: results carry date and commit; progress and test count corrected (190 tests).
- M7 and M8 are done; nothing is open here.

## Fix round 2 (recheck 51f7919)
- R1 user-info URLs and R2 percent-encoded hosts now fail closed in deny and approve rules (tests added); R3 dictionary keys of results are redacted.
- R4 results rerun from a clean checkout and CI run on `claude/ci` recorded below.

## Next
- Nothing open: stage `recheck`.

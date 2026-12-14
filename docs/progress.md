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

## Next
- M3: policy engine (`mcpgw/policy/`): YAML rules (allow/deny/approve; users, agents, tools globs; argument conditions on JSON
  paths: equals, in, regex, range, url host allowlist, path prefix after normalisation, max length), NFKC/`..`/URL normalisation,
  deny wins, no match = deny, modes enforce/dry-run/shadow, policy tester API. Hook point: `Gateway._call_tool` (user =
  `ctx.request` auth subject, agent = client_id; see `mcp.server.auth.middleware.auth_context.get_access_token`). Also reject
  header/body mismatch (`Mcp-Name`) and duplicate JSON keys before policy (check what the SDK already does at the HTTP layer).
  tools/list should also be filtered by policy. Without auth (stdio / no-auth http) use a fixed local identity.
- Then M4.. as in docs/design.md section 9.

## Known problems
- modelcontextprotocol.io is blocked in the build session; spec facts were taken from the official SDK package (mcp 2.3.0). Re-check against the spec text in the SDK repositories at M1.

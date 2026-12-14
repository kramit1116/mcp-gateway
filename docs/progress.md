# Progress

## Done
- Design written (docs/design.md).
- M0: package `mcpgw` (Python >=3.12, `mcp==2.3.0` pinned), ruff/mypy strict/pytest via `make check` (use `.venv`, created with
  `uv venv --seed`), example upstreams in `src/mcpgw/examples/servers.py` (echo, files, tickets, mail, fetch; stdio or `--http PORT`).
  `tests/test_examples.py` checks them with the official SDK client in memory, over stdio and over streamable HTTP
  (the SDK client negotiates protocol 2026-07-28 against the SDK server).

## Next
- M1: pass-through proxy, both eras, HTTP and stdio upstreams, namespacing `<upstream>__<tool>`. Look at `mcp.server.lowlevel` and
  `mcp.server.streamable_http_manager` (stateless modern path is `mcp.server._streamable_http_modern`) before choosing the front end.
  Need a way to force the old handshake era from the client (`Client(mode=...)`, see `ConnectMode`).
- Then M2 onwards as in docs/design.md section 9. No TypeScript SDK client has been tried yet (needs node/npm check).

## Known problems
- modelcontextprotocol.io is blocked in the build session; spec facts were taken from the official SDK package (mcp 2.3.0). Re-check against the spec text in the SDK repositories at M1.

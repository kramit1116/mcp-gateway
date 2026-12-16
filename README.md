# mcpgw

[![CI](https://github.com/kramit1116/mcp-gateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kramit1116/mcp-gateway/actions/workflows/ci.yml)

A gateway between AI agents and MCP tool servers. Agents connect only to the gateway; it decides, per call, who may use
which tool with which arguments, holds the upstream credentials, asks a person before risky calls, and writes every
decision to a tamper-evident log.

It reduces what a misled agent can do through tools. It does not make the model trustworthy, and it cannot tell whether
text is true (see [limits](#limits)).

![Admin UI: live calls](docs/img/admin-calls-1440.png)

## What it does

- **Deny by default.** YAML rules on user, agent, tool and argument conditions (path under a folder, URL host, regex,
  ranges). Values are normalised first (Unicode, percent-encoding, `..`), so encoded variants do not slip past a rule.
  Dry-run mode and a shadow policy let you test a rule before enforcing it.
- **Approvals bound to the exact call.** A held call needs a person; the approval covers one hash of the arguments, once.
- **OAuth 2.1 resource server.** Short-lived JWTs, audience check, revocation, optional one-time tokens. A small
  development authorization server is included so the flow works offline.
- **Credentials stay at the gateway.** Upstream headers come from the config or an encrypted store and are treated as
  secrets to redact; the agent's token is never forwarded.
- **Tool pinning.** A hash of each tool's name, description and schemas; a changed tool is hidden and blocked until an
  admin approves the diff.
- **Audit chain.** SQLite, each entry hashes the previous one, signed checkpoints, a verifier CLI. The decision is logged
  before the call is made; if the log cannot be written the call is refused.
- **Rate limits, budgets, redaction** in both directions. Metrics at the admin port.

## Quickstart

```
pip install -e '.[dev]'
export MCPGW_ADMIN_TOKEN=a-long-random-string
python -m mcpgw --config deploy/gateway.yaml --policy deploy/policy.yaml --data-dir ./data \
    --trust-first-sync --http 8080 --admin-port 8081
```

or `docker compose up --build` (the image is built in CI; it could not be built in the development session).
Point any MCP client at `http://127.0.0.1:8080/mcp` and open `http://127.0.0.1:8081` for the admin UI (login with the
token). Without `--dev-auth` the MCP endpoint takes no tokens: that is for local use only. With
`--dev-auth http://127.0.0.1:8080` it requires OAuth tokens from the built-in development server.

Verify the audit log: `mcpgw-audit --public-key data/audit.pub data/audit.db`.

## Architecture

```
agent (MCP client) --HTTP--> gateway front end (Starlette, SDK server)
                              | auth: JWT (issuer key, audience, expiry, scope, revocation, one-time ids)
                              | tools/list: merge upstreams, namespace, hide unpinned or changed tools
                              | tools/call: policy -> approval -> dry-run -> limits
                              |              -> redact request -> forward -> redact response
                              v
                        upstream connector (SDK clients; stdio or streamable HTTP; credentials)
audit chain (SQLite, hash chain, signed checkpoints) <- decision before, outcome after, every call
admin UI (Starlette + Jinja): live calls, approvals, policy tester, pins; /metrics /healthz /readyz
```

Design, choices, rejected options and what failed: [docs/design.md](docs/design.md). Threat model and attack table:
[docs/threat-model.md](docs/threat-model.md).

## Results

All numbers come from commands in this repo; raw files are in `results/`.

**Attack suite** (`python -m mcpgw.attacks`, `results/attacks.json`): 15 scenarios, each with an expected outcome decided
beforehand. 13 attacks are stopped, 2 are documented as not stopped (injected text still reaches the model; data can leave
through an allowed channel such as a ticket). 0 of 100 ordinary calls were blocked by the suite's policy. The "agent" is a
script that obeys any instruction, so this shows what the gateway does when the agent obeys, not how often a real model
does. The first benign run blocked 20 of 100 because of two mistakes in my example policy; the threat model says so.

**Added latency and throughput** (`python benchmarks/latency.py`, `results/latency.json`, 4 CPUs, Python 3.13, client,
gateway and upstream on one machine): echo call, 300 sequential calls. Direct p50 2.2 ms, p99 3.3 ms; through the gateway
p50 8.7 ms, p99 12.4 ms (about 6.5 ms added at p50). With 8 concurrent clients for 8 s: 742 calls/s direct, 140 calls/s
through the gateway. Each result file records date, commit and platform; direct numbers vary by up to 30% between runs here. The gateway is Python and writes two audit entries (two SQLite transactions) per call; I did not
profile it further. Numbers include the cost of the load client sharing the machine.

## Tests

```
make check        # ruff, mypy --strict, pytest (195 tests: unit, SDK client end to end, OAuth, attack suite)
CHROMIUM=<chrome> python e2e/ui_check.py --shots docs/img    # admin UI in a real browser, 390/820/1440 px
```

CI (`.github/workflows/ci.yml`) runs the same checks and builds the compose stack; it runs only on `main` and `claude/ci`.

## Limits

- One gateway instance. Approvals, rate-limit counters and one-time-token ids are in memory and are lost on restart.
- One shared admin token; the approver is recorded as `admin`, not a person.
- A stolen reusable token works until it expires (5 minutes).
- Audit guarantee, exactly: every entry is signed with an Ed25519 key, and `mcpgw-audit` reports any entry that is
  edited, inserted, reordered or has no valid signature, even when the chain hashes were recomputed. It does NOT detect
  removal of the newest entries unless you compare with a checkpoint exported earlier
  (`mcpgw-audit --export-checkpoint audit.db`, then `--checkpoint file` when verifying), and someone who holds the
  signing key can forge anything. Keep the key outside `--data-dir` (`--audit-key`); by default it sits next to the log.
- Tool pinning compares the definition in the listing that is shown with the approved one; a server can still change a
  definition between the listing and the call, which changes only what the tool does, not what the agent was shown.
- Only tools are proxied: resources, prompts and sampling are not.
- `--dev-auth` is a development server: anyone who can reach the port can register a client and get a token for a
  fixed user. Do not expose it.
- Policy conditions fail closed for `deny` and `approve` rules: an argument the normaliser rejects (bad port,
  backslash, over-encoded path) or of the wrong type counts as matching. For `allow` rules it counts as not matching.
- Logs are JSON lines on stderr (`call`, `pin`, `audit-failure`, `token-rejected`); arguments are never logged.
- No `$user` placeholder in rules, so per-user argument rules need one rule per user.
- Redaction covers exact secrets, known key formats and high-entropy strings (values and dictionary keys of tool results, all content block types); other secrets pass.
- The audit store is SQLite, not Postgres (design section 10). Key rotation for token issuers is a config change.
- Tests use the official Python SDK client in both protocol eras. The TypeScript client test (`tests/test_typescript_client.py`)
  needs `npm ci` in `tests/ts` and is skipped otherwise; CI runs it (green on `claude/ci`, run 49455008370).

## Licence

MIT, Amit Kumar Verma.

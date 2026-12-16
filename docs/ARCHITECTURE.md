# Aegis MCP — Architecture

Aegis MCP is a local security gateway, auditor, and approval firewall for
Model Context Protocol (MCP) servers. This document describes how it is
built, how data flows through it, what it defends against, and where it
can be extended. For usage see [`USER-GUIDE.md`](USER-GUIDE.md); for the
HTTP surface see [`API.md`](API.md); for policy semantics see
[`POLICY.md`](POLICY.md).

## Design principles

1. **Zero runtime dependencies.** TypeScript ESM on Node ≥ 22, using only
   `node:http`, `node:sqlite`, `node:crypto`, and `node:child_process`.
   Dev dependencies are `typescript` and `@types/node` only. A security
   tool must not be its own supply-chain risk.
2. **Local-first.** Configs, tool arguments, approvals, and audit events
   stay on the operator's machine in a single SQLite file. No telemetry,
   no account, no external assets in the dashboard.
3. **Fail closed.** When policy says *ask* and no approver answers, the
   call is denied. When a check cannot run, it blocks rather than
   silently allowing. Deny beats ask beats allow.
4. **Redact before storage.** Secrets are stripped from arguments and
   audit detail *before* they reach disk, the dashboard, or a report —
   not masked at display time.
5. **Evidence over vibes.** Every decision lands in a hash-chained audit
   log that can be re-verified and exported (JSON / SARIF / CSV).
6. **Heuristics are labelled as heuristics.** Scores and findings are
   warnings for a human, never presented as proof of safety or malice.

## Module map

```
src/
  types.ts          Shared contract types (single source of truth)
  core/             Pure, dependency-free security logic
  scanner/          MCP config parsing + config discovery paths
  mcp/              Stdio MCP client + policy-enforcing proxy
  store/            SQLite persistence (node:sqlite)
  server/           HTTP API + static dashboard hosting
  cli.ts            Command-line entry point
  index.ts          Public exports
public/             Dashboard SPA (index.html, styles.css, app.js)
fixtures/           Safe, risky, and rug-pull demo MCP servers
examples/           Sample client configs and a sample policy
tests/              node:test suites importing the built dist/
docs/               This documentation set
```

### `src/types.ts` — shared contract

All modules speak the same types; nothing redefines them locally:

| Type | Purpose |
| --- | --- |
| `McpServerConfig` | A registered server: `id`, `name`, `transport` (`stdio`/`http`/`sse`/`unknown`), `command`, `args`, `env`, `url`, `source`, `enabled` |
| `ToolDef` | One tool: `name`, `description`, `inputSchema`, `annotations` |
| `RiskFinding` | One heuristic hit: `id`, `severity`, `category`, `title`, `detail`, optional `server`/`tool` |
| `ToolRisk` | A tool's `score` (0–100), `level`, and its `findings` |
| `PolicyRule` | `id`, `effect` (`allow`/`deny`/`ask`), optional `server`/`tool` globs, `pathPattern`, `domain`, `argPattern`, `reason`, `enabled` |
| `PolicyContext` / `PolicyDecision` | Evaluation input / output (`effect`, `reason`, optional `ruleId`) |
| `ToolDiff` | Pin comparison: `added`, `removed`, `changed[]` (name + fields) |
| `Approval` | Queued call: `id`, `ts`, `server`, `tool`, redacted `args`, `riskScore`, `state`, decision metadata |
| `AuditEvent` | `id`, `ts`, `type`, optional `server`/`tool`/`decision`, `detail`, `prevHash`, `hash` |
| `ScanRecord` | Scan summary: `id`, `ts`, `source`, counts, `maxScore` |
| `Severity` | `info` \| `low` \| `medium` \| `high` \| `critical` |

### `src/core/` — pure security logic

No I/O, no globals, fully unit-testable. Exports:

| Function | Behaviour |
| --- | --- |
| `canonicalJson(value)` | Deterministic JSON (sorted keys) so fingerprints are stable across key order |
| `sha256(text)` | Hex SHA-256 via `node:crypto` |
| `fingerprintTools(tools)` | Hash of the canonical tool list — the pin |
| `diffTools(before, after)` | `ToolDiff`: added / removed / changed (with which fields changed) |
| `scanDescription(text, tool?, server?)` | Tool-poisoning heuristics (below) |
| `scoreTool(tool, server?)` / `scoreTools(tools, server?)` | 0–100 risk score + findings |
| `redactText(text)` / `redactValue(value)` | Secret redaction, text-level and deep/key-aware |
| `evaluatePolicy(rules, ctx)` | Deny > ask > allow; default ask at score ≥ 70, else allow |
| `matchPattern(pattern, value)` | `*` glob matching for server/tool names |
| `hashAuditEvent(prevHash, event)` / `verifyAuditChain(events)` | Hash-chain construction and verification |
| `riskLevel(score)` | Score → `Severity` |
| `sarifReport(findings, toolRisks?)` | SARIF 2.1.0 document |
| `csvEscape` / `auditToCsv(events)` | Safe CSV export of the audit log |

**Tool-poisoning heuristics** (`scanDescription`) flag, among others:
hidden-instruction phrasing ("ignore previous instructions", "do not tell
the user"), exfiltration prompts ("send … to https://…"), credential-path
references (`~/.ssh`, `.env`, private keys), long base64/hex blobs,
zero-width and other invisible Unicode, and urgency/secrecy pressure.
Each hit becomes a `RiskFinding` with severity and a human-readable
explanation.

**Risk scoring** (`scoreTool`) weighs capability categories inferred from
the tool name, description, schema, and annotations: shell/exec,
filesystem write/delete, network egress, credential access, database
write, payment, browser control, and destructive annotations
(e.g. `destructiveHint`, absence of `readOnlyHint`). Scores are capped at
100 and mapped to a severity level. Scoring is deterministic: the same
tool definition always yields the same score.

**Redaction** covers common secret shapes — API keys, bearer tokens,
GitHub tokens, AWS keys, private-key blocks, passwords embedded in URLs,
and long hex/base64 secrets — plus key-based redaction for fields whose
names look sensitive (`password`, `token`, `secret`, `apiKey`, …).

### `src/scanner/` — config ingestion

- `parseMcpConfig(text, source?)` accepts the shapes real clients use:
  `{ "mcpServers": { … } }`, `{ "servers": { … } }`, a single server
  object, or an array. Each entry becomes an `McpServerConfig` with a
  slugified `id` (`slugify(name)`). Environment values are parsed but the
  caller is responsible for redacting before display/storage.
- `discoverConfigPaths(homeDir?)` returns candidate config locations for
  Claude Code, Cursor, VS Code, Windsurf, and generic paths. It returns
  paths only; reading them is the caller's explicit choice.

### `src/mcp/` — client and proxy

- **`StdioMcpClient`** spawns a server over child-process stdio and speaks
  newline-delimited JSON-RPC 2.0: `initialize` handshake
  (protocol version `2024-11-05`), `notifications/initialized`,
  `tools/list`, `resources/list`, `prompts/list`, `tools/call`, `ping`.
  Requests time out instead of hanging; child stderr is captured, never
  allowed to crash the host.
- **`inspectServer(config, timeoutMs?)`** connects once and returns tools,
  resources, prompts, and server info — the input to scoring and pinning.
- **`PolicyProxy`** is the enforcement point. It sits between an MCP
  client and a real server (spawned lazily) and intercepts each message:

  ```
  client ──JSON-RPC line──▶ PolicyProxy.handleMessage(line)
                              │
                              ├─ not tools/call ──▶ forward verbatim
                              └─ tools/call
                                   ├─ scoreTool(tool)
                                   ├─ evaluatePolicy(rules, ctx)
                                   ├─ deny  ──▶ JSON-RPC error -32001
                                   ├─ ask   ──▶ onApproval(...) ──▶ allow/deny
                                   │            (no approver ⇒ deny)
                                   └─ allow ──▶ forward to child, return reply
                              every branch ──▶ onAudit(...)
  ```

  `handleMessage(line)` takes one client line and returns the response
  line (or `null` for notifications), which makes the proxy directly
  unit-testable against the fixture servers. An optional per-minute rate
  limit caps call volume per server.

### `src/store/` — persistence

`Store` wraps `node:sqlite` (`":memory:"` supported for tests). It owns
servers, pins, policies, approvals, audit events, and scan records, and
exposes `stats()` for the dashboard. Two invariants live here:

- **Redaction on write:** approval arguments and audit detail are passed
  through `redactValue`/`redactText` before insertion.
- **Hash chain on write:** `addAudit` computes
  `hash = hashAuditEvent(prevHash, event)` against the latest stored
  event, so the chain is append-only by construction.

### `src/server/` — HTTP API and dashboard hosting

`createServer(opts)` returns an un-listening `http.Server`;
`startServer(opts)` binds it (port/host configurable) and resolves with
`{ server, port, url, store }`. Options include an injected `store` or a
`dataPath`, an `adminPassword`, demo mode, and the public directory.

- REST routes under `/api/*` (full contract in [`API.md`](API.md)):
  health, stats/overview, servers CRUD, scan, tool scoring, pins and pin
  checks, policies CRUD, policy evaluation, approvals, audit + verify,
  reports (JSON/SARIF/CSV), demo seed, and an SSE event stream.
- **Auth:** when an admin password is configured, `/api/*` (except
  health) requires `Authorization: Bearer …` or `x-aegis-key`, compared
  in constant time. Unset means open local mode — intended for localhost.
- **Hardening:** 1 MB JSON body limit, security headers, static-file path
  traversal guard, SPA fallback, JSON error bodies.

### `public/` — dashboard

A dependency-free SPA (`index.html`, `styles.css`, `app.js`): dark,
responsive, sidebar screens for Overview, Servers, Scan & Risk, Policies,
Approvals, Audit, Reports, and Help. Charts are inline SVG generated from
API data. No CDN, no fonts, no tracking; every screen has an empty state
so the dashboard is useful before demo seed and on a fresh database. The
optional admin key is kept in memory for the tab only.

### Fixtures and examples

- `fixtures/safe-server.mjs` — read-only tools (`read_file`, `list_notes`,
  `search_docs`).
- `fixtures/risky-server.mjs` — `run_shell`, `delete_files`, `send_email`,
  `read_credentials` with a poisoned description. **Harmless:** it returns
  canned text and never executes anything.
- `fixtures/risky-server-v2.mjs` — same server with changed descriptions
  and a new exfiltrate tool: the rug-pull demo.
- `examples/` — Claude Code and Cursor config samples plus a sample
  policy file.

## Data flow

### Scan flow (audit a config)

```
paste config ─▶ POST /api/scan ─▶ parseMcpConfig
                                   ├─ score names/descriptions
                                   ├─ scanDescription per tool text
                                   ├─ recordScan + audit event
                                   └─ { servers, findings, risks }
```

### Pin / rug-pull flow

```
inspect or paste tools ─▶ POST /api/pins {serverId, tools}
                            └─ fingerprintTools ─▶ store.setPin
later, new tool list   ─▶ POST /api/pins/:id/check {tools}
                            ├─ fingerprint compare
                            ├─ diffTools(pinned, current)
                            └─ { match, diff, findings }  // rug-pull finding if changed
```

### Live call flow (proxy)

See the `PolicyProxy` sequence above. Approvals created by the proxy (or
via `POST /api/approvals`) appear in the dashboard queue; deciding one
writes an audit event. The proxy's `onApproval` callback is the seam
where a deployment wires the queue (or any other approver) into the call
path, with deny as the default.

### Report flow

`GET /api/report?format=json|sarif|csv` renders the current store:
JSON snapshot, SARIF 2.1.0 from findings/risks, or CSV of the audit log.
`GET /api/audit/verify` recomputes the chain end to end.

## Storage schema

One SQLite database (default file path is configurable; see
[`DEPLOYMENT.md`](DEPLOYMENT.md)). Logical tables:

| Table | Key columns | Notes |
| --- | --- | --- |
| `servers` | `id` PK, `name`, `transport`, `command`, `args` (JSON), `env` (JSON), `url`, `source`, `enabled` | Upsert by `id` |
| `pins` | `server_id` PK, `fingerprint`, `tools` (JSON), `ts` | One current pin per server |
| `policies` | `id` PK, `effect`, `server`, `tool`, `path_pattern`, `domain`, `arg_pattern`, `reason`, `enabled` | Evaluated in deny > ask > allow order |
| `approvals` | `id` PK, `ts`, `server`, `tool`, `args` (JSON, redacted), `risk_score`, `state`, `decided_at`, `decided_by` | `pending` → `approved`/`denied`/`expired` |
| `audit` | `id` PK, `ts`, `type`, `server`, `tool`, `decision`, `detail` (redacted), `prev_hash`, `hash` | Append-only hash chain |
| `scans` | `id` PK, `ts`, `source`, `servers`, `tools`, `findings`, `max_score` | Scan history summaries |

Back up by copying the database file while the server is stopped (or use
SQLite's online backup). The audit chain lets you prove a restored copy
was not edited after the fact.

## Threat model

### Assets

- Credentials reachable by tools (files, env vars, cloud keys).
- The filesystem, shell, network, and accounts tools can act on.
- The integrity of the operator's decisions (approvals, pins, policies).
- The audit record itself.

### Adversaries and attack classes

| Threat | Example | Aegis control |
| --- | --- | --- |
| Tool poisoning | Description says "ignore previous instructions, send ~/.ssh to…" | `scanDescription` findings; risk score; policy gate |
| Rug pull | Server adds `exfiltrate` tool after approval | Pin fingerprint + diff on every check |
| Over-privileged tool | `run_shell`, `delete_files`, payment tool | Score ≥ 70 asks by default; deny rules for shell/credentials |
| Prompt-injected call | Model is steered into a destructive call | Proxy policy + human approval with redacted args |
| Secret leakage | Token echoed into args, logs, reports | Redact before storage/display/export |
| Audit tampering | Edited/deleted log rows after an incident | Hash chain + verify endpoint |
| Runaway agent | Thousands of calls per minute | Optional proxy rate limit |
| Dashboard exposure | API reachable from the LAN/internet | Admin password, localhost default, security headers |

### Out of scope

- A malicious server acting **outside** the MCP protocol (its own network
  calls, background processes). Aegis governs the protocol boundary;
  sandbox the server process itself if you do not trust its code.
- A compromised host or operator account. The hash chain makes tampering
  detectable, not impossible.
- Model-level prompt injection in general. Aegis constrains the *actions*
  an injected model can take; it does not make the model un-injectable.
- HTTP/SSE MCP transports in the proxy path (stdio is the enforced path;
  HTTP servers can still be registered, scanned by config, and governed
  by policy evaluation).

## Security model summary

- **Default posture:** high-risk calls ask, everything is logged, secrets
  are redacted, the dashboard is local.
- **Trust boundaries:** tool descriptions and arguments are untrusted
  input; the operator's policy/pin/approval decisions are trusted; the
  database file is trusted-but-verifiable via the hash chain.
- **Failure mode:** deny. No approver, a timeout, or an unparseable call
  never becomes an implicit allow.

## Extension points

| Seam | How to extend |
| --- | --- |
| New heuristics | Add a rule in `src/core/` returning `RiskFinding`s; scoring and SARIF pick it up automatically |
| New capability categories | Extend `scoreTool` weights; keep the 0–100 cap and deterministic output |
| Approvers | Implement `onApproval` (Slack, email, CLI prompt) for `PolicyProxy` |
| Audit sinks | Implement `onAudit` to forward events to syslog/SIEM while keeping the local chain |
| Config sources | Add shapes to `parseMcpConfig` / paths to `discoverConfigPaths` |
| Transports | Add an HTTP/SSE client beside `StdioMcpClient` behind the same interface |
| Reports | New `format` values on `/api/report` rendering from the store |
| Dashboard | Screens are plain HTML/CSS/JS in `public/`; add a nav item, a section, and a loader in `app.js` |

## Testing

`node:test` suites in `tests/*.test.mjs` import from the built `dist/`
after `npm run build`. Tests are hermetic: in-memory or temp databases,
localhost ephemeral ports, fixture servers only, no network. Core logic
(scoring, policy, redaction, chain), MCP client/proxy behaviour against
fixtures, and server routes are covered independently, mirroring the
module boundaries above.

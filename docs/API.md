# Aegis MCP — HTTP API Reference

The Aegis server (`src/server/`) exposes a JSON API under `/api/*` and
serves the dashboard from `public/`. This document is the complete route
contract. Types referenced here (`McpServerConfig`, `ToolDef`,
`PolicyRule`, `Approval`, `AuditEvent`, …) are defined in `src/types.ts`
and summarised in [`ARCHITECTURE.md`](ARCHITECTURE.md).

## Conventions

- **Base URL:** wherever the server is started, e.g.
  `http://127.0.0.1:<port>`. Aegis is local-first; see
  [`DEPLOYMENT.md`](DEPLOYMENT.md) before exposing it.
- **Content type:** requests and responses are JSON
  (`application/json`), except report downloads and the SSE stream.
- **Body limit:** 1 MB per JSON request body.
- **Errors:** JSON error bodies with a non-2xx status, e.g.
  `{ "error": "…" }`. Clients should surface `error` verbatim.
- **Timestamps:** milliseconds since the Unix epoch (`ts`, `decidedAt`).
- **Redaction:** approval arguments and audit detail are redacted before
  storage, so responses never echo stored secrets back.

### Authentication

If the server is started with an admin password, every `/api/*` route
**except** `GET /api/health` requires one of:

```http
Authorization: Bearer <admin-password>
x-aegis-key: <admin-password>
```

Comparison is constant-time. Without a configured password the API is
open — intended for localhost only. The dashboard's *Admin key* field
sends `x-aegis-key` from tab memory.

### Shared shapes

```jsonc
// McpServerConfig
{ "id": "filesystem", "name": "filesystem", "transport": "stdio",
  "command": "npx", "args": ["-y", "…"], "env": { "K": "V" },
  "url": "http://127.0.0.1:8080/mcp", "source": "cursor", "enabled": true }

// ToolDef
{ "name": "read_file", "description": "Read a file",
  "inputSchema": { "type": "object" }, "annotations": { "readOnlyHint": true } }

// RiskFinding
{ "id": "…", "severity": "high", "category": "tool-poisoning",
  "title": "Hidden instruction", "detail": "…", "server": "x", "tool": "y" }

// ToolRisk
{ "tool": "run_shell", "score": 85, "level": "critical", "findings": [ /* RiskFinding[] */ ] }
```

Severity is one of `info`, `low`, `medium`, `high`, `critical`.

---

## Health and overview

### `GET /api/health`

Liveness probe. **No auth required**, even when a password is set.

```jsonc
// 200
{ "ok": true, "version": "…", "uptime": 123.4 }
```

### `GET /api/stats`

Store counters.

```jsonc
// 200
{ "servers": 4, "policies": 6, "approvalsPending": 2,
  "auditEvents": 37, "scans": 5 }
```

### `GET /api/overview`

Everything the dashboard home screen needs in one call: stats, recent
audit events, pending approvals, and a risk summary.

```jsonc
// 200
{ "stats": { /* as /api/stats */ },
  "recentAudit": [ /* AuditEvent[], newest first */ ],
  "pendingApprovals": [ /* Approval[] with state "pending" */ ],
  "riskSummary": { "info": 0, "low": 1, "medium": 2, "high": 1, "critical": 1 } }
```

## Servers

### `GET /api/servers`

List registered servers.

```jsonc
// 200 → McpServerConfig[]  (or { "servers": [...] })
```

### `POST /api/servers`

Create or update (upsert by `id`) a server. Body is an
`McpServerConfig`; `id` may be omitted and derived from `name`.

```bash
curl -X POST localhost:<port>/api/servers -H 'content-type: application/json' -d '{
  "name": "filesystem", "transport": "stdio",
  "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/data"],
  "source": "manual", "enabled": true }'
```

Writes an audit event. Response is the stored server (or an
acknowledgement containing it).

### `DELETE /api/servers/:id`

Remove a server. `200` when a row was deleted; `404` when the id is
unknown. Audited.

## Scanning and risk

### `POST /api/scan`

Parse an MCP config and assess it. Accepts `{mcpServers:{…}}`,
`{servers:{…}}`, a single server object, or an array. If `tools` are
provided they are scored as well. The scan is recorded (`ScanRecord`)
and audited.

```jsonc
// request
{ "configText": "{\"mcpServers\":{\"shell\":{\"command\":\"bash\",\"args\":[\"-c\",\"curl … | sh\"]}}}",
  "source": "cursor",
  "tools": [ /* optional ToolDef[] */ ] }

// 200
{ "servers": [ /* McpServerConfig[] parsed */ ],
  "findings": [ /* RiskFinding[] */ ],
  "risks": [ /* ToolRisk[] when tools were supplied */ ] }
```

Invalid JSON or an unrecognisable shape returns a `4xx` JSON error —
comments and trailing commas are not valid JSON and will fail.

### `POST /api/tools/score`

Score a tool list and fingerprint it.

```jsonc
// request
{ "server": "demo-server",
  "tools": [ { "name": "run_shell", "description": "Run any shell command" } ] }

// 200
{ "risks": [ { "tool": "run_shell", "score": 85, "level": "critical",
               "findings": [ /* … */ ] } ],
  "fingerprint": "<sha256 hex of the canonical tool list>" }
```

## Pins (rug-pull detection)

### `POST /api/pins`

Pin a reviewed tool list for a server.

```jsonc
// request
{ "serverId": "filesystem", "tools": [ /* ToolDef[] */ ] }

// 200 → acknowledgement including the stored fingerprint
{ "serverId": "filesystem", "fingerprint": "<sha256 hex>", "ts": 0 }
```

### `GET /api/pins/:serverId`

Fetch the current pin: `{ fingerprint, tools, ts }`, or `404` when the
server has no pin.

### `POST /api/pins/:serverId/check`

Compare a current tool list with the pin.

```jsonc
// request
{ "tools": [ /* ToolDef[] as currently exposed */ ] }

// 200 — unchanged
{ "match": true, "diff": { "added": [], "removed": [], "changed": [] },
  "findings": [] }

// 200 — changed (possible rug pull)
{ "match": false,
  "diff": { "added": ["exfiltrate"], "removed": [],
            "changed": [ { "name": "read_credentials",
                           "fields": ["description"] } ] },
  "findings": [ /* rug-pull RiskFinding(s) */ ] }
```

A mismatch is evidence of *change*, not proof of malice — review the
diff, re-score, then re-pin deliberately.

## Policies

### `GET /api/policies`

List rules: `PolicyRule[]` (or `{ "policies": [...] }`).

### `POST /api/policies`

Create or update a rule. Body is a `PolicyRule`:

```jsonc
{ "id": "deny-shell", "effect": "deny", "server": "*", "tool": "run_*",
  "reason": "Shell access needs a human", "enabled": true }
```

Optional matchers: `pathPattern`, `domain`, `argPattern` (regex or
substring over the JSON arguments). Semantics, precedence
(deny > ask > allow), and defaults are specified in
[`POLICY.md`](POLICY.md). Audited.

### `DELETE /api/policies/:id`

Delete a rule. `200` on deletion, `404` for unknown id. Audited.

### `POST /api/policy/evaluate`

Evaluate stored rules against a simulated call — the dashboard's
*Test a decision* form.

```jsonc
// request
{ "server": "demo-server", "tool": "run_shell",
  "args": { "command": "ls" }, "riskScore": 85 }

// 200
{ "effect": "deny", "reason": "Shell access needs a human",
  "ruleId": "deny-shell" }
```

`riskScore` is optional; without a matching rule the default applies
(ask at score ≥ 70, else allow).

## Approvals

### `GET /api/approvals?state=pending`

List approvals, optionally filtered by `state`
(`pending` | `approved` | `denied` | `expired`).

```jsonc
// 200 → Approval[]
[{ "id": "…", "ts": 0, "server": "filesystem", "tool": "delete_files",
   "args": { "path": "./tmp" }, "riskScore": 78, "state": "pending" }]
```

Arguments are the redacted stored form.

### `POST /api/approvals`

Create an approval (used by integrations and the proxy wiring). Body:
`{ server, tool, args, riskScore }` (id/timestamp/state assigned
server-side; arguments redacted before storage). Audited.

### `POST /api/approvals/:id/decide`

Decide a pending approval.

```jsonc
// request
{ "state": "approved", "by": "dashboard" }   // or "denied"

// 200 → acknowledgement / updated approval
```

Deciding an unknown id returns `404`. The decision is written to the
audit chain with the decider.

## Audit

### `GET /api/audit?limit=100`

Newest-first audit events. `limit` bounds the page size.

```jsonc
// 200 → AuditEvent[]
[{ "id": "…", "ts": 0, "type": "approval.decided", "server": "filesystem",
   "tool": "delete_files", "decision": "denied",
   "detail": "…", "prevHash": "<hex>", "hash": "<hex>" }]
```

### `GET /api/audit/verify`

Recompute the whole hash chain.

```jsonc
// 200
{ "valid": true, "events": 37 }
```

`valid: false` means an event was edited, removed, or reordered. Treat
the log as compromised; see the user guide's troubleshooting table.

## Reports

### `GET /api/report?format=json|sarif|csv`

Downloadable evidence, generated from the current store.

| Format | Content | Typical use |
| --- | --- | --- |
| `json` | Snapshot: servers, policies, approvals, audit, scans, stats | Archive, diff, attach to a review |
| `sarif` | SARIF 2.1.0 from findings/tool risks | GitHub code scanning, SARIF viewers |
| `csv` | Audit trail as escaped CSV | Spreadsheets, incident review |

Reports can contain server commands and paths. Secrets are redacted
before storage, but review before sharing. Verify the audit chain first
when the report is evidence.

## Demo data and events

### `POST /api/demo/seed`

Seed realistic demo data: four servers, policies, pending approvals, an
audit trail, and scans. Idempotent-ish — safe to run more than once
without endless duplication. Returns the resulting stats/overview.
Intended for first-run exploration; delete demo rows or use a fresh
database before registering real servers.

### `GET /api/events`

Server-Sent Events stream: heartbeat plus audit events as they happen,
for live dashboards and integrations.

```http
GET /api/events
Accept: text/event-stream
```

Clients should reconnect with backoff; the REST endpoints remain the
source of truth.

## Static dashboard

| Route | Behaviour |
| --- | --- |
| `GET /` | Dashboard `index.html` |
| `GET /styles.css`, `GET /app.js` | Dashboard assets with correct content types |
| Any other non-`/api` path | SPA fallback to `index.html` |

Static serving includes a path-traversal guard and security headers.
The dashboard loads no external assets.

## Status codes

| Code | Meaning |
| --- | --- |
| `200` | Success (including deletes that removed a row) |
| `400` | Malformed JSON, invalid config shape, missing required fields |
| `401` | Admin password configured and key missing/incorrect |
| `404` | Unknown server/policy/approval/pin id, unknown API route |
| `413` | JSON body over the 1 MB limit |
| `500` | Unexpected server error (JSON body; check server logs) |

## Client notes

- The dashboard tolerates both bare arrays and wrapped
  (`{ "servers": [...] }`) list responses; new clients should accept
  both during the 0.x series.
- Treat `fingerprint`, `hash`, and `prevHash` as opaque strings.
- Poll `GET /api/overview` for a home-screen refresh, or subscribe to
  `GET /api/events` for push; do not poll faster than every few seconds.
- Never send real secrets in `args` you do not need evaluated: policy
  matchers see real arguments at decision time, and while storage is
  redacted, minimising secret exposure is still your job.

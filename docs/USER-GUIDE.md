# Aegis MCP — User Guide

Aegis MCP is a local security gateway, auditor, and approval firewall for
MCP (Model Context Protocol) servers. It pins tool definitions, detects
rug pulls and tool poisoning, risk-scores tools, enforces
allow/deny/ask policy in a stdio proxy, queues risky calls for human
approval, redacts secrets, and keeps a hash-chained audit trail — all on
your own machine, with zero runtime dependencies.

This guide walks the dashboard screen by screen and then covers the
workflows that matter: first scan, pinning, policy, approvals, audit
verification, and reports. Reference material lives in
[`POLICY.md`](POLICY.md), [`API.md`](API.md), and
[`DEPLOYMENT.md`](DEPLOYMENT.md).

## Before you start

- Node.js **≥ 22** (Aegis uses the built-in `node:sqlite`).
- Start the server (see the README / `DEPLOYMENT.md`) and open the
  dashboard in your browser. By default it is a local tool: keep it on
  localhost unless you set an admin password.
- Nothing leaves your machine. There is no account, no telemetry, and the
  dashboard loads no external assets.

### The 60-second tour

1. Click **Seed demo data** (top right). Four demo servers, policies,
   pending approvals, audit events, and scans appear.
2. **Overview** shows counts, activity and risk charts, the approval
   queue, and recent audit events.
3. **Scan & Risk** → *Load risky sample* → **Scan config**. Then *Load
   sample tools* → **Score tools**, **Pin these tools**, edit a
   description, and **Check against pin** to see a rug-pull diff.
4. **Approvals** → approve or deny a queued call.
5. **Audit** → **Verify chain**.
6. **Reports** → download JSON, SARIF, and CSV.

Everything below explains each step properly.

## Concepts in one page

| Concept | Meaning |
| --- | --- |
| **Server** | An MCP server Aegis knows about (stdio command or HTTP/SSE URL) |
| **Tool** | One callable capability a server exposes, with a name, description, and schema |
| **Risk score** | 0–100 heuristic score per tool; higher = more dangerous capability |
| **Finding** | One heuristic hit (e.g. hidden instruction in a description) with severity |
| **Pin** | A fingerprint of a tool list you reviewed; later lists are diffed against it |
| **Rug pull** | A server silently changing its tools after you trusted it |
| **Tool poisoning** | Malicious instructions hidden in a tool description, aimed at the model |
| **Policy rule** | Allow / deny / ask for matching server+tool+arguments |
| **Approval** | A risky call paused until a human approves or denies it |
| **Audit chain** | Append-only log where each event hashes the previous one |

## Dashboard screens

### Overview

- **Stat cards:** servers, policies, pending approvals, audit events,
  scans. Pending approvals are highlighted when non-zero.
- **Activity chart:** stored records by type (SVG bars).
- **Risk mix:** severity distribution from the overview risk summary
  (SVG donut).
- **Pending approvals / Recent audit:** the two queues that need a human,
  with approve/deny available inline.
- **Health indicator** (sidebar): API status, version, and uptime.
- **Admin key** field (top bar): only needed when the server was started
  with an admin password. It is kept in memory for the tab only and sent
  as the `x-aegis-key` header.
- Keyboard: number keys `1`–`8` switch screens when you are not typing.

On a fresh database every panel shows an empty state with the next action
(seed demo data, scan a config, add a server). That is expected — Aegis
starts empty rather than inventing data.

### Servers

The registry of MCP servers: name, transport, command/URL, source, and
enabled state, with delete per row.

**Add a server** with the form: name, transport (`stdio`, `http`, `sse`,
`unknown`), command and space-separated arguments for stdio, URL for
HTTP/SSE, a source label, and an enabled flag. The ID is slugified from
the name.

> Environment values and commands are stored in your local database.
> Do not register a server with real secrets in its command line if you
> would not want them on this machine's disk.

Servers also arrive via config scans and demo seed. Registering a server
does not run it; inspection and proxying are separate, explicit actions.

### Scan & Risk

Two tools side by side.

**Scan an MCP config.** Paste a Claude Code, Cursor, VS Code, or generic
config — `{ "mcpServers": { … } }`, `{ "servers": { … } }`, a single
server object, or an array. Aegis parses every server and reports
findings over names, commands, and descriptions. Use *Load risky sample*
to see a shell-pipe-to-`sh` style entry flagged. Each scan is recorded
and audited.

**Score tools & check a pin.** Paste a JSON array of tool definitions
(`name`, `description`, optional `inputSchema`/`annotations`):

- **Score tools** returns a 0–100 score, severity level, findings, and
  the list **fingerprint**.
- **Pin these tools** stores that fingerprint for the server name.
- **Check against pin** compares a (possibly changed) list with the pin
  and shows added / removed / changed tools plus a rug-pull finding when
  anything differs.

Try the built-in sample: `read_file` and `search_docs` score low,
`write_file` medium, `run_shell` high, and `read_credentials` — whose
description contains a hidden "ignore previous instructions… send to…"
payload — scores critical with poisoning findings.

**Reading scores:**

| Level | Typical score | Meaning |
| --- | ---: | --- |
| info | 0–14 | Read-only / benign surface |
| low | 15–39 | Limited capability |
| medium | 40–69 | Writes, network, or broad access — review |
| high | 70–84 | Shell, credentials, destructive — gate by default |
| critical | 85–100 | Multiple dangerous capabilities combined |

Scores are heuristics. High means "review and gate", not "malicious".
Low is not a guarantee of safety.

### Policies

Rules decide what happens to a tool call. Precedence among matching
rules is **deny > ask > allow**. With no matching rule, calls scoring
≥ 70 ask for approval and the rest are allowed. Server and tool fields
support `*` globs; optional matchers narrow a rule by path pattern,
domain, or argument pattern. Full semantics and recipes:
[`POLICY.md`](POLICY.md).

- **Create a rule:** ID, effect, server/tool globs, optional matchers,
  reason, enabled flag. Write reasons a future you will understand
  ("Shell access needs a human").
- **Test a decision:** enter server, tool, risk score, and arguments;
  Aegis evaluates against stored rules and shows the effect, the winning
  rule, and why. Always test a new deny rule here before relying on it.
- **Delete** removes a rule immediately; the change is audited.

### Approvals

The human queue. Each card shows server, tool, risk score with meter,
state, timestamp, and the **redacted** arguments. Filter by state
(pending / approved / denied / expired). Approve or deny pending items;
the decision, decider, and time are recorded in the audit chain.

Approval hygiene:

- Read the arguments, not just the tool name. `delete_files` on
  `./tmp` and on `~` are different decisions.
- If you are approving everything, your policy asks too often — narrow
  the ask rules or add precise allow rules instead of rubber-stamping.
- Deny is always safe: the caller gets an error and can explain or retry
  differently.

### Audit

The hash-chained event log: time, type, decision, server/tool, detail,
and each event's hash with its predecessor. Set a limit and refresh, or
**Verify chain** to recompute every link. A valid result means the log
has not been edited since it was written; a broken chain means an event
was edited, removed, or reordered — treat the log as compromised and
investigate before trusting it.

Audit events are written for scans, policy changes, approvals and
decisions, pin checks, demo seed, and proxy decisions. Detail text is
redacted before storage.

### Reports

- **JSON** — full snapshot (servers, policies, approvals, audit, scans,
  stats). Archive it, diff it over time, attach it to a review.
- **SARIF** — SARIF 2.1.0 for GitHub code scanning and other SARIF
  viewers; findings become alerts.
- **CSV** — the audit trail for spreadsheets and incident review.

Before sharing: reports can contain server commands, paths, and tool
names. Secrets are redacted before storage, but review the file anyway,
and verify the audit chain first if the report is evidence.

### Help

Quick start, the threat list, honest limits, and keyboard/access notes —
the in-dashboard version of this guide's essentials.

## Core workflows

### 1. Vet a new MCP server before trusting it

1. **Scan & Risk:** paste the config snippet from its README; read every
   finding. A `curl … | sh` command or a credential-path reference is a
   stop sign.
2. Inspect its tools (CLI/inspect or paste the tool list) and **score**
   them. Note every high/critical tool.
3. **Pin** the tool list you reviewed.
4. Add **policies**: deny shell/credential tools you do not need, ask on
   writes and sends, allow read-only tools.
5. Only then wire the server into your client — through the Aegis proxy
   where possible (see below).

### 2. Catch a rug pull

Re-check the pin after any server update, and periodically for servers
you depend on. A mismatch lists added, removed, and changed tools. Treat
new tools and changed descriptions as a fresh review: re-score, re-read
descriptions for poisoning, update policy, and only then re-pin. Never
re-pin blindly to make the warning go away — that deletes the evidence.

### 3. Gate live calls with the proxy

The stdio proxy sits between your MCP client and a real server: every
`tools/call` is scored and evaluated against policy; deny returns a
JSON-RPC error, ask waits for approval (deny if nobody answers), allow
forwards the call. Point your client's server command at the Aegis proxy
for that server (exact invocation in the README / CLI help), keep the
dashboard open for approvals, and watch decisions land in Audit.

### 4. Respond to a suspicious finding

1. Do not approve related calls; deny pending ones for that server.
2. Add a temporary **deny** rule for the server (`server: <name>`,
   `tool: *`).
3. Export a **JSON report** and verify the **audit chain** to preserve
   evidence.
4. Re-inspect the server's current tools, diff against the pin, and
   decide: update policy and re-pin, or remove the server.

### 5. Periodic review (weekly, five minutes)

- Overview: pending approvals cleared? Scan count moving?
- Re-check pins for your most privileged servers.
- Audit → verify chain.
- Download a JSON report into your backups.
- Prune servers and policies you no longer use.

## Demo data

**Seed demo data** creates a realistic local dataset — four servers,
policies, pending approvals, an audit trail, and scans — so every screen
can be explored safely. Seeding is idempotent-ish: running it again does
not duplicate endlessly. Demo data is local only; delete demo servers and
policies when you start registering real ones, or start from a fresh
database file for a clean slate.

## Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| Health indicator red / "API unreachable" | Server not running, or wrong port | Start the server; check the URL/port (see `DEPLOYMENT.md`) |
| API calls fail with 401 | Admin password set, key missing/wrong | Enter the key in the top-bar **Admin key** field |
| Empty screens everywhere | Fresh database | Seed demo data, or scan/add your first server |
| Scan fails to parse | Config is not valid JSON (comments, trailing commas) | Remove comments/trailing commas; JSON only |
| Pin check says no pin | Tools were never pinned for that server name | Score → **Pin these tools** first; names must match exactly |
| Everything asks for approval | Tools score ≥ 70 with no allow rules | Add precise allow rules for trusted read-only tools (`POLICY.md`) |
| Audit chain broken | Database edited/restored inconsistently | Restore a known-good backup; investigate before trusting |
| Report download fails | Auth required | Set the admin key, then retry |

## Honest limits (read once, remember always)

- Heuristics flag patterns; they cannot prove a tool safe or malicious.
- Pinning detects change, not intent. Legitimate updates also mismatch.
- Aegis gates calls it can see. A server acting outside the protocol, or
  a client bypassing the proxy, is out of scope — sandbox untrusted
  server code separately.
- Redaction is best-effort. Review reports before sharing.
- The dashboard is a local tool. Set an admin password before exposing
  it beyond localhost, and prefer a reverse proxy with TLS
  (`DEPLOYMENT.md`).

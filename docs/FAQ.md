# Aegis MCP — FAQ

Short answers, with pointers to the long ones. Research claims are dated
2026-12-16 and sourced in [`RESEARCH.md`](RESEARCH.md).

## What is Aegis MCP?

A local security gateway, auditor, and approval firewall for MCP (Model
Context Protocol) servers. It pins tool definitions, detects rug pulls
and tool poisoning, risk-scores tools, enforces allow/deny/ask policy in
a stdio proxy, queues risky calls for human approval, redacts secrets,
and keeps a hash-chained audit trail with JSON/SARIF/CSV reports and a
web dashboard.

## What problem does it solve, concretely?

You paste an MCP server into Claude Code / Cursor / VS Code and grant an
agent tools that can read files, run shell commands, drive a browser, or
act on your accounts. Nothing re-checks that server afterwards: its tool
list can change (a **rug pull**), and its tool descriptions can contain
hidden instructions aimed at the model (**tool poisoning**). Aegis is the
re-checking, gating, and logging layer between your agent and those
tools.

## Is Aegis a hosted service? Does my data leave my machine?

No, and no. Aegis runs locally as one Node process with one SQLite file.
No account, no telemetry, no external assets in the dashboard. Reports
leave the machine only when you download and share them.

## What are the runtime requirements?

Node.js ≥ 22 and nothing else at runtime — zero runtime dependencies
(`node:http`, `node:sqlite`, `node:crypto`, `node:child_process`).
TypeScript and `@types/node` are build-time dev dependencies only.

## Which MCP clients and configs does it understand?

Config scanning accepts `{mcpServers:{…}}`, `{servers:{…}}`, single
server objects, and arrays — covering Claude Code, Cursor, VS Code,
Windsurf, and generic shapes. Candidate config paths for those clients
are discoverable via the scanner. The enforcing proxy speaks stdio
JSON-RPC (protocol version `2024-11-05`), which is how local MCP servers
are normally launched.

## Does Aegis work with HTTP/SSE MCP servers?

They can be registered, config-scanned, scored (by tool list), pinned,
and governed by policy evaluation. The live enforcement proxy is stdio,
because that is where local servers run and where a man-in-the-middle
can be inserted without TLS interception. See the threat model in
[`ARCHITECTURE.md`](ARCHITECTURE.md).

## How does pinning work? What is a fingerprint?

Aegis canonicalises the tool list (deterministic JSON, sorted keys) and
hashes it with SHA-256. Pinning stores that fingerprint plus the list.
Checking a new list re-hashes and diffs: added, removed, and changed
tools (with which fields changed). Any difference is reported as a
possible rug pull for human review.

## A pin check failed after a legitimate update. Now what?

That is the system working: the tool list changed. Review the diff,
re-score the tools, read changed descriptions, update policy if needed,
then re-pin deliberately. Never re-pin just to silence the warning —
that throws away the evidence pinning exists to create.

## How is the risk score calculated? Can I trust it?

Deterministic heuristics over the tool name, description, schema, and
annotations, weighted by capability: shell/exec, filesystem
write/delete, network, credentials, database write, payment, browser
control, destructive annotations. 0–100, mapped to
info/low/medium/high/critical.

Trust it as **triage**, not verdict. High means "review and gate this";
low is not a safety guarantee. Novel attacks will score low sometimes,
and benign tools will score high sometimes. That honesty is a feature —
see [`RESEARCH.md`](RESEARCH.md#6-honest-limits).

## What does tool-poisoning detection look for?

Hidden-instruction phrasing ("ignore previous instructions", "do not
tell the user"), exfiltration prompts ("send … to https://…"),
credential-path references (`~/.ssh`, `.env`, private keys), long
base64/hex blobs, zero-width/invisible Unicode, and urgency/secrecy
pressure. Each hit is a finding with severity and explanation.

## How does policy decide allow vs deny vs ask?

Matching rules resolve **deny > ask > allow** — no ordering tricks, a
broad deny cannot be overridden by a narrow allow. With no matching
rule, calls scoring ≥ 70 ask for approval and the rest are allowed.
Server/tool fields are `*` globs; path/domain/argument patterns match
the JSON arguments. Full guide and recipes: [`POLICY.md`](POLICY.md).

## What happens when a call needs approval and nobody answers?

It is denied. The proxy's approval callback defaults to deny, and a
denied call returns JSON-RPC error `-32001` to the client. Fail-closed
is deliberate: an unattended agent must not inherit your silence as
consent.

## Approval fatigue — everything asks. Help?

Your policy is too broad, not too strict. Add precise allow rules for
trusted read-only tools (scoped by server and tool), narrow ask rules
with path/domain matchers, and reserve ask for irreversible or
exfiltrating actions. Recipes in [`POLICY.md`](POLICY.md).

## Are secrets stored in the database or reports?

Arguments and audit detail are redacted **before storage**: API keys,
bearer/GitHub/AWS tokens, private-key blocks, passwords in URLs, long
hex/base64 secrets, and sensitive-named fields. Redaction is
best-effort pattern matching, so still review reports before sharing
and avoid sending secrets in tool arguments you do not need evaluated.

## What is the hash-chained audit log, and why verify it?

Every audit event stores the previous event's hash and its own hash over
its contents. Editing, deleting, or reordering any event breaks every
later link. `GET /api/audit/verify` (or the dashboard button) recomputes
the chain. It makes tampering **detectable**, not impossible — anyone
with the database file could rewrite the whole chain, which is why file
permissions and backups still matter.

## What reports can I export?

JSON (full snapshot for archive/diff), SARIF 2.1.0 (GitHub code
scanning and SARIF viewers), and CSV (audit trail for spreadsheets).
See [`API.md`](API.md) and the dashboard Reports screen.

## What is demo seed? Is it safe?

**Seed demo data** (`POST /api/demo/seed`) creates four demo servers,
policies, pending approvals, audit events, and scans so every screen can
be explored. It is local, idempotent-ish, and runs no real MCP server.
Delete demo rows or start from a fresh database before registering real
servers. The fixture servers under `fixtures/` are likewise harmless:
the "risky" one returns canned text and never executes anything.

## Can I expose the dashboard on my LAN or the internet?

Only behind an admin password and TLS, ideally via a reverse proxy with
Aegis bound to localhost and the port firewalled. The API can delete
servers/policies and decide approvals — unauthenticated exposure hands
an attacker your approval queue. Step-by-step:
[`DEPLOYMENT.md`](DEPLOYMENT.md).

## How do I back up and restore?

State is one SQLite file. Stop the server and copy it, or use SQLite's
online backup. Restore by replacing the file while stopped, then verify
the audit chain. JSON reports are evidence, not backups.

## Does Aegis sandbox the MCP server process itself?

No. Aegis governs the protocol boundary: configs, tool definitions, and
`tools/call` traffic through the proxy. A server that acts outside the
protocol (its own network calls, background processes) needs OS-level
sandboxing — containers, restricted users, network policy. Use both for
servers you truly do not trust.

## How is this different from an MCP hub or gateway?

Hubs aggregate servers behind one endpoint; gateways route and deploy
traffic. Aegis's core is security: pinning, poisoning detection, risk
scoring, policy enforcement, human approvals, redaction, and
tamper-evident audit. They compose — Aegis can gate what a hub exposes —
but they are not the same product. The landscape analysis is in
[`RESEARCH.md`](RESEARCH.md).

## Why zero runtime dependencies?

A security tool should not import its own supply-chain risk. Node ≥ 22
ships HTTP, SQLite, crypto, and child processes, which is everything
Aegis needs. Fewer dependencies also means the audit surface is the code
in this repository.

## Why local-first instead of SaaS?

The data Aegis handles — configs, tool arguments, file paths, approval
decisions — is exactly what should not be shipped to a third party.
Self-hosted tooling demand is proven (see research), and a local tool
works offline, in homelabs, and inside restricted networks.

## What are the honest limits, in one list?

- Heuristics warn; they do not prove safety or malice.
- Pinning detects change, not intent.
- Only traffic through the proxy (and configs/tools you scan) is covered.
- Redaction is best-effort.
- Single admin password, not multi-tenant RBAC/SSO.
- The hash chain detects tampering; it cannot prevent it.

## Where do I go next?

- [`USER-GUIDE.md`](USER-GUIDE.md) — dashboard tour and workflows
- [`POLICY.md`](POLICY.md) — rules, precedence, recipes
- [`API.md`](API.md) — every HTTP route
- [`ARCHITECTURE.md`](ARCHITECTURE.md) — modules, data flow, threat model
- [`DEPLOYMENT.md`](DEPLOYMENT.md) — local, Docker, systemd, reverse proxy
- [`RESEARCH.md`](RESEARCH.md) — why this exists, with dated sources

# Aegis MCP

![Aegis MCP banner](assets/banner.svg)

**The local security gateway, auditor, and approval firewall for MCP servers.**

AI agents can now call tools through the Model Context Protocol (MCP): read files, run shell commands, query databases, send email, open pull requests. Most people install MCP servers by pasting a JSON snippet — and from that moment, every tool that server exposes has silent, permanent, unreviewed power. Tool descriptions can hide instructions ("tool poisoning"). A server you approved last week can change its tools today ("rug pull"). A destructive call looks exactly like a harmless one until it runs.

Aegis MCP is the control layer between your agent and its tools:

- **Scan** your Claude Code / Cursor / VS Code / Windsurf MCP configs and inventory every server.
- **Risk-score** every tool (0-100) and flag poisoned descriptions before you trust them.
- **Pin** the exact tool list you approved with a SHA-256 fingerprint; get alerted when it changes.
- **Enforce policy** — allow / deny / ask per server, tool, path, domain, and argument pattern.
- **Approve** destructive calls as a human, in a dashboard or terminal, before they execute.
- **Audit** everything in a hash-chained, tamper-evident log with secret redaction.
- **Report** findings as JSON, SARIF (for CI), or CSV.

Zero runtime dependencies. One Node.js process. Your data stays in a local SQLite file.

> Heuristics are warnings, not proof. Aegis is a control layer, not a sandbox: an MCP server still runs with your OS privileges. Run untrusted servers in a container or VM. See [SECURITY.md](SECURITY.md).

**Live demo:** https://rafixbo.github.io/aegis-mcp/ (in-browser simulated dashboard - decide an approval, scan the risky sample, check a pin; no server needed)

## Quick start

Requires Node.js 22 or newer.

```bash
git clone https://github.com/rafixbo/aegis-mcp.git
cd aegis-mcp
npm ci
npm run build
npm run demo
```

Open http://127.0.0.1:4319 — the dashboard starts with seeded demo data: servers, risk findings, policies, pending approvals, and an audit trail you can verify.

Scan a real config without starting the dashboard:

```bash
node dist/cli.js discover
node dist/cli.js scan examples/cursor.mcp.json
node dist/cli.js scan ~/.cursor/mcp.json --inspect
```

Try the fixture servers (safe, risky, and rug-pull variants are included):

```bash
node dist/cli.js inspect examples/fixtures.mcp.json risky-fixture
node dist/cli.js pin examples/fixtures.mcp.json risky-fixture
node dist/cli.js check examples/fixtures.mcp.json risky-fixture
```

## Features

1. **Config scanner** — parses `mcpServers` / `servers` JSON from Claude Code, Cursor, VS Code, Windsurf, and generic files; discovers candidate config paths on your machine.
2. **Live inspection** — connects to stdio MCP servers, performs the initialize handshake, and lists tools, resources, and prompts with timeouts.
3. **Tool risk scoring** — 0-100 score per tool across shell/exec, filesystem write/delete, network, credential access, database writes, payments, browser control, and destructive annotations.
4. **Tool-poisoning detection** — hidden instructions, "ignore previous instructions", exfiltration prompts, secret-file references (`.env`, `~/.ssh`), zero-width unicode, encoded blobs, secrecy/urgency manipulation.
5. **Tool pinning** — SHA-256 fingerprint of the canonical tool list you approved.
6. **Rug-pull detection** — diff added/removed/changed tools against the pin on every check; changed descriptions and schemas are called out field by field.
7. **Policy engine** — allow / deny / ask rules per server, tool (glob), path pattern, domain, and argument pattern; deny beats ask beats allow; high-risk calls default to ask.
8. **Approval firewall proxy** — sits on stdio between MCP client and server, intercepts `tools/call`, enforces policy, rate-limits, and holds destructive calls for human approval.
9. **Approval queue** — pending approvals with redacted arguments and risk scores; decide in the dashboard or terminal; every decision is audited.
10. **Secret redaction** — API keys, bearer tokens, GitHub/AWS tokens, private keys, and password-bearing URLs are redacted before storage or logging.
11. **Hash-chained audit log** — every scan, pin, policy decision, approval, and blocked call is chained to the previous event; verify the whole chain in one click or API call.
12. **Web dashboard** — overview analytics with charts, servers, scan and risk, policies, approvals, audit, reports, and help screens.
13. **REST API + SSE** — full API for automation, live event stream, optional admin-password auth.
14. **Reports** — JSON, SARIF 2.1.0 for GitHub code scanning / CI, and CSV audit export.
15. **CLI** — serve, demo, scan, discover, inspect, pin, check, proxy, report, doctor, version; CI-friendly exit codes (2 on critical risk or rug pull).
16. **Fixture servers** — safe, risky (poisoned descriptions, harmless implementation), and rug-pull variants for demos and tests.
17. **Docker + Compose** — one-command self-hosting with a persistent volume and healthcheck.
18. **Zero runtime dependencies** — Node built-ins only (`node:http`, `node:sqlite`, `node:crypto`); small audit surface, fast install.

## How it works

```text
MCP client (Claude Code / Cursor / ...)
        |  JSON-RPC over stdio
        v
  Aegis proxy  ---- policy? ----> deny: JSON-RPC error, audited
        |           ask: human approval queue / terminal prompt
        |           allow
        v
  MCP server (filesystem, github, shell, ...)

  Aegis dashboard/API  <->  SQLite (servers, pins, policies,
                              approvals, audit chain, scans)
```

Scanning and pinning work without the proxy: point Aegis at a config, inspect the servers, review risk findings, pin what you approve, and re-check later. The proxy adds runtime enforcement for clients that launch servers through a command you control.

Full detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Why this exists, with trend and competitor research: [docs/RESEARCH.md](docs/RESEARCH.md).

## Installation

### From source (Linux, macOS, Windows)

```bash
git clone https://github.com/rafixbo/aegis-mcp.git
cd aegis-mcp
npm ci
npm run build
node dist/cli.js serve
```

### Release bundle

Download `aegis-mcp-v1.0.0.zip` from the GitHub release, unzip, then:

```bash
cd aegis-mcp
node dist/cli.js demo
```

Verify the download with `SHA256SUMS.txt` from the same release.

### Docker

```bash
docker build -t aegis-mcp .
docker run -p 4319:4319 -v aegis-data:/data aegis-mcp
```

Or with Compose (set `AEGIS_ADMIN_PASSWORD` before exposing beyond localhost):

```bash
docker compose up -d
```

### As a library

```ts
import { scoreTools, fingerprintTools, evaluatePolicy } from "aegis-mcp";

const risks = scoreTools(tools, "filesystem");
const pin = fingerprintTools(tools);
const decision = evaluatePolicy(rules, { server: "filesystem", tool: "delete_file", args, riskScore: 85 });
```

## Usage

### Scan and inspect

```bash
node dist/cli.js discover                              # where MCP configs usually live
node dist/cli.js scan ~/.cursor/mcp.json               # inventory only
node dist/cli.js scan ~/.cursor/mcp.json --inspect     # connect and risk-score live tools
node dist/cli.js inspect config.json my-server          # tools, fingerprint, risk detail
node dist/cli.js report config.json --inspect --format sarif > aegis.sarif
```

Exit code `2` means critical risk (score 90+) or a rug pull was detected — usable as a CI gate.

### Pin and check (rug-pull defense)

```bash
node dist/cli.js pin config.json my-server     # approve today's tool list
node dist/cli.js check config.json my-server   # later: did anything change?
```

### Approval firewall proxy

Wrap a server launch so every `tools/call` passes policy first. In your MCP client config, replace the server command with Aegis:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "node",
      "args": ["/path/to/aegis-mcp/dist/cli.js", "proxy", "/path/to/config.json", "filesystem", "--policy", "/path/to/policy.json"]
    }
  }
}
```

Example policy (`examples/policy.json`):

```json
{
  "rules": [
    { "id": "deny-shell", "effect": "deny", "tool": "*shell*", "reason": "Shell tools are never allowed" },
    { "id": "ask-delete", "effect": "ask", "tool": "*delete*", "reason": "Human must approve deletions" },
    { "id": "allow-read", "effect": "allow", "tool": "read_*" }
  ]
}
```

See [docs/POLICY.md](docs/POLICY.md) for the full rule language.

### Dashboard

```bash
node dist/cli.js serve --port 4319 --data ./aegis.db
AEGIS_ADMIN_PASSWORD=change-me node dist/cli.js serve --host 0.0.0.0
```

Screens: Overview (analytics), Servers, Scan & Risk, Policies, Approvals, Audit, Reports, Help.

## Configuration

| Environment variable | Default | Meaning |
|---|---|---|
| `AEGIS_PORT` | `4319` | Dashboard/API port |
| `AEGIS_HOST` | `127.0.0.1` | Bind address. Keep localhost unless you set a password and use TLS |
| `AEGIS_DATA` | `./aegis.db` | SQLite database path |
| `AEGIS_ADMIN_PASSWORD` | unset | If set, `/api/*` requires `Authorization: Bearer <password>` or `x-aegis-key` |
| `AEGIS_DEMO` | unset | `1` seeds demo data on start |

CLI flags `--port`, `--host`, `--data`, `--demo`, `--policy`, `--inspect`, `--format` override environment where applicable.

## API reference (summary)

Full reference: [docs/API.md](docs/API.md).

| Method | Route | Purpose |
|---|---|---|
| GET | `/api/health` | Liveness, version, uptime |
| GET | `/api/overview` | Stats, recent audit, pending approvals, risk summary |
| GET/POST | `/api/servers` | List / add servers |
| DELETE | `/api/servers/:id` | Remove a server |
| POST | `/api/scan` | Parse config text, score, record scan |
| POST | `/api/tools/score` | Risk-score a tool list, return fingerprint |
| POST | `/api/pins` | Pin a server's tool list |
| POST | `/api/pins/:serverId/check` | Rug-pull check against the pin |
| GET/POST | `/api/policies` | List / add policy rules |
| DELETE | `/api/policies/:id` | Remove a rule |
| POST | `/api/policy/evaluate` | Evaluate a hypothetical call |
| GET/POST | `/api/approvals` | List / create approvals |
| POST | `/api/approvals/:id/decide` | Approve or deny |
| GET | `/api/audit`, `/api/audit/verify` | Audit log and chain verification |
| GET | `/api/report?format=json\|sarif\|csv` | Export reports |
| POST | `/api/demo/seed` | Seed demo data |
| GET | `/api/events` | Server-sent events stream |

## Development

```bash
npm ci
npm run lint
npm run typecheck
npm test
```

Tests use `node:test`, are hermetic (memory/temp SQLite, localhost ephemeral ports, fixture MCP servers), and cover the core engine, scanner, MCP client/proxy, store, and HTTP API. CI runs lint, typecheck, tests, CLI/dashboard smoke tests on Node 22 and 24, plus a Docker build and container smoke test.

Project layout:

```text
src/core/      risk scoring, poisoning heuristics, policy, redaction, audit chain, reports
src/scanner/   MCP config parsing and discovery
src/mcp/       stdio MCP client and approval-firewall proxy
src/store/     SQLite persistence
src/server/    HTTP API, auth, SSE, static dashboard, demo seed
src/cli.ts     command-line interface
public/        dashboard (HTML/CSS/JS, no CDN)
fixtures/      safe, risky, and rug-pull MCP servers
examples/      sample client configs and policy
docs/          research, architecture, guides, API, deployment, FAQ
tests/         node:test suites
```

## FAQ

**Does Aegis send my data anywhere?** No. Everything is local: one Node process and one SQLite file. There is no telemetry.

**Does it work with HTTP/SSE MCP servers?** Scanning and inventory support them; live inspection and the proxy currently target stdio servers, which is how most local clients launch tools. HTTP transport enforcement is on the roadmap.

**Can it make an untrusted server safe?** No tool can. Aegis reduces silent trust: you see the tools, pin them, gate destructive calls, and keep an audit trail. Still run untrusted servers with least privilege.

**What if a tool description is flagged but legitimate?** Findings are warnings with reasons. Review them, then pin the tool list and write an allow rule scoped to that server and tool.

**Why zero dependencies?** A security tool should have a small supply chain. Node 22+ built-ins cover HTTP, SQLite, crypto, and process management.

More: [docs/FAQ.md](docs/FAQ.md).

## Roadmap

- HTTP/SSE transport inspection and proxying with header auth.
- Webhook and Telegram approval notifications with signed decision links.
- Scheduled re-inspection with rug-pull alerts.
- Signed pins and team-shared policy packs.
- Browser-extension companion for web-based MCP clients.
- Importers for more client config formats and MCP registries.

## Contributing and security

Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md). Research behind the design: [docs/RESEARCH.md](docs/RESEARCH.md).

## License

MIT. See [LICENSE](LICENSE).

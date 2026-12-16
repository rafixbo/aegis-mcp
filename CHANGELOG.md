# Changelog

All notable changes to Aegis MCP are documented here. Format follows Keep a Changelog; versions follow Semantic Versioning.

## [1.0.0] - 2026-12-16

### Added
- MCP config scanner for Claude Code, Cursor, VS Code, Windsurf, and generic `mcpServers` JSON, with config discovery.
- Stdio MCP client: initialize handshake, tools/resources/prompts listing, tool calls, timeouts.
- Tool risk scoring (0-100) across shell, filesystem, network, credential, database, payment, and destructive categories.
- Tool-poisoning heuristics for hidden instructions, exfiltration prompts, secret-file references, zero-width unicode, and encoded blobs.
- Tool pinning with SHA-256 fingerprints and rug-pull diffing (added/removed/changed tools).
- Policy engine: allow / deny / ask per server, tool, path, domain, and argument pattern, with deny-first precedence.
- Stdio approval-firewall proxy: intercepts `tools/call`, enforces policy, human approval, rate limits, audit callbacks.
- Secret redaction for tool arguments, logs, approvals, and audit records.
- Hash-chained, tamper-evident audit log with chain verification and CSV export.
- SQLite store (Node built-in) for servers, pins, policies, approvals, audit, and scans.
- Web dashboard: overview analytics, servers, scan and risk, policies, approvals, audit, reports, help.
- REST API with optional admin-password auth, SSE events, SARIF/JSON/CSV reports.
- CLI: serve, demo, scan, discover, inspect, pin, check, proxy, report, doctor, version.
- Fixture safe, risky, and rug-pull MCP servers for safe testing and demos.
- Docker image, Compose file, CI, and release workflows.
- Research, architecture, user, policy, API, deployment, and FAQ documentation.

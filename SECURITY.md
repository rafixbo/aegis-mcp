# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | Yes |

## Reporting a vulnerability

Please report vulnerabilities in Aegis MCP privately through GitHub Security Advisories on this repository (Security tab, then Report a vulnerability). Include reproduction steps and impact. Do not include real credentials or private MCP configurations in reports; use the fixture servers.

## Security model and limits

Aegis MCP is a local, defensive control layer. It is not a sandbox and does not make an untrusted MCP server safe:

- Risk scores and poisoning heuristics are warnings. A low score is not proof of safety; a high score is not proof of malice.
- The proxy enforces policy on `tools/call` messages it can see. A server process still runs with your operating-system privileges; run untrusted servers in a container or VM with least privilege.
- Pinning detects tool-list changes after approval (rug pulls). It cannot detect a server that was malicious from the first pin.
- Redaction reduces accidental secret storage but is pattern-based; treat the audit database as sensitive.
- The dashboard binds to 127.0.0.1 by default. If you expose it, set `AEGIS_ADMIN_PASSWORD` and put it behind a TLS reverse proxy.
- Approvals are only as strong as the human reviewing them. Read the tool, arguments, and risk findings before approving.

## Fixture servers

`fixtures/risky-server.mjs` contains intentionally poisoned tool descriptions for detection testing. Its tool implementations are harmless canned responses; it never executes shell commands, deletes files, or sends data anywhere.

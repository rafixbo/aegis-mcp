# Contributing to Aegis MCP

Thanks for helping make MCP safer. This project is defensive security tooling: contributions must never add credential theft, exfiltration, bypass, or unauthorized-access capabilities. Fixture "malicious" servers must stay harmless and canned.

## Development setup

```bash
git clone https://github.com/rafixbo/aegis-mcp.git
cd aegis-mcp
npm ci
npm run build
npm test
npm run demo
```

Requirements: Node.js 22 or newer. There are no runtime dependencies; please keep it that way unless a dependency is truly unavoidable and discussed first.

## Rules

- English only in code, comments, docs, and commit messages.
- Every behavior change needs tests (`tests/*.test.mjs`, node:test). Security heuristics need both a positive fixture and a false-positive guard test.
- Never commit secrets, real MCP configs with tokens, or personal data. Use fixtures.
- Redaction is mandatory anywhere tool arguments or descriptions are stored or logged.
- Heuristics are warnings, not proof. Do not claim a server is "safe" in UI or docs copy.
- Run `npm run lint`, `npm run typecheck`, and `npm test` before opening a PR.

## Pull requests

Keep PRs focused: one module or one heuristic family at a time. Describe the threat or gap, the change, and the tests. Link related issues. CI must be green.

## Reporting security issues

See SECURITY.md. Do not open public issues for vulnerabilities in Aegis itself.

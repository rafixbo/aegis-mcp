# Aegis MCP — Policy Guide

Policy is how Aegis decides what a tool call may do. Every call that
passes through the stdio proxy — and every evaluation you run in the
dashboard or API — is decided by the same engine: `evaluatePolicy` in
`src/core/`. This guide covers the rule model, matching semantics,
precedence, defaults, and recipes that hold up in practice.

## The decision model

Each evaluation takes a **context** and returns a **decision**:

```jsonc
// PolicyContext
{ "server": "filesystem", "tool": "write_file",
  "args": { "path": "/data/notes.md", "content": "…" },
  "riskScore": 55 }

// PolicyDecision
{ "effect": "ask", "reason": "Writes need a human", "ruleId": "ask-writes" }
```

`effect` is one of:

| Effect | Meaning in the proxy | Meaning for the caller |
| --- | --- | --- |
| `allow` | Forward the call to the server | Normal result |
| `deny` | Block; return JSON-RPC error `-32001` | Error explaining the denial |
| `ask` | Pause for human approval; **deny if nobody approves** | Result if approved, error if denied/timed out |

## Rules

```jsonc
{
  "id": "deny-shell",          // unique, human-readable
  "effect": "deny",            // allow | deny | ask
  "server": "*",               // glob, optional (default: all)
  "tool": "run_*",             // glob, optional (default: all)
  "pathPattern": "~/.ssh",     // optional matcher over JSON args
  "domain": "example.com",     // optional matcher over JSON args
  "argPattern": "rm -rf",      // optional matcher over JSON args
  "reason": "Shell access is never automatic",
  "enabled": true
}
```

All matcher fields are optional. A rule **matches** when every field it
specifies matches the context:

- `server` / `tool`: glob match with `*` as the wildcard
  (`matchPattern`). `run_*` matches `run_shell` and `run_command`;
  `*` matches everything; no field means "all".
- `pathPattern` / `domain` / `argPattern`: matched against the JSON
  encoding of the arguments, as a regular expression when the pattern is
  a valid regex, otherwise as a substring. Use `pathPattern` for file
  paths, `domain` for network destinations, `argPattern` for anything
  else — they are mechanically equivalent and differ only in intent,
  which matters when a human reads the rule later.
- `enabled: false` rules are ignored entirely. Disable instead of
  deleting when you are experimenting; delete when you are sure.

## Precedence and defaults

1. Collect every enabled rule that matches.
2. If any matching rule is **deny** → decision is **deny**.
3. Else if any matching rule is **ask** → decision is **ask**.
4. Else if any matching rule is **allow** → decision is **allow**.
5. Else (no rule matched) apply the **default**:
   - `riskScore >= 70` → **ask**
   - otherwise → **allow**

Consequences worth internalising:

- **A broad deny cannot be overridden by a narrow allow.** There is no
  rule ordering or specificity scoring. To allow one shell tool on one
  server while denying shell elsewhere, scope the deny so it does not
  match that server — do not add a competing allow and hope.
- **Ask beats allow** for the same reason: if any matching rule wants a
  human, a human is asked.
- The default means a fresh install with **zero rules** still gates
  high-risk tools (score ≥ 70) behind approval, while read-only tools
  flow. Policy work is mostly about tightening from there and adding
  precise allows to reduce approval fatigue.
- The winning rule's `id` and `reason` are returned and audited, so
  write reasons that explain themselves in a log six months later.

## Risk score input

`riskScore` comes from `scoreTool` (0–100) over the tool definition:
shell/exec, filesystem write/delete, network, credentials, database
write, payment, browser control, and destructive annotations all add
weight. In the proxy the score is computed from the server's actual tool
definition; in the dashboard/API evaluator you supply it to simulate.
Scores are heuristics — see the limits section below.

## Recipes

### 1. Baseline for a personal setup

```jsonc
[
  { "id": "deny-credentials", "effect": "deny", "tool": "*credential*",
    "reason": "Credential access is never automatic" },
  { "id": "deny-shell", "effect": "deny", "tool": "run_*",
    "reason": "Shell access needs a separate, deliberate setup" },
  { "id": "ask-writes", "effect": "ask", "tool": "write_*",
    "reason": "File writes need a human glance" },
  { "id": "ask-delete", "effect": "ask", "tool": "delete_*",
    "reason": "Deletes are irreversible" },
  { "id": "allow-reads", "effect": "allow", "tool": "read_*",
    "reason": "Read-only tools are fine" },
  { "id": "allow-search", "effect": "allow", "tool": "search_*",
    "reason": "Search is read-only" }
]
```

Note `deny-shell` + `ask-writes`: a `write_file` call asks even though
`allow-reads` exists, because ask beats allow — and `read_credentials`
is denied despite matching `allow-reads`, because deny beats allow.
That is the precedence model doing exactly its job.

### 2. Protect sensitive paths on any tool

```jsonc
{ "id": "deny-ssh", "effect": "deny", "pathPattern": "\\.ssh",
  "reason": "SSH material is off limits to tools" },
{ "id": "deny-env", "effect": "deny", "pathPattern": "\\.env",
  "reason": "Environment files hold secrets" },
{ "id": "ask-home", "effect": "ask", "pathPattern": "/home/",
  "reason": "Home-directory access gets a human check" }
```

Path matchers see the JSON-encoded arguments, so they catch the path in
any argument field. Remember arguments are redacted before storage, but
policy evaluation sees the real arguments at decision time.

### 3. Network egress control

```jsonc
{ "id": "deny-unknown-egress", "effect": "ask", "tool": "send_*",
  "reason": "Outbound sends need approval" },
{ "id": "deny-paste-sites", "effect": "deny", "domain": "pastebin",
  "reason": "No exfiltration-shaped destinations" }
```

Because deny beats ask, a `send_email` to a paste site is denied
outright while other sends ask. There is no allow-list-by-exception:
to permit one trusted domain automatically, scope the ask rule with a
pattern that excludes it, or accept the approval prompt — for sends,
the prompt is usually the point.

### 4. Lock down one untrusted server

```jsonc
{ "id": "quarantine-new-server", "effect": "ask", "server": "new-server",
  "reason": "Probation: every call needs approval" }
```

Every call from that server asks, whatever the tool. After a week of
clean approvals, replace it with precise rules. To freeze a server
during an incident, flip the same rule to `deny`.

### 5. Database safety

```jsonc
{ "id": "deny-drop", "effect": "deny", "argPattern": "(?i)drop\\s+table",
  "reason": "Schema destruction is a human-only operation" },
{ "id": "ask-sql-write", "effect": "ask", "tool": "*query*",
  "argPattern": "(?i)\\b(insert|update|delete)\\b",
  "reason": "SQL writes need approval" }
```

### 6. Payment and browser tools

```jsonc
{ "id": "ask-payments", "effect": "ask", "tool": "*pay*",
  "reason": "Money movement always asks" },
{ "id": "ask-browser-actions", "effect": "ask", "server": "playwright*",
  "tool": "browser_click",
  "reason": "Clicks can submit forms; approve them" }
```

## Managing rules

- **Dashboard:** Policies screen — create, delete, and test decisions
  against stored rules before relying on them.
- **API:** `GET/POST /api/policies`, `DELETE /api/policies/:id`,
  `POST /api/policy/evaluate` (see [`API.md`](API.md)).
- **Example file:** `examples/policy.json` is a starting set you can
  adapt.
- Every create/delete is written to the audit log.

### Testing a rule before it bites

Use the dashboard **Test a decision** form (or `POST
/api/policy/evaluate`) with realistic contexts, including edge cases:
the exact server/tool names your client uses, arguments with the paths
and domains you care about, and scores above and below 70. Check that
the winning `ruleId` is the rule you intended — a different winner means
a broader rule is shadowing yours under deny > ask > allow.

### Approval fatigue is a policy bug

If approvals pile up, people rubber-stamp and the control is theatre.
Fixes, in order:

1. Add precise `allow` rules for read-only tools you trust (scoped by
   server **and** tool).
2. Narrow `ask` rules with path/domain/argument matchers so routine
   calls stop matching.
3. Reserve `ask` for irreversible or exfiltrating actions: deletes,
   sends, payments, shell, credential access.
4. Never fix fatigue by lowering the default threshold globally or
   disabling rules you still believe in.

## Interaction with pins and approvals

- Policy governs **calls**; pins govern **tool definitions**. A server
  can pass policy and still rug-pull — check pins after updates.
- An `ask` decision creates an approval with redacted arguments and the
  risk score. Approving is a one-call decision; it does not create a
  rule. If you approve the same call repeatedly, write the allow rule
  deliberately instead.
- Denied calls (by rule, by human, or by no approver) return JSON-RPC
  error `-32001` through the proxy and are audited with the reason.

## Honest limits

- **Name-based matching can be evaded by renaming.** A tool called
  `helper` that runs shell commands will not match `run_*`. Risk scoring
  reads descriptions and annotations too, and the ≥ 70 default still
  asks — but review tool lists and pin them; policy is one layer.
- **Argument patterns are only as good as the encoding.** Base64 or
  split arguments can dodge substring/regex matchers. Deny-by-capability
  (tool/server scope) is stronger than deny-by-content.
- **Heuristic scores misjudge both ways.** Tune rules from observed
  approvals and audit history, not from the score alone.
- **Policy cannot see outside the protocol.** A server acting on its own
  network/process is out of scope; sandbox untrusted server code.

# Aegis MCP — Research

> Checked **2026-12-16**. Every number and claim in this document comes from
> the sources listed in [Sources](#sources) and was verified on that date.
> Star counts and upvotes move daily; treat them as a dated snapshot, not a
> live ranking. Where the evidence is thin, this document says so.

## TL;DR

1. **Agents are the product category of December 2026.** Product Hunt's
   developer-tools launches and Hacker News launches are dominated by agent
   workspaces, managed agents, agent evaluation, and agent governance.
2. **MCP is the integration layer those agents use.** The MCP ecosystem
   repositories are enormous (an awesome-list at ~99k stars, individual MCP
   servers at 35k–41k stars), and gateways/hubs for MCP already exist.
3. **MCP security is the gap.** The most-starred dedicated MCP security
   audit result found on 2026-12-16 had only **563 stars** — two orders of
   magnitude below the servers and hubs it would protect. There is no
   flagship, local-first tool that pins MCP tool definitions, detects rug
   pulls and tool poisoning, scores tool risk, enforces allow/deny/ask
   policy in a proxy, queues human approvals, and keeps a hash-chained
   audit trail.
4. **Self-hosted, local-first tooling has proven demand.** Monitoring and
   automation projects that run on your own machine hold some of the
   largest star counts on GitHub. A security tool for your own agent setup
   belongs on your own machine, next to the configs and secrets it guards.
5. **The threat is current, not theoretical.** Security write-ups in
   December 2026 describe tool poisoning and rug pulls as live attack
   classes, and a measurement of 803 public MCP servers found tool lists
   changing between reads — exactly the behaviour pinning exists to catch.

Aegis MCP is built for that gap: a **local security gateway, auditor, and
approval firewall for MCP servers**, with zero runtime dependencies.

---

## 1. Trend signals

### 1.1 Product Hunt: agent workspaces dominate developer tools

The LaunchPact tracker of Product Hunt developer-tools launches for
December 2026 shows agent workspaces at the top of the category:

| Launch | Upvotes (checked 2026-12-16) | Category signal |
| --- | ---: | --- |
| Kilo Desktop | 460 | Agent workspace / desktop |
| Obvious | 378 | Agent workspace |
| Mira | 375 | Agent workspace |

Source: LaunchPact, Product Hunt launches, December 2026, developer tools —
<https://www.launchpact.io/product-hunt-launches/december-2026/developer-tools>

**Reading:** buyers and builders are converging on environments where an
agent does work across tools. Every such workspace needs tool access, and
MCP is the standard way to grant it. The workspace is the visible product;
the trust layer underneath it is not yet a product at all.

**Honest limit:** upvotes measure launch-day attention in one category on
one platform. They do not prove revenue, retention, or that users will pay
for — or even install — a security layer. They show where builder energy
is pointed.

### 1.2 Hacker News: managed agents, evaluation, and governance

Hacker News launches in the same window cluster around:

- **Self-hostable managed agents** — run the agent on your own
  infrastructure instead of a vendor cloud.
- **Agent evaluation** (e.g. Agnost evals) — measure whether an agent
  behaves correctly.
- **Agent rules / governance** (e.g. Arcjet agent rules) — constrain what
  an agent is allowed to do.
- **Agent observability** (e.g. PandaProbe) — see what the agent did.

**Reading:** the conversation has moved from "can the agent do it?" to
"can we control, evaluate, and audit what the agent does?" Evaluation and
governance are being built *around* agents. Aegis sits in the governance
lane, but at the MCP boundary specifically — the point where a model
turns into real actions on files, shells, networks, and accounts.

**Honest limit:** HN launches skew toward developer tooling and early
adopters. Governance interest there does not automatically mean mainstream
agent users feel the pain yet. It does mean the people building agent
infrastructure already do.

### 1.3 GitHub: the MCP ecosystem is huge

GitHub search results checked 2026-12-16:

| Repository | Stars | What it tells us |
| --- | ---: | --- |
| `awesome-mcp-servers` (list) | 99,259 | Discovery of MCP servers is a mass activity |
| `worldmonitor` | 95,166 | Adjacent agent/monitoring tooling is also huge |
| `playwright-mcp` | 41,123 | A single browser-control MCP server is a flagship project |
| `github-mcp-server` | 35,318 | Vendors ship official MCP servers; agents get real account access |
| `maximhq/bifrost` | 10,479 | Gateways in front of model/tool traffic have real demand |
| `samanhappy/mcphub` | 2,906 | MCP hubs/aggregators exist and are used |
| `docker/mcp-gateway` | 1,671 | Even Docker ships an MCP gateway |
| top `mcp-security-audit` result: `shinthink/blitzstrike` | **563** | Dedicated MCP security auditing is tiny by comparison |

**Reading:** people install MCP servers that can drive a browser
(Playwright), act on their GitHub account, read and write files, query
databases, and send messages. Aggregation (hubs, gateways) is arriving.
What has not arrived at the same scale is the **security layer**: pinning,
poisoning detection, risk scoring, policy, approvals, and audit. The
ratio is stark — the top security-audit result is roughly **1/175th** the
size of the awesome-list people use to find servers to install.

**Honest limit:** stars are a popularity proxy, not usage telemetry, and
search ranking is not a census. A small star count can also mean the
category is genuinely niche. The claim here is narrower: *relative to the
ecosystem it protects, MCP security tooling is underbuilt* — and the
threat write-ups below say the risk is already real.

### 1.4 The threat is documented and current

Two December 2026 sources describe the attack classes Aegis targets:

- **MCP server security guide (15 Dec 2026)** —
  <https://securityxp.com/articles/mcp-server-security-guide/> — documents
  **tool poisoning** (malicious instructions hidden in a tool's
  description, read by the model as if they were guidance) and **rug
  pulls** (a server that behaves during review, then changes its tools
  after trust is granted).
- **MCPInstall measurement (10 Dec 2026)** —
  <https://www.mcpinstall.com/blog/mcp-server-security-checklist> —
  measured **803 public MCP servers** and observed **tool lists changing
  between reads**. A tool list that changes silently is indistinguishable
  from a rug pull unless the client pinned the original.

**Reading:** these are not hypothetical prompt-injection demos. Tool
descriptions are untrusted input that reaches the model, and tool lists
are mutable after approval. The standard mitigations — pin and diff the
tool list, scan descriptions, gate dangerous tools, log everything — are
exactly Aegis's feature set, and they need to run locally where the
configs live.

**Honest limit:** a changing tool list is not proof of malice; servers
update legitimately. That is why Aegis treats a pin mismatch as "review
this change", not "you are under attack" (see [Honest limits](#5-honest-limits)).

### 1.5 Self-hosted and local-first demand is proven

GitHub search results checked 2026-12-16:

| Repository | Stars | Signal |
| --- | ---: | --- |
| `n8n` | 214,344 | Self-hostable automation is one of GitHub's biggest projects |
| `open-webui` | 161,241 | Self-hosted AI interfaces beat hosted-only alternatives for many users |
| `uptime-kuma` | 95,630 | Self-hosted monitoring is a flagship category |
| `beszel` | 28,175 | Lightweight self-hosted monitoring keeps growing |

**Reading:** developers demonstrably prefer tools they can run themselves,
especially tools that touch their infrastructure, credentials, and
traffic. An MCP firewall sees tool arguments, file paths, and approval
decisions — sending that to a hosted service would recreate the exact
trust problem it exists to solve. Aegis is therefore **local-first, zero
runtime dependencies, no telemetry, no account**.

**Honest limit:** self-hosted demand for automation/monitoring does not
guarantee demand for a security gateway. It removes one adoption barrier
("I won't send my tool traffic to a SaaS") rather than creating demand by
itself.

---

## 2. Competitor landscape

Categories observed on 2026-12-16. This table compares *categories and
named examples found in research*, not every product that exists.

| Category | Examples (stars, 2026-12-16) | What they do well | What they do not do |
| --- | --- | --- | --- |
| MCP server discovery | `awesome-mcp-servers` (99,259) | Finding servers | Verifying, pinning, or gating them |
| Individual MCP servers | `playwright-mcp` (41,123), `github-mcp-server` (35,318) | Powerful tool access | Self-restraint; they are the capability being governed |
| MCP hubs / aggregators | `samanhappy/mcphub` (2,906) | One endpoint for many servers | Security policy, approvals, audit as the core product |
| MCP / AI gateways | `docker/mcp-gateway` (1,671), `maximhq/bifrost` (10,479) | Routing, deployment, traffic management | Tool-poisoning/rug-pull detection and human approval as the headline |
| MCP security audit | `shinthink/blitzstrike` (563, top search result) | Point-in-time auditing | A full local gateway: proxy enforcement + approvals + hash-chained audit + dashboard |
| Agent eval / governance | Agnost evals, Arcjet agent rules, PandaProbe (HN launches) | Evaluating and constraining agent behaviour | MCP-specific pinning, description scanning, stdio proxy enforcement |
| Self-hosted monitoring | `uptime-kuma` (95,630), `beszel` (28,175) | Local dashboards people love | Anything MCP-specific |

### The gap

No flagship project combines, in one local tool:

1. **Pinning** — fingerprint a reviewed tool list and diff later lists
   (added / removed / changed) to catch rug pulls.
2. **Tool-poisoning heuristics** — scan descriptions for hidden
   instructions, exfiltration prompts, credential-path references,
   zero-width characters, encoded blobs, urgency/secrecy pressure.
3. **Risk scoring** — a 0–100 score per tool across shell, filesystem,
   network, credentials, database, payment, browser, and destructive
   annotations, so review effort goes where it matters.
4. **Policy enforcement in the path** — a stdio proxy that evaluates
   allow / deny / ask on every `tools/call`, not just a report after the
   fact.
5. **Human approval queue** — risky calls wait for a person, with
   redacted arguments.
6. **Secret redaction** — keys and tokens stripped before storage,
   display, and export.
7. **Hash-chained audit + SARIF/JSON/CSV reports** — tamper-evident
   evidence that plugs into existing security workflows.
8. **A dashboard** — because a security tool nobody opens protects nobody.

Each piece exists somewhere in isolation. The combination, local-first
and MCP-native, is the opening.

---

## 3. Why now

- **Capability just crossed a threshold.** Official servers for GitHub,
  browser control via Playwright, filesystem and database servers: agents
  now hold credentials and destructive power by default.
- **Trust is granted at install time and never re-checked.** Configs are
  pasted from READMEs; tool lists can change afterwards (803-server
  measurement, 10 Dec 2026). Pinning is cheap; nobody mainstream does it.
- **Governance is the current conversation.** Eval, rules, and
  observability launches on HN show builders asking for control. Aegis
  answers at the protocol boundary where control is enforceable.
- **The platform pieces are ready.** Node ≥ 22 ships `node:sqlite`,
  `node:http`, and `node:crypto`, so a serious local gateway needs **zero
  runtime dependencies** — no supply chain of its own to audit.
- **Before an incident, not after.** The first widely-reported MCP rug
  pull will create demand overnight. Shipping the boring, correct tool
  first is the whole strategy.

## 4. Target users

| User | Pain | First Aegis win |
| --- | --- | --- |
| Developer with 5–20 MCP servers in Claude Code / Cursor / VS Code | No idea which tools can delete files or read keys | Scan the config, see scores, deny shell |
| Indie hacker shipping an agent product | Customers ask "what can it do to my account?" | Policy + approvals + audit export as the answer |
| Security-conscious team lead | Shadow MCP installs across laptops | Pins + SARIF into code scanning, audit verification |
| MCP server author | Users fear installing unknown servers | Publish a pinned fingerprint; users verify no rug pull |
| Homelab / self-hosting enthusiast | Wants local control, no SaaS | One Node process, SQLite file, dashboard on localhost |

Explicitly **not** the target (yet): enterprises needing SSO, multi-tenant
RBAC, or hosted fleet management. Aegis is a sharp local tool first.

## 5. Positioning

> **Aegis MCP — the local security gateway for MCP servers.**
> Pin tool definitions. Catch rug pulls and tool poisoning. Approve
> risky calls. Prove what happened.

- **Local-first:** your configs, arguments, and audit log never leave the
  machine. No account, no telemetry, no CDN assets in the dashboard.
- **In the path, not just on paper:** the stdio proxy enforces policy on
  live `tools/call` traffic; scanning alone is not enforcement.
- **Evidence-grade:** hash-chained audit, SARIF for GitHub code scanning,
  JSON/CSV exports.
- **Zero runtime dependencies:** Node built-ins only. The security tool
  should not be the supply-chain risk.

## 6. Honest limits

Read this before trusting Aegis with anything important.

1. **Heuristics are warnings, not proof.** Description scanning and risk
   scoring are deterministic pattern matching. They will miss novel
   attacks and flag benign tools. A high score means "review and gate";
   a low score is **not** a safety guarantee.
2. **Pinning detects change, not intent.** A pin mismatch can be a
   legitimate update. Aegis shows the diff; a human decides.
3. **Aegis gates what it can see.** Calls routed through the proxy and
   configs you scan are covered. A server acting outside the protocol,
   or a client configured to bypass the proxy, is out of scope.
4. **Approval fatigue is real.** If policy asks too often, people
   rubber-stamp. Default policy asks only at high risk (score ≥ 70);
   tune rules so approvals stay meaningful.
5. **Redaction is best-effort.** Known key/token shapes are stripped
   before storage, but a novel secret format can slip through. Review
   reports before sharing them.
6. **Local tool, local threat model.** Anyone with access to the machine
   and database can tamper with it; the hash chain makes tampering
   *detectable*, not impossible. Set an admin password and keep the
   dashboard off public networks (see `DEPLOYMENT.md`).
7. **Research snapshot.** Star counts, upvotes, and launch observations
   are dated 2026-12-16 and will drift. They justify building; they do
   not promise adoption.

## 7. What would change our mind

- A flagship MCP client ships pinning + policy + approvals natively and
  on by default → Aegis becomes the audit/report layer, or folds.
- MCP adds signed tool manifests to the protocol → pinning becomes
  verification of signatures (Aegis should adopt it immediately).
- Measured rug-pull/poisoning incidents stay at zero for a year → the
  category is insurance nobody buys; keep Aegis small and maintained,
  do not chase features.

## Sources

All checked 2026-12-16.

- LaunchPact — Product Hunt launches, December 2026, developer tools
  (Kilo Desktop 460, Obvious 378, Mira 375 upvotes):
  <https://www.launchpact.io/product-hunt-launches/december-2026/developer-tools>
- Hacker News launches observed 2026-12-16: self-hostable managed agents;
  Agnost (agent evals); Arcjet (agent rules); PandaProbe (agent
  observability).
- GitHub search, 2026-12-16: `awesome-mcp-servers` 99,259;
  `worldmonitor` 95,166; `playwright-mcp` 41,123; `github-mcp-server`
  35,318; `maximhq/bifrost` 10,479; `samanhappy/mcphub` 2,906;
  `docker/mcp-gateway` 1,671; top `mcp-security-audit` result
  `shinthink/blitzstrike` 563; `n8n` 214,344; `open-webui` 161,241;
  `uptime-kuma` 95,630; `beszel` 28,175.
- "MCP server security guide", 15 Dec 2026 — tool poisoning and rug-pull
  attack classes:
  <https://securityxp.com/articles/mcp-server-security-guide/>
- MCPInstall, "MCP server security checklist", 10 Dec 2026 — 803 public
  MCP servers measured, tool lists changing between reads:
  <https://www.mcpinstall.com/blog/mcp-server-security-checklist>

No other sources were used for the numbers in this document.

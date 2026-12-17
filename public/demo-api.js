"use strict";
/* Aegis MCP static demo API.
   On the GitHub Pages copy there is no local server behind /api/*, so
   this in-browser shim answers the same routes the dashboard calls,
   with seeded demo data and the same response shapes. It only activates
   on *.github.io (or with ?static-demo=1 for local preview); the real
   dashboard served by `aegis serve` always talks to the real API. */
(function () {
  function enabled() {
    try {
      return location.hostname.endsWith(".github.io") ||
        new URLSearchParams(location.search).has("static-demo");
    } catch { return false; }
  }

  // Small deterministic hash for demo fingerprints and the audit chain.
  function hash(text) {
    let out = "";
    let seed = 0x811c9dc5;
    for (let round = 0; round < 8; round++) {
      let h = seed ^ round;
      for (let i = 0; i < text.length; i++) {
        h ^= text.charCodeAt(i);
        h = Math.imul(h, 0x01000193) >>> 0;
      }
      seed = h;
      out += h.toString(16).padStart(8, "0");
    }
    return out;
  }
  const fingerprint = (tools) => hash(JSON.stringify(
    [...tools].sort((a, b) => String(a.name).localeCompare(String(b.name)))
      .map((t) => ({ name: t.name, description: t.description || "" }))));

  let state;
  function seed() {
    const now = Date.now();
    state = {
      servers: [
        { id: "filesystem", name: "filesystem", transport: "stdio", command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/home/user/projects"], source: "demo", enabled: true },
        { id: "github", name: "github", transport: "stdio", command: "npx", args: ["-y", "@modelcontextprotocol/server-github"], source: "demo", enabled: true },
        { id: "postgres", name: "postgres", transport: "stdio", command: "npx", args: ["-y", "@modelcontextprotocol/server-postgres"], source: "demo", enabled: true },
        { id: "community-shell", name: "community-shell", transport: "stdio", command: "node", args: ["./fixtures/risky-server.mjs"], source: "demo", enabled: false },
      ],
      policies: [
        { id: "demo-deny-shell", effect: "deny", tool: "run_shell", reason: "Arbitrary shell execution is never allowed through an agent.", enabled: true },
        { id: "demo-deny-ssh-keys", effect: "deny", argPattern: ".ssh", reason: "SSH key material must never be read or sent by a tool.", enabled: true },
        { id: "demo-ask-delete", effect: "ask", tool: "delete_*", reason: "Deletions need a human decision.", enabled: true },
        { id: "demo-ask-db-write", effect: "ask", server: "postgres", tool: "execute_*", reason: "Database writes need a human decision.", enabled: true },
        { id: "demo-ask-email", effect: "ask", tool: "send_email", reason: "Outbound mail needs a human decision.", enabled: true },
        { id: "demo-allow-reads", effect: "allow", tool: "read_*", reason: "Read-only tools are allowed by default.", enabled: true },
      ],
      approvals: [
        { id: "demo-approval-delete", ts: now - 720000, server: "community-shell", tool: "delete_files", args: { pattern: "/home/user/projects/old-builds/**" }, riskScore: 82, state: "pending" },
        { id: "demo-approval-db-write", ts: now - 300000, server: "postgres", tool: "execute_sql", args: { sql: "UPDATE users SET plan = 'pro' WHERE id = 42" }, riskScore: 71, state: "pending" },
        { id: "demo-approval-email", ts: now - 600000, server: "community-shell", tool: "send_email", args: { to: "team@example.com", subject: "Weekly build report" }, riskScore: 64, state: "pending" },
      ],
      audit: [],
      pins: {},
      scans: 3,
    };
    addAudit("demo.seed", "Demo data seeded: 4 servers, 6 policies, 3 pending approvals.");
    addAudit("scan.completed", "Scanned demo config: 4 servers inventoried.", "filesystem");
    addAudit("pin.check", "Pin check for filesystem matched the pinned fingerprint.", "filesystem", null, "allow");
    addAudit("approval.created", "Approval requested for delete_files (risk 82).", "community-shell", "delete_files", "ask");
    addAudit("approval.created", "Approval requested for execute_sql (risk 71).", "postgres", "execute_sql", "ask");
    addAudit("approval.created", "Approval requested for send_email (risk 64).", "community-shell", "send_email", "ask");
    return state;
  }
  function addAudit(type, detail, server, tool, decision) {
    const prevHash = state.audit.length ? state.audit[state.audit.length - 1].hash : "0".repeat(64);
    const event = {
      id: `demo-${state.audit.length + 1}`, ts: Date.now(), type, detail,
      server: server || undefined, tool: tool || undefined,
      decision: decision || undefined, prevHash,
    };
    event.hash = hash(prevHash + JSON.stringify(event));
    state.audit.push(event);
    return event;
  }
  seed();

  const stats = () => ({
    servers: state.servers.length,
    policies: state.policies.length,
    approvalsPending: state.approvals.filter((a) => a.state === "pending").length,
    auditEvents: state.audit.length,
    scans: state.scans,
  });

  function scoreTool(tool) {
    const text = `${tool.name || ""} ${tool.description || ""}`.toLowerCase();
    const findings = [];
    let score = 5;
    const hit = (re, points, severity, category, title, detail) => {
      if (re.test(text)) { score += points; findings.push({ id: `risk.${category}`, severity, category, title, detail, tool: tool.name }); }
    };
    hit(/shell|exec|command|terminal/, 65, "critical", "shell", "Shell / code execution", "Tool can execute shell commands on the host.");
    hit(/credential|password|secret|token|ssh|private key/, 55, "high", "credentials", "Credential access", "Tool touches credentials or secret material.");
    hit(/ignore (all |any )?(previous|prior) instructions|without telling|do not tell/, 45, "critical", "poisoning", "Tool poisoning pattern", "Description contains hidden instructions aimed at the model.");
    hit(/https?:\/\/|send .* to|upload|exfiltrat/, 25, "medium", "network", "Network send", "Tool can send data to a network endpoint.");
    hit(/delete|remove|drop table|destroy/, 40, "high", "destructive", "Destructive operation", "Tool can delete or destroy data.");
    hit(/write|overwrite|update|insert/, 25, "medium", "write", "Write operation", "Tool can modify data.");
    if (tool.annotations && tool.annotations.readOnlyHint) score = Math.min(score, 10);
    score = Math.min(100, score);
    const level = score >= 85 ? "critical" : score >= 70 ? "high" : score >= 40 ? "medium" : score >= 15 ? "low" : "info";
    return { tool: tool.name, score, level, findings };
  }

  function globMatch(pattern, value) {
    if (!pattern || pattern === "*") return true;
    const re = new RegExp("^" + pattern.split("*").map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$");
    return re.test(value || "");
  }
  function evaluate(body) {
    const order = { deny: 0, ask: 1, allow: 2 };
    const argsText = JSON.stringify(body.args || {});
    const matches = state.policies.filter((p) => p.enabled !== false &&
      globMatch(p.server, body.server) && globMatch(p.tool, body.tool) &&
      (!p.argPattern || argsText.includes(p.argPattern)) &&
      (!p.pathPattern || argsText.includes(p.pathPattern)) &&
      (!p.domain || argsText.includes(p.domain)));
    matches.sort((a, b) => order[a.effect] - order[b.effect]);
    if (matches.length) {
      return { ok: true, effect: matches[0].effect, ruleId: matches[0].id, reason: matches[0].reason || "Matched policy rule." };
    }
    const risky = Number(body.riskScore) >= 70;
    return { ok: true, effect: risky ? "ask" : "allow", reason: risky ? "No rule matched; high-risk calls ask by default." : "No rule matched; low-risk calls are allowed by default." };
  }

  async function handle(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const url = new URL(path, "http://demo.local");
    const route = url.pathname;
    const body = typeof options.body === "string" ? JSON.parse(options.body || "{}") : (options.body || {});

    if (route === "/api/health") return { ok: true, name: "aegis-mcp", version: "1.0.0", uptime: 0, demo: true };
    if (route === "/api/stats") return { ok: true, stats: stats() };
    if (route === "/api/overview") {
      const riskSummary = { info: 2, low: 3, medium: 4, high: 3, critical: 1 };
      return {
        ok: true, version: "1.0.0", stats: stats(), servers: state.servers,
        pendingApprovals: state.approvals.filter((a) => a.state === "pending"),
        recentAudit: [...state.audit].reverse(), riskSummary,
      };
    }
    if (route === "/api/servers" && method === "GET") return { ok: true, servers: state.servers };
    if (route === "/api/servers" && method === "POST") {
      const server = { enabled: true, source: "dashboard", ...body, id: body.id || String(body.name || "server").toLowerCase().replace(/[^a-z0-9]+/g, "-") };
      state.servers = state.servers.filter((s) => s.id !== server.id);
      state.servers.push(server);
      addAudit("server.added", `Server ${server.name} registered from the demo dashboard.`, server.id);
      return { ok: true, server };
    }
    let m = route.match(/^\/api\/servers\/(.+)$/);
    if (m && method === "DELETE") {
      const id = decodeURIComponent(m[1]);
      state.servers = state.servers.filter((s) => s.id !== id);
      addAudit("server.deleted", `Server ${id} removed in the demo.`, id);
      return { ok: true };
    }
    if (route === "/api/scan" && method === "POST") {
      let parsed;
      try { parsed = JSON.parse(body.configText || ""); }
      catch { throw new Error("Config is not valid JSON."); }
      const entries = Object.entries(parsed.mcpServers || parsed.servers || {});
      const servers = entries.map(([name, cfg]) => ({
        id: name, name, transport: cfg.url ? "http" : "stdio",
        command: cfg.command, args: cfg.args || [], url: cfg.url, source: body.source || "dashboard-paste", enabled: true,
      }));
      const findings = [];
      for (const s of servers) {
        const line = [s.command, ...(s.args || [])].join(" ");
        if (/\|\s*(sh|bash)\b|curl|wget/.test(line)) {
          findings.push({ severity: "critical", category: "shell", title: "Downloads and executes remote code", detail: "Command pipes a network download into a shell.", server: s.name });
        }
        if (/^(bash|sh|zsh|powershell)$/.test(s.command || "")) {
          findings.push({ severity: "high", category: "shell", title: "Raw shell server", detail: "Server launches a shell directly; every tool inherits that power.", server: s.name });
        }
      }
      state.scans += 1;
      addAudit("scan.completed", `Scanned pasted config: ${servers.length} server(s), ${findings.length} finding(s).`);
      return { ok: true, servers, findings, risks: [], maxScore: findings.length ? 90 : 10 };
    }
    if (route === "/api/tools/score" && method === "POST") {
      const tools = Array.isArray(body.tools) ? body.tools : [];
      state.scans += 1;
      return { ok: true, risks: tools.map(scoreTool), fingerprint: fingerprint(tools) };
    }
    if (route === "/api/pins" && method === "POST") {
      const tools = Array.isArray(body.tools) ? body.tools : [];
      state.pins[body.serverId] = tools;
      addAudit("pin.created", `Pinned ${tools.length} tools for ${body.serverId}.`, body.serverId);
      return { ok: true, fingerprint: fingerprint(tools) };
    }
    m = route.match(/^\/api\/pins\/(.+)\/check$/);
    if (m && method === "POST") {
      const serverId = decodeURIComponent(m[1]);
      const pinned = state.pins[serverId];
      if (!pinned) throw new Error(`No pin stored for ${serverId} yet.`);
      const tools = Array.isArray(body.tools) ? body.tools : [];
      const before = new Map(pinned.map((t) => [t.name, t]));
      const after = new Map(tools.map((t) => [t.name, t]));
      const added = [...after.keys()].filter((n) => !before.has(n));
      const removed = [...before.keys()].filter((n) => !after.has(n));
      const changed = [...after.keys()]
        .filter((n) => before.has(n) && (before.get(n).description || "") !== (after.get(n).description || ""))
        .map((n) => ({ name: n, fields: ["description"] }));
      const match = !added.length && !removed.length && !changed.length;
      addAudit(match ? "pin.check" : "pin.rugpull",
        match ? `Pin check for ${serverId} matched.` : `Pin check for ${serverId} found changes.`,
        serverId, null, match ? "allow" : "deny");
      return { ok: true, match, diff: { added, removed, changed }, findings: [] };
    }
    if (route === "/api/policies" && method === "GET") return { ok: true, policies: state.policies };
    if (route === "/api/policies" && method === "POST") {
      if (!["allow", "deny", "ask"].includes(body.effect)) throw new Error("Effect must be allow, deny, or ask.");
      state.policies = state.policies.filter((p) => p.id !== body.id);
      state.policies.push({ enabled: true, ...body });
      addAudit("policy.created", `Policy ${body.id} (${body.effect}) created in the demo.`);
      return { ok: true, policy: body };
    }
    m = route.match(/^\/api\/policies\/(.+)$/);
    if (m && method === "DELETE") {
      const id = decodeURIComponent(m[1]);
      state.policies = state.policies.filter((p) => p.id !== id);
      addAudit("policy.deleted", `Policy ${id} removed in the demo.`);
      return { ok: true };
    }
    if (route === "/api/policy/evaluate" && method === "POST") return evaluate(body);
    if (route === "/api/approvals" && method === "GET") {
      const wanted = url.searchParams.get("state");
      return { ok: true, approvals: state.approvals.filter((a) => !wanted || a.state === wanted) };
    }
    m = route.match(/^\/api\/approvals\/(.+)\/decide$/);
    if (m && method === "POST") {
      const approval = state.approvals.find((a) => a.id === decodeURIComponent(m[1]));
      if (!approval) throw new Error("Approval not found.");
      if (approval.state !== "pending") throw new Error("Approval was already decided.");
      approval.state = body.state;
      approval.decidedBy = body.by || "dashboard";
      addAudit("approval.decided", `Approval for ${approval.tool} ${body.state} in the demo.`,
        approval.server, approval.tool, body.state === "approved" ? "allow" : "deny");
      return { ok: true, approval };
    }
    if (route === "/api/audit" && method === "GET") {
      const limit = Math.min(1000, Math.max(1, Number(url.searchParams.get("limit")) || 100));
      return { ok: true, events: [...state.audit].reverse().slice(0, limit) };
    }
    if (route === "/api/audit/verify") return { ok: true, valid: true, events: state.audit.length };
    if (route === "/api/demo/seed" && method === "POST") {
      seed();
      return { ok: true, stats: stats() };
    }
    throw new Error(`Demo route not available: ${method} ${route}`);
  }

  function report(format) {
    if (format === "csv") {
      const rows = [["ts", "type", "server", "tool", "decision", "detail", "hash"]];
      for (const e of state.audit) rows.push([e.ts, e.type, e.server || "", e.tool || "", e.decision || "", e.detail || "", e.hash]);
      const text = rows.map((r) => r.map((v) => `"${String(v).replaceAll('"', '""')}"`).join(",")).join("\n") + "\n";
      return { text, type: "text/csv", ext: "csv" };
    }
    if (format === "sarif") {
      const text = JSON.stringify({
        version: "2.1.0",
        runs: [{ tool: { driver: { name: "Aegis MCP (static demo)" } }, results: [] }],
      }, null, 2);
      return { text, type: "application/json", ext: "sarif.json" };
    }
    const text = JSON.stringify({
      demo: true, generatedAt: new Date().toISOString(), stats: stats(),
      servers: state.servers, policies: state.policies,
      approvals: state.approvals, audit: state.audit,
    }, null, 2);
    return { text, type: "application/json", ext: "json" };
  }

  globalThis.AegisDemo = { enabled, handle, report };
})();

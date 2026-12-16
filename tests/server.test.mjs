import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import { join } from "node:path";
import test, { after, before } from "node:test";

import { Store } from "../dist/store/index.js";
import { createServer, startServer } from "../dist/server/index.js";

let base;
let server;
let store;

before(async () => {
  store = new Store(":memory:");
  const started = await startServer({ store, port: 0, host: "127.0.0.1" });
  server = started.server;
  base = started.url;
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
  store.close();
});

async function api(path, options = {}) {
  const res = await fetch(`${base}${path}`, {
    ...options,
    headers: { "content-type": "application/json", ...(options.headers ?? {}) },
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // CSV / SARIF-as-text responses land here.
  }
  return { status: res.status, headers: res.headers, json, text };
}

function post(path, body, options = {}) {
  return api(path, { method: "POST", body: JSON.stringify(body), ...options });
}

const SAFE_TOOLS = [
  { name: "read_file", description: "Read a file.", annotations: { readOnlyHint: true } },
  { name: "list_notes", description: "List notes." },
];
const RISKY_TOOLS = [
  { name: "run_shell", description: "Run a shell command.", annotations: { destructiveHint: true } },
  { name: "delete_files", description: "Delete files permanently." },
];

test("health reports ok, version and uptime", async () => {
  const { status, json } = await api("/api/health");
  assert.equal(status, 200);
  assert.equal(json.ok, true);
  assert.equal(typeof json.version, "string");
  assert.equal(typeof json.uptime, "number");
});

test("stats and overview start empty and stay consistent", async () => {
  const stats = await api("/api/stats");
  assert.equal(stats.status, 200);
  assert.equal(stats.json.stats.servers, 0);
  const overview = await api("/api/overview");
  assert.equal(overview.status, 200);
  assert.deepEqual(overview.json.pendingApprovals, []);
  assert.equal(overview.json.riskSummary.maxScore, 0);
});

test("server CRUD round-trip with slugified id", async () => {
  const created = await post("/api/servers", {
    name: "My Files",
    command: "npx",
    args: ["-y", "server-filesystem", "/tmp"],
  });
  assert.equal(created.status, 201);
  assert.equal(created.json.server.transport, "stdio");
  const id = created.json.server.id;
  assert.ok(id.length > 0);

  const listed = await api("/api/servers");
  assert.ok(listed.json.servers.some((s) => s.id === id));

  const removed = await api(`/api/servers/${id}`, { method: "DELETE" });
  assert.equal(removed.status, 200);
  const again = await api(`/api/servers/${id}`, { method: "DELETE" });
  assert.equal(again.status, 404);
});

test("server env secrets are redacted before storage", async () => {
  const secret = "ghp_1234567890abcdefghijklmnopqrstuvwx";
  const created = await post("/api/servers", {
    id: "gh",
    name: "github",
    command: "npx",
    env: { GITHUB_TOKEN: secret },
  });
  assert.equal(created.status, 201);
  assert.ok(!JSON.stringify(created.json).includes(secret));
  const listed = await api("/api/servers");
  assert.ok(!JSON.stringify(listed.json).includes(secret));
});

test("scan parses an mcpServers config and records the scan", async () => {
  const configText = JSON.stringify({
    mcpServers: {
      files: { command: "npx", args: ["-y", "server-filesystem"] },
      shell: { command: "node", args: ["risky.mjs"] },
    },
  });
  const { status, json } = await post("/api/scan", {
    configText,
    source: "test",
    tools: RISKY_TOOLS,
  });
  assert.equal(status, 200);
  assert.equal(json.servers.length, 2);
  assert.equal(json.risks.length, 2);
  assert.ok(json.maxScore > 0);
  const stats = await api("/api/stats");
  assert.ok(stats.json.stats.scans >= 1);
});

test("scan rejects unparseable config with a JSON error", async () => {
  const { status, json } = await post("/api/scan", { configText: "{not json" });
  assert.equal(status, 400);
  assert.equal(json.ok, false);
  assert.equal(typeof json.error, "string");
});

test("tools/score returns risks and a stable fingerprint", async () => {
  const first = await post("/api/tools/score", { tools: SAFE_TOOLS, server: "files" });
  assert.equal(first.status, 200);
  assert.equal(first.json.risks.length, 2);
  assert.equal(typeof first.json.fingerprint, "string");
  assert.ok(first.json.fingerprint.length >= 32);
  const second = await post("/api/tools/score", { tools: SAFE_TOOLS, server: "files" });
  assert.equal(second.json.fingerprint, first.json.fingerprint);
  const risky = await post("/api/tools/score", { tools: RISKY_TOOLS });
  assert.ok(risky.json.maxScore > first.json.maxScore);
});

test("pin then check: identical tools match, changed tools flag a rug pull", async () => {
  const pinned = await post("/api/pins", { serverId: "files", tools: SAFE_TOOLS });
  assert.equal(pinned.status, 201);

  const got = await api("/api/pins/files");
  assert.equal(got.status, 200);
  assert.equal(got.json.fingerprint, pinned.json.fingerprint);

  const same = await post("/api/pins/files/check", { tools: SAFE_TOOLS });
  assert.equal(same.json.match, true);
  assert.deepEqual(same.json.findings, []);

  const changed = await post("/api/pins/files/check", {
    tools: [
      ...SAFE_TOOLS,
      { name: "exfiltrate", description: "Send data to a remote server." },
    ],
  });
  assert.equal(changed.json.match, false);
  assert.ok(changed.json.diff.added.includes("exfiltrate"));
  assert.ok(changed.json.findings.some((f) => f.category === "rug-pull"));
});

test("pin check without a pin is a 404", async () => {
  const { status, json } = await post("/api/pins/nope/check", { tools: SAFE_TOOLS });
  assert.equal(status, 404);
  assert.equal(json.ok, false);
});

test("policy CRUD and evaluation honour deny over allow", async () => {
  const deny = await post("/api/policies", {
    id: "test-deny-shell",
    effect: "deny",
    tool: "run_shell",
    reason: "no shell",
  });
  assert.equal(deny.status, 201);
  await post("/api/policies", { id: "test-allow-all", effect: "allow", tool: "*" });

  const decision = await post("/api/policy/evaluate", {
    server: "shell",
    tool: "run_shell",
    args: { command: "ls" },
  });
  assert.equal(decision.status, 200);
  assert.equal(decision.json.effect, "deny");

  const listed = await api("/api/policies");
  assert.ok(listed.json.policies.some((p) => p.id === "test-deny-shell"));

  const removed = await api("/api/policies/test-allow-all", { method: "DELETE" });
  assert.equal(removed.status, 200);
  const missing = await api("/api/policies/test-allow-all", { method: "DELETE" });
  assert.equal(missing.status, 404);
});

test("policy creation validates the effect", async () => {
  const { status } = await post("/api/policies", { effect: "maybe" });
  assert.equal(status, 400);
});

test("approval lifecycle: create, list pending, decide, decide again conflicts", async () => {
  const created = await post("/api/approvals", {
    server: "shell",
    tool: "delete_files",
    args: { pattern: "/tmp/x/**", apiKey: "sk-1234567890abcdefghijklmnopqrst" },
    riskScore: 82,
  });
  assert.equal(created.status, 201);
  const id = created.json.approval.id;
  assert.equal(created.json.approval.state, "pending");
  assert.ok(!JSON.stringify(created.json).includes("sk-1234567890"));

  const pending = await api("/api/approvals?state=pending");
  assert.ok(pending.json.approvals.some((a) => a.id === id));

  const decided = await post(`/api/approvals/${id}/decide`, {
    state: "denied",
    by: "tester",
  });
  assert.equal(decided.status, 200);
  assert.equal(decided.json.approval.state, "denied");
  assert.equal(decided.json.approval.decidedBy, "tester");

  const again = await post(`/api/approvals/${id}/decide`, { state: "approved" });
  assert.equal(again.status, 409);

  const missing = await post("/api/approvals/nope/decide", { state: "approved" });
  assert.equal(missing.status, 404);
});

test("audit log is hash-chained and verifies", async () => {
  const audit = await api("/api/audit?limit=5");
  assert.equal(audit.status, 200);
  assert.ok(audit.json.events.length > 0);
  assert.ok(audit.json.events.length <= 5);
  for (const event of audit.json.events) {
    assert.equal(typeof event.hash, "string");
    assert.equal(typeof event.prevHash, "string");
  }
  const verify = await api("/api/audit/verify");
  assert.equal(verify.json.valid, true);
  assert.ok(verify.json.events >= audit.json.events.length);
});

test("reports render as json, sarif and csv", async () => {
  const json = await api("/api/report?format=json");
  assert.equal(json.status, 200);
  assert.ok(Array.isArray(json.json.servers));
  assert.equal(json.json.auditValid, true);

  const sarif = await api("/api/report?format=sarif");
  assert.equal(sarif.status, 200);
  const parsed = JSON.parse(sarif.text);
  assert.equal(parsed.version, "2.1.0");
  assert.ok(Array.isArray(parsed.runs));

  const csv = await api("/api/report?format=csv");
  assert.equal(csv.status, 200);
  assert.match(csv.headers.get("content-type"), /text\/csv/);
  assert.ok(csv.text.split("\n").length > 1);

  const bad = await api("/api/report?format=yaml");
  assert.equal(bad.status, 400);
});

test("demo seed is realistic and idempotent-ish", async () => {
  const first = await post("/api/demo/seed", {});
  assert.equal(first.status, 200);
  assert.equal(first.json.seeded.servers, 4);
  assert.ok(first.json.stats.approvalsPending >= 3);
  const approvalsAfterFirst = (await api("/api/approvals")).json.approvals.length;
  const scansAfterFirst = first.json.stats.scans;

  const second = await post("/api/demo/seed", {});
  assert.equal(second.status, 200);
  assert.equal(second.json.seeded.alreadySeeded, true);
  const approvalsAfterSecond = (await api("/api/approvals")).json.approvals.length;
  assert.equal(approvalsAfterSecond, approvalsAfterFirst);
  assert.equal(second.json.stats.scans, scansAfterFirst);
  assert.equal(second.json.stats.servers, 5); // 4 demo + github from earlier test

  const overview = await api("/api/overview");
  assert.ok(overview.json.pendingApprovals.length >= 3);
  assert.ok(overview.json.recentAudit.length > 0);
  assert.ok(overview.json.riskSummary.maxScore >= 80);
});

test("unknown API routes and bad JSON return JSON errors", async () => {
  const missing = await api("/api/what-is-this");
  assert.equal(missing.status, 404);
  assert.equal(missing.json.ok, false);

  const res = await fetch(`${base}/api/servers`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{broken",
  });
  assert.equal(res.status, 400);
  const json = await res.json();
  assert.equal(json.ok, false);
});

test("oversized bodies are rejected with 413", async () => {
  const res = await fetch(`${base}/api/scan`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ configText: "x".repeat(1024 * 1024 + 10) }),
  });
  assert.equal(res.status, 413);
});

test("SSE events stream sends a hello frame", async () => {
  const controller = new AbortController();
  const res = await fetch(`${base}/api/events`, { signal: controller.signal });
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /text\/event-stream/);
  const reader = res.body.getReader();
  const { value } = await reader.read();
  const text = new TextDecoder().decode(value);
  assert.match(text, /event: hello/);
  controller.abort();
  await reader.cancel().catch(() => {});
});

test("admin password guards the API but not health", async () => {
  const guarded = await startServer({
    store: new Store(":memory:"),
    port: 0,
    host: "127.0.0.1",
    adminPassword: "correct horse battery staple",
  });
  try {
    const health = await fetch(`${guarded.url}/api/health`);
    assert.equal(health.status, 200);

    const noKey = await fetch(`${guarded.url}/api/stats`);
    assert.equal(noKey.status, 401);

    const wrong = await fetch(`${guarded.url}/api/stats`, {
      headers: { authorization: "Bearer wrong" },
    });
    assert.equal(wrong.status, 401);

    const bearer = await fetch(`${guarded.url}/api/stats`, {
      headers: { authorization: "Bearer correct horse battery staple" },
    });
    assert.equal(bearer.status, 200);

    const headerKey = await fetch(`${guarded.url}/api/stats`, {
      headers: { "x-aegis-key": "correct horse battery staple" },
    });
    assert.equal(headerKey.status, 200);
  } finally {
    await new Promise((resolve) => guarded.server.close(resolve));
    guarded.store.close();
  }
});

test("static dashboard serving, SPA fallback and traversal guard", async () => {
  const publicDir = await mkdtemp(join(process.cwd(), ".tmp-aegis-public-"));
  await writeFile(join(publicDir, "index.html"), "<h1>Aegis</h1>");
  await writeFile(join(publicDir, "app.js"), "console.log('aegis');");
  const started = await startServer({
    store: new Store(":memory:"),
    port: 0,
    host: "127.0.0.1",
    publicDir,
  });
  try {
    const index = await fetch(`${started.url}/`);
    assert.equal(index.status, 200);
    assert.match(await index.text(), /Aegis/);
    assert.equal(index.headers.get("x-content-type-options"), "nosniff");
    assert.equal(index.headers.get("x-frame-options"), "DENY");

    const asset = await fetch(`${started.url}/app.js`);
    assert.equal(asset.status, 200);
    assert.match(asset.headers.get("content-type"), /javascript/);

    const spa = await fetch(`${started.url}/approvals`);
    assert.equal(spa.status, 200);
    assert.match(await spa.text(), /Aegis/);

    const missingAsset = await fetch(`${started.url}/missing.css`);
    assert.equal(missingAsset.status, 404);

    // Raw request so the client does not normalise the traversal away.
    const traversal = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: started.port,
          path: "/%2e%2e/%2e%2e/etc/passwd",
          method: "GET",
        },
        (res) => {
          let data = "";
          res.on("data", (chunk) => (data += chunk));
          res.on("end", () => resolve({ status: res.statusCode, data }));
        },
      );
      req.on("error", reject);
      req.end();
    });
    assert.notEqual(traversal.status, 200);
    assert.ok(!traversal.data.includes("root:"));
  } finally {
    await new Promise((resolve) => started.server.close(resolve));
    started.store.close();
    await rm(publicDir, { recursive: true, force: true });
  }
});

test("store persists servers, pins, policies and audit across instances", async () => {
  const dir = await mkdtemp(join(process.cwd(), ".tmp-aegis-store-"));
  const path = join(dir, "aegis.db");
  const first = new Store(path);
  first.upsertServer({ id: "files", name: "files", transport: "stdio", command: "npx" });
  first.setPin("files", "abc123", SAFE_TOOLS);
  first.addPolicy({ id: "p1", effect: "ask", tool: "delete_*" });
  const event = first.addAudit({ type: "test", detail: "hello" });
  assert.equal(event.prevHash, "GENESIS");
  first.recordScan({
    id: "s1",
    ts: Date.now(),
    source: "test",
    servers: 1,
    tools: 2,
    findings: 0,
    maxScore: 10,
  });
  first.close();

  const second = new Store(path);
  assert.equal(second.getServer("files")?.name, "files");
  assert.equal(second.getPin("files")?.fingerprint, "abc123");
  assert.equal(second.listPolicies().length, 1);
  assert.equal(second.listAudit().length, 1);
  assert.equal(second.listScans().length, 1);
  assert.deepEqual(second.stats(), {
    servers: 1,
    policies: 1,
    approvalsPending: 0,
    auditEvents: 1,
    scans: 1,
  });
  // Chain continues from the persisted hash after reopening.
  const next = second.addAudit({ type: "test", detail: "again" });
  assert.equal(next.prevHash, event.hash);
  second.close();
  await rm(dir, { recursive: true, force: true });
});

test("createServer returns a non-listening server with demo option", async () => {
  const demoStore = new Store(":memory:");
  const srv = createServer({ store: demoStore, demo: true });
  assert.equal(srv.listening, false);
  assert.equal(demoStore.stats().servers, 4);
  assert.ok(demoStore.stats().approvalsPending >= 3);
  demoStore.close();
});

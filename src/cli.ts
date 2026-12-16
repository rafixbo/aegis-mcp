#!/usr/bin/env node
import { readFileSync, existsSync } from "node:fs";
import { createInterface } from "node:readline";
import { resolve } from "node:path";
import { fingerprintTools, diffTools, scoreTools, sarifReport, redactValue } from "./core/index.js";
import { parseMcpConfig, discoverConfigPaths } from "./scanner/index.js";
import { inspectServer, PolicyProxy } from "./mcp/index.js";
import { Store } from "./store/index.js";
import { startServer } from "./server/index.js";
import type { PolicyRule, ToolDef } from "./types.js";

const VERSION = "1.0.0";

function help(): void {
  console.log(`Aegis MCP ${VERSION} - local security gateway, auditor, and approval firewall for MCP servers

Usage:
  aegis serve [--port 4319] [--host 127.0.0.1] [--data ./aegis.db] [--demo]
  aegis demo [--port 4319]                 Start dashboard with seeded demo data
  aegis scan <config.json> [--inspect]     Parse an MCP config, risk-score servers/tools
  aegis discover                           List candidate MCP config paths on this machine
  aegis inspect <config.json> <server>     Connect to a stdio server and list its tools
  aegis pin <config.json> <server> [--data ./aegis.db]
  aegis check <config.json> <server> [--data ./aegis.db]   Detect rug pulls vs the pin
  aegis proxy <config.json> <server> [--policy policy.json] [--data ./aegis.db]
                                           Run the approval firewall proxy on stdio
  aegis report <config.json> [--format json|sarif] [--inspect]
  aegis doctor                             Check runtime, data dir, and config discovery
  aegis version

Environment:
  AEGIS_PORT, AEGIS_HOST, AEGIS_DATA, AEGIS_ADMIN_PASSWORD, AEGIS_DEMO=1
`);
}

function arg(name: string, fallback?: string): string | undefined {
  const i = process.argv.indexOf(name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}
function flag(name: string): boolean {
  return process.argv.includes(name);
}
function loadServers(file: string) {
  return parseMcpConfig(readFileSync(resolve(file), "utf8"), file);
}
function pickServer(file: string, name?: string) {
  const servers = loadServers(file);
  const server = name ? servers.find((s) => s.name === name || s.id === name) : servers[0];
  if (!server) throw new Error(`Server not found. Available: ${servers.map((s) => s.name).join(", ") || "none"}`);
  return server;
}
async function toolsFor(file: string, name?: string): Promise<{ server: ReturnType<typeof pickServer>; tools: ToolDef[] }> {
  const server = pickServer(file, name);
  const info = await inspectServer(server);
  return { server, tools: info.tools };
}

async function main(): Promise<void> {
  const cmd = process.argv[2] ?? "help";
  const positional = process.argv.slice(3).filter((a) => !a.startsWith("--"));

  if (cmd === "version" || cmd === "--version" || cmd === "-v") return console.log(VERSION);
  if (cmd === "help" || cmd === "--help" || cmd === "-h") return help();

  if (cmd === "discover") {
    for (const p of discoverConfigPaths()) console.log(`${existsSync(p) ? "found " : "absent"}  ${p}`);
    return;
  }

  if (cmd === "doctor") {
    console.log(`node ${process.version}`);
    console.log(`platform ${process.platform}/${process.arch}`);
    const paths = discoverConfigPaths();
    console.log(`candidate MCP configs: ${paths.length}, present: ${paths.filter((p) => existsSync(p)).length}`);
    const store = new Store(":memory:");
    console.log(`sqlite store: ok (${JSON.stringify(store.stats())})`);
    store.close();
    return;
  }

  if (cmd === "serve" || cmd === "demo") {
    const port = Number(arg("--port", process.env.AEGIS_PORT ?? "4319"));
    const host = arg("--host", process.env.AEGIS_HOST ?? "127.0.0.1");
    const dataPath = arg("--data", process.env.AEGIS_DATA ?? "./aegis.db");
    const demo = cmd === "demo" || flag("--demo") || process.env.AEGIS_DEMO === "1";
    const { url } = await startServer({ port, host, dataPath, demo, adminPassword: process.env.AEGIS_ADMIN_PASSWORD });
    console.log(`Aegis MCP dashboard: ${url}`);
    console.log(demo ? "Demo data seeded. Press Ctrl+C to stop." : "Press Ctrl+C to stop.");
    return;
  }

  if (cmd === "scan" || cmd === "report") {
    const file = positional[0];
    if (!file) throw new Error(`Usage: aegis ${cmd} <config.json>`);
    const servers = loadServers(file);
    const results = [];
    for (const server of servers) {
      let tools: ToolDef[] = [];
      let inspectError: string | undefined;
      if (flag("--inspect") && server.transport === "stdio") {
        try {
          tools = (await inspectServer(server)).tools;
        } catch (err) {
          inspectError = err instanceof Error ? err.message : String(err);
        }
      }
      const risks = scoreTools(tools, server.name);
      results.push({
        server: redactValue({ ...server, env: server.env ? Object.fromEntries(Object.keys(server.env).map((k) => [k, "***"])) : undefined }),
        tools: tools.length,
        fingerprint: tools.length ? fingerprintTools(tools) : null,
        maxRisk: risks.reduce((m, r) => Math.max(m, r.score), 0),
        risks,
        inspectError,
      });
    }
    if (cmd === "report" && arg("--format", "json") === "sarif") {
      const findings = results.flatMap((r) => r.risks.flatMap((x) => x.findings));
      console.log(JSON.stringify(sarifReport(findings, results.flatMap((r) => r.risks)), null, 2));
    } else {
      console.log(JSON.stringify({ servers: results }, null, 2));
    }
    const worst = Math.max(0, ...results.map((r) => r.maxRisk));
    if (worst >= 90) process.exitCode = 2;
    return;
  }

  if (cmd === "inspect") {
    const { server, tools } = await toolsFor(positional[0], positional[1]);
    console.log(JSON.stringify({ server: server.name, fingerprint: fingerprintTools(tools), risks: scoreTools(tools, server.name), tools }, null, 2));
    return;
  }

  if (cmd === "pin" || cmd === "check") {
    const { server, tools } = await toolsFor(positional[0], positional[1]);
    const store = new Store(arg("--data", process.env.AEGIS_DATA ?? "./aegis.db")!);
    try {
      store.upsertServer(server);
      if (cmd === "pin") {
        const fp = fingerprintTools(tools);
        store.setPin(server.id, fp, tools);
        store.addAudit({ type: "pin.created", server: server.name, detail: `Pinned ${tools.length} tools at ${fp.slice(0, 12)}` });
        console.log(`Pinned ${server.name}: ${tools.length} tools, fingerprint ${fp}`);
      } else {
        const pin = store.getPin(server.id);
        if (!pin) throw new Error(`No pin for ${server.name}. Run: aegis pin <config> ${server.name}`);
        const fp = fingerprintTools(tools);
        const diff = diffTools(pin.tools, tools);
        const changed = fp !== pin.fingerprint;
        store.addAudit({ type: changed ? "pin.rugpull" : "pin.ok", server: server.name, detail: changed ? `Tool list changed: +${diff.added.length} -${diff.removed.length} ~${diff.changed.length}` : "Tool list matches pin" });
        console.log(JSON.stringify({ server: server.name, match: !changed, pinned: pin.fingerprint, current: fp, diff }, null, 2));
        if (changed) process.exitCode = 2;
      }
    } finally {
      store.close();
    }
    return;
  }

  if (cmd === "proxy") {
    const server = pickServer(positional[0], positional[1]);
    let rules: PolicyRule[] = [];
    const policyFile = arg("--policy");
    if (policyFile) {
      const parsed = JSON.parse(readFileSync(resolve(policyFile), "utf8")) as PolicyRule[] | { rules: PolicyRule[] };
      rules = Array.isArray(parsed) ? parsed : parsed.rules;
    }
    const store = new Store(arg("--data", process.env.AEGIS_DATA ?? "./aegis.db")!);
    store.upsertServer(server);
    for (const r of rules) store.addPolicy(r);
    const proxy = new PolicyProxy({
      config: server,
      rules: store.listPolicies(),
      onApproval: async (a) => {
        const approval = {
          id: `ap_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`,
          ts: Date.now(), server: a.server, tool: a.tool, args: a.args, riskScore: a.riskScore, state: "pending" as const,
        };
        store.createApproval(approval);
        if (!process.stderr.isTTY) return false;
        const rl = createInterface({ input: process.stdin, output: process.stderr });
        const answer = await new Promise<string>((res) => rl.question(`[aegis] Approve ${a.tool} on ${a.server} (risk ${a.riskScore})? [y/N] `, res));
        rl.close();
        const ok = /^y(es)?$/i.test(answer.trim());
        store.decideApproval(approval.id, ok ? "approved" : "denied", "cli");
        return ok;
      },
      onAudit: (e) => { store.addAudit(e); },
    });
    const rl = createInterface({ input: process.stdin });
    for await (const line of rl) {
      if (!line.trim()) continue;
      const out = await proxy.handleMessage(line);
      if (out) process.stdout.write(out + "\n");
    }
    await proxy.close();
    store.close();
    return;
  }

  help();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(`aegis: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});

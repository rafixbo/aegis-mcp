/**
 * Aegis MCP — HTTP server and JSON API.
 *
 * Zero-dependency node:http server exposing the full Aegis API (servers,
 * scans, tool risk scoring, pins / rug-pull checks, policies, approvals,
 * hash-chained audit, reports, demo seed, SSE events) plus the static
 * dashboard from public/.
 *
 * Security posture:
 *  - Optional admin password: when set, every /api/* route except
 *    /api/health requires `Authorization: Bearer <password>` or an
 *    `x-aegis-key` header, compared in constant time. When unset the API
 *    is open — intended for local-only use on 127.0.0.1.
 *  - JSON bodies are capped at 1 MB; errors are always JSON.
 *  - Static files are confined to publicDir (traversal guard) and every
 *    response carries hardened security headers.
 *  - Secrets are redacted by the store before persistence and by core
 *    redaction before anything derived from user input is echoed back.
 */

import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import {
  createServer as createHttpServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { extname, join, normalize, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import {
  auditToCsv,
  diffTools,
  evaluatePolicy,
  fingerprintTools,
  redactText,
  redactValue,
  riskLevel,
  sarifReport,
  scanDescription,
  scoreTool,
  scoreTools,
  verifyAuditChain,
} from "../core/index.js";
import { parseMcpConfig, slugify } from "../scanner/index.js";
import { Store, type AuditInput } from "../store/index.js";
import type {
  Approval,
  AuditEvent,
  Effect,
  McpServerConfig,
  PolicyRule,
  RiskFinding,
  ScanRecord,
  ToolDef,
  ToolRisk,
} from "../types.js";
import { seedDemo } from "./demo.js";

export { seedDemo } from "./demo.js";
export type { DemoSeedResult } from "./demo.js";

export const VERSION = "1.0.0";
export const DEFAULT_PORT = 8787;
export const DEFAULT_HOST = "127.0.0.1";
const MAX_BODY_BYTES = 1024 * 1024; // 1 MB
const SSE_HEARTBEAT_MS = 15_000;

export interface ServerOptions {
  store?: Store;
  /** SQLite path used when no store is supplied. Default ":memory:". */
  dataPath?: string;
  /** When set, /api/* (except health) requires this password. */
  adminPassword?: string;
  /** Seed the demo dataset on creation. */
  demo?: boolean;
  /** Directory with the dashboard assets. Default: ../../public. */
  publicDir?: string;
}

export interface StartOptions extends ServerOptions {
  port?: number;
  host?: string;
}

export interface StartedServer {
  server: Server;
  port: number;
  url: string;
  store: Store;
}

const CONTENT_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".ico": "image/x-icon",
  ".webp": "image/webp",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".map": "application/json; charset=utf-8",
};

function securityHeaders(res: ServerResponse): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; script-src 'self' 'unsafe-inline'; " +
      "style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
      "connect-src 'self'; font-src 'self' data:; object-src 'none'; " +
      "base-uri 'self'; frame-ancestors 'none'",
  );
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    "Cache-Control": "no-store",
  });
  res.end(payload);
}

function sendError(res: ServerResponse, status: number, message: string): void {
  sendJson(res, status, { ok: false, error: message });
}

class HttpError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buffer = chunk as Buffer;
    total += buffer.length;
    if (total > MAX_BODY_BYTES) {
      throw new HttpError(413, "Request body exceeds the 1 MB limit.");
    }
    chunks.push(buffer);
  }
  if (total === 0) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new HttpError(400, "Request body is not valid JSON.");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new HttpError(400, "Request body must be a JSON object.");
  }
  return parsed as Record<string, unknown>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function asTools(value: unknown): ToolDef[] {
  if (!Array.isArray(value)) return [];
  const tools: ToolDef[] = [];
  for (const entry of value) {
    if (isRecord(entry) && typeof entry.name === "string" && entry.name.length > 0) {
      const tool: ToolDef = { name: entry.name };
      if (typeof entry.description === "string") tool.description = entry.description;
      if (isRecord(entry.inputSchema)) tool.inputSchema = entry.inputSchema;
      if (isRecord(entry.annotations)) tool.annotations = entry.annotations;
      tools.push(tool);
    }
  }
  return tools;
}

function asStringRecord(value: unknown): Record<string, string> | undefined {
  if (!isRecord(value)) return undefined;
  const out: Record<string, string> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (typeof entry === "string") out[key] = entry;
    else if (typeof entry === "number" || typeof entry === "boolean") {
      out[key] = String(entry);
    }
  }
  return out;
}

function normaliseServerInput(body: Record<string, unknown>): McpServerConfig {
  const raw = isRecord(body.server) ? body.server : body;
  const name =
    typeof raw.name === "string" && raw.name.trim()
      ? raw.name.trim()
      : typeof raw.id === "string"
        ? raw.id
        : "";
  if (!name) throw new HttpError(400, "A server name (or id) is required.");
  const id =
    typeof raw.id === "string" && raw.id.trim() ? raw.id.trim() : slugify(name);
  const command = typeof raw.command === "string" ? raw.command : undefined;
  const url = typeof raw.url === "string" ? raw.url : undefined;
  const transportRaw = typeof raw.transport === "string" ? raw.transport : undefined;
  const transport =
    transportRaw === "stdio" || transportRaw === "http" || transportRaw === "sse"
      ? transportRaw
      : command
        ? "stdio"
        : url
          ? "http"
          : "unknown";
  const server: McpServerConfig = { id, name, transport };
  if (command) server.command = command;
  if (Array.isArray(raw.args)) {
    server.args = raw.args.filter(
      (arg): arg is string => typeof arg === "string",
    );
  }
  const env = asStringRecord(raw.env);
  if (env && Object.keys(env).length > 0) server.env = env;
  if (url) server.url = url;
  if (typeof raw.source === "string") server.source = raw.source;
  server.enabled = typeof raw.enabled === "boolean" ? raw.enabled : true;
  return server;
}

function normalisePolicyInput(body: Record<string, unknown>): PolicyRule {
  const raw = isRecord(body.policy) ? body.policy : isRecord(body.rule) ? body.rule : body;
  const effect = raw.effect;
  if (effect !== "allow" && effect !== "deny" && effect !== "ask") {
    throw new HttpError(400, "Policy effect must be one of: allow, deny, ask.");
  }
  const rule: PolicyRule = {
    id:
      typeof raw.id === "string" && raw.id.trim()
        ? raw.id.trim()
        : `pol-${randomUUID().slice(0, 8)}`,
    effect: effect as Effect,
  };
  for (const field of ["server", "tool", "pathPattern", "domain", "argPattern", "reason"] as const) {
    if (typeof raw[field] === "string" && (raw[field] as string).length > 0) {
      rule[field] = raw[field] as string;
    }
  }
  rule.enabled = typeof raw.enabled === "boolean" ? raw.enabled : true;
  return rule;
}

/** Constant-time password check (hash both sides to hide length). */
function passwordMatches(candidate: string | undefined, expected: string): boolean {
  if (!candidate) return false;
  const a = createHash("sha256").update(candidate).digest();
  const b = createHash("sha256").update(expected).digest();
  return timingSafeEqual(a, b);
}

function requestPassword(req: IncomingMessage): string | undefined {
  const auth = req.headers.authorization;
  if (auth && auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  const key = req.headers["x-aegis-key"];
  if (typeof key === "string") return key;
  return undefined;
}

export function createServer(opts: ServerOptions = {}): Server {
  const store = opts.store ?? new Store(opts.dataPath ?? ":memory:");
  const adminPassword = opts.adminPassword;
  const publicDir = resolve(
    opts.publicDir ?? fileURLToPath(new URL("../../public", import.meta.url)),
  );
  const startedAt = Date.now();
  const sseClients = new Set<ServerResponse>();

  function broadcast(event: string, data: unknown): void {
    const frame = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const client of sseClients) {
      try {
        client.write(frame);
      } catch {
        sseClients.delete(client);
      }
    }
  }

  /** Append to the audit chain and push the event to SSE subscribers. */
  function audit(input: AuditInput): AuditEvent {
    const event = store.addAudit(input);
    broadcast("audit", event);
    return event;
  }

  if (opts.demo) {
    seedDemo(store, audit);
  }

  // ------------------------------------------------------------- handlers

  function overview(): Record<string, unknown> {
    const stats = store.stats();
    const scans = store.listScans(50);
    const maxScore = scans.reduce((max, scan) => Math.max(max, scan.maxScore), 0);
    const findings = scans.reduce((sum, scan) => sum + scan.findings, 0);
    return {
      ok: true,
      version: VERSION,
      stats,
      servers: store.listServers(),
      policies: store.listPolicies(),
      pendingApprovals: store.listApprovals("pending"),
      recentAudit: store.listAudit(10).reverse(),
      recentScans: scans.slice(0, 10),
      riskSummary: {
        maxScore,
        level: riskLevel(maxScore),
        findings,
        scans: stats.scans,
        approvalsPending: stats.approvalsPending,
      },
    };
  }

  function handleScan(body: Record<string, unknown>): Record<string, unknown> {
    const source = typeof body.source === "string" ? body.source : "api";
    let configText: string;
    if (typeof body.configText === "string") configText = body.configText;
    else if (typeof body.config === "string") configText = body.config;
    else if (isRecord(body.config)) configText = JSON.stringify(body.config);
    else if (isRecord(body.configText)) configText = JSON.stringify(body.configText);
    else throw new HttpError(400, "Provide configText (MCP config JSON) to scan.");

    let servers: McpServerConfig[];
    try {
      servers = parseMcpConfig(configText, source);
    } catch (error) {
      throw new HttpError(
        400,
        `Could not parse MCP config: ${error instanceof Error ? error.message : String(error)}`,
      );
    }

    const tools = asTools(body.tools);
    const serverName =
      typeof body.server === "string"
        ? body.server
        : servers.length === 1
          ? servers[0].name
          : undefined;
    const risks: ToolRisk[] = tools.length > 0 ? scoreTools(tools, serverName) : [];
    const findings: RiskFinding[] = [];
    for (const tool of tools) {
      if (tool.description) {
        findings.push(...scanDescription(tool.description, tool.name, serverName));
      }
    }
    // Flag credential-looking env values in the pasted config itself.
    for (const server of servers) {
      for (const [key, value] of Object.entries(server.env ?? {})) {
        if (value && redactText(value) !== value) {
          findings.push({
            id: `env-secret-${server.id}-${key.toLowerCase()}`,
            severity: "high",
            category: "credentials",
            title: `Secret-looking env value in ${server.name}`,
            detail: `Env var ${key} on server ${server.name} looks like a credential. ` +
              "It was redacted in this response; move it to a secret store.",
            server: server.name,
          });
        }
      }
    }

    const maxScore = risks.reduce((max, risk) => Math.max(max, risk.score), 0);
    const scan: ScanRecord = {
      id: randomUUID(),
      ts: Date.now(),
      source,
      servers: servers.length,
      tools: tools.length,
      findings: findings.length,
      maxScore,
    };
    store.recordScan(scan);
    audit({
      type: "scan.completed",
      decision: maxScore >= 70 ? "ask" : "allow",
      detail:
        `Scanned ${source}: ${servers.length} server(s), ${tools.length} tool(s), ` +
        `${findings.length} finding(s), max risk ${maxScore}.`,
    });

    return {
      ok: true,
      scan,
      // Never echo raw env secrets back to the caller.
      servers: redactValue(servers),
      findings,
      risks,
      maxScore,
    };
  }

  function handlePinCheck(
    serverId: string,
    body: Record<string, unknown>,
  ): Record<string, unknown> {
    const pin = store.getPin(serverId);
    if (!pin) {
      throw new HttpError(404, `No pin stored for server "${serverId}".`);
    }
    const tools = asTools(body.tools);
    if (tools.length === 0 && !Array.isArray(body.tools)) {
      throw new HttpError(400, "Provide the current tools array to check.");
    }
    const fingerprint = fingerprintTools(tools);
    const match = fingerprint === pin.fingerprint;
    const diff = diffTools(pin.tools, tools);
    const findings: RiskFinding[] = [];
    if (!match) {
      const parts: string[] = [];
      if (diff.added.length > 0) parts.push(`added: ${diff.added.join(", ")}`);
      if (diff.removed.length > 0) parts.push(`removed: ${diff.removed.join(", ")}`);
      if (diff.changed.length > 0) {
        parts.push(
          `changed: ${diff.changed.map((c) => `${c.name} (${c.fields.join(", ")})`).join(", ")}`,
        );
      }
      findings.push({
        id: `rug-pull-${serverId}`,
        severity: diff.added.length > 0 || diff.changed.length > 0 ? "critical" : "high",
        category: "rug-pull",
        title: `Tool definitions changed for ${serverId} since pinning`,
        detail:
          `Fingerprint mismatch for ${serverId} (${parts.join("; ") || "definition drift"}). ` +
          "This is the rug-pull pattern: review the diff before trusting this server again.",
        server: serverId,
      });
      // Scan the new/changed descriptions for poisoning on top of the drift.
      const suspicious = new Set([...diff.added, ...diff.changed.map((c) => c.name)]);
      for (const tool of tools) {
        if (suspicious.has(tool.name) && tool.description) {
          findings.push(...scanDescription(tool.description, tool.name, serverId));
        }
      }
    }
    audit({
      type: "pin.check",
      server: serverId,
      decision: match ? "allow" : "deny",
      detail: match
        ? `Pin check for ${serverId} matched the pinned fingerprint.`
        : `Pin check for ${serverId} MISMATCH: added [${diff.added.join(", ")}], ` +
          `removed [${diff.removed.join(", ")}], changed [${diff.changed.map((c) => c.name).join(", ")}].`,
    });
    return {
      ok: true,
      serverId,
      match,
      fingerprint,
      pinnedFingerprint: pin.fingerprint,
      pinnedAt: pin.ts,
      diff,
      findings,
    };
  }

  function reportFindings(): { findings: RiskFinding[]; risks: ToolRisk[] } {
    const findings: RiskFinding[] = [];
    const risks: ToolRisk[] = [];
    for (const server of store.listServers()) {
      const pin = store.getPin(server.id);
      if (!pin) continue;
      const serverRisks = scoreTools(pin.tools, server.name);
      risks.push(...serverRisks);
      for (const tool of pin.tools) {
        if (tool.description) {
          findings.push(...scanDescription(tool.description, tool.name, server.name));
        }
      }
      for (const risk of serverRisks) findings.push(...risk.findings);
    }
    return { findings, risks };
  }

  async function handleApi(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
  ): Promise<void> {
    const method = req.method ?? "GET";
    const path = url.pathname;
    const segments = path.split("/").filter(Boolean); // ["api", ...]

    if (path === "/api/health" && method === "GET") {
      sendJson(res, 200, {
        ok: true,
        name: "aegis-mcp",
        version: VERSION,
        uptime: Math.floor((Date.now() - startedAt) / 1000),
        authRequired: Boolean(adminPassword),
      });
      return;
    }

    if (adminPassword && !passwordMatches(requestPassword(req), adminPassword)) {
      sendError(res, 401, "Unauthorized: provide the admin password as a Bearer token or x-aegis-key header.");
      return;
    }

    const body =
      method === "POST" || method === "PUT" || method === "PATCH"
        ? await readJsonBody(req)
        : {};

    // ---- meta
    if (path === "/api/stats" && method === "GET") {
      sendJson(res, 200, { ok: true, stats: store.stats() });
      return;
    }
    if (path === "/api/overview" && method === "GET") {
      sendJson(res, 200, overview());
      return;
    }

    // ---- servers
    if (path === "/api/servers" && method === "GET") {
      sendJson(res, 200, { ok: true, servers: store.listServers() });
      return;
    }
    if (path === "/api/servers" && method === "POST") {
      const server = normaliseServerInput(body);
      store.upsertServer(server);
      audit({
        type: "server.upsert",
        server: server.id,
        decision: "allow",
        detail: `Registered MCP server ${server.name} (${server.transport}).`,
      });
      sendJson(res, 201, { ok: true, server: store.getServer(server.id) });
      return;
    }
    if (segments.length === 3 && segments[1] === "servers" && method === "DELETE") {
      const id = decodeURIComponent(segments[2]);
      if (!store.deleteServer(id)) {
        sendError(res, 404, `Server "${id}" not found.`);
        return;
      }
      audit({
        type: "server.delete",
        server: id,
        decision: "allow",
        detail: `Removed MCP server ${id} and its pin.`,
      });
      sendJson(res, 200, { ok: true, deleted: id });
      return;
    }
    if (segments.length === 3 && segments[1] === "servers" && method === "GET") {
      const id = decodeURIComponent(segments[2]);
      const server = store.getServer(id);
      if (!server) {
        sendError(res, 404, `Server "${id}" not found.`);
        return;
      }
      sendJson(res, 200, { ok: true, server, pin: store.getPin(id) });
      return;
    }

    // ---- scan + scoring
    if (path === "/api/scan" && method === "POST") {
      sendJson(res, 200, handleScan(body));
      return;
    }
    if (path === "/api/tools/score" && method === "POST") {
      const tools = asTools(body.tools);
      if (tools.length === 0) {
        throw new HttpError(400, "Provide a non-empty tools array to score.");
      }
      const serverName = typeof body.server === "string" ? body.server : undefined;
      const risks = scoreTools(tools, serverName);
      sendJson(res, 200, {
        ok: true,
        risks,
        fingerprint: fingerprintTools(tools),
        maxScore: risks.reduce((max, risk) => Math.max(max, risk.score), 0),
      });
      return;
    }

    // ---- pins
    if (path === "/api/pins" && method === "POST") {
      const serverId =
        typeof body.serverId === "string"
          ? body.serverId
          : typeof body.server === "string"
            ? body.server
            : "";
      if (!serverId) throw new HttpError(400, "serverId is required.");
      const tools = asTools(body.tools);
      if (tools.length === 0) {
        throw new HttpError(400, "Provide a non-empty tools array to pin.");
      }
      const fingerprint = fingerprintTools(tools);
      store.setPin(serverId, fingerprint, tools);
      audit({
        type: "pin.created",
        server: serverId,
        decision: "allow",
        detail: `Pinned ${tools.length} tool definition(s) for ${serverId}.`,
      });
      sendJson(res, 201, {
        ok: true,
        serverId,
        fingerprint,
        tools: tools.length,
      });
      return;
    }
    if (segments.length === 3 && segments[1] === "pins" && method === "GET") {
      const serverId = decodeURIComponent(segments[2]);
      const pin = store.getPin(serverId);
      if (!pin) {
        sendError(res, 404, `No pin stored for server "${serverId}".`);
        return;
      }
      sendJson(res, 200, { ok: true, serverId, ...pin });
      return;
    }
    if (
      segments.length === 4 &&
      segments[1] === "pins" &&
      segments[3] === "check" &&
      method === "POST"
    ) {
      sendJson(res, 200, handlePinCheck(decodeURIComponent(segments[2]), body));
      return;
    }

    // ---- policies
    if (path === "/api/policies" && method === "GET") {
      sendJson(res, 200, { ok: true, policies: store.listPolicies() });
      return;
    }
    if (path === "/api/policies" && method === "POST") {
      const rule = normalisePolicyInput(body);
      store.addPolicy(rule);
      audit({
        type: "policy.upsert",
        decision: rule.effect,
        detail: `Policy ${rule.id} saved: ${rule.effect} ${rule.server ?? "*"} / ${rule.tool ?? "*"}.`,
      });
      sendJson(res, 201, { ok: true, policy: rule });
      return;
    }
    if (segments.length === 3 && segments[1] === "policies" && method === "DELETE") {
      const id = decodeURIComponent(segments[2]);
      if (!store.deletePolicy(id)) {
        sendError(res, 404, `Policy "${id}" not found.`);
        return;
      }
      audit({
        type: "policy.delete",
        decision: "allow",
        detail: `Policy ${id} deleted.`,
      });
      sendJson(res, 200, { ok: true, deleted: id });
      return;
    }
    if (path === "/api/policy/evaluate" && method === "POST") {
      const server = typeof body.server === "string" ? body.server : "";
      const tool = typeof body.tool === "string" ? body.tool : "";
      if (!server || !tool) {
        throw new HttpError(400, "server and tool are required.");
      }
      const riskScore =
        typeof body.riskScore === "number"
          ? body.riskScore
          : scoreTool({ name: tool }, server).score;
      const decision = evaluatePolicy(store.listPolicies(), {
        server,
        tool,
        args: body.args,
        riskScore,
      });
      audit({
        type: "policy.evaluate",
        server,
        tool,
        decision: decision.effect,
        detail: `Policy ${decision.effect} for ${server}/${tool} (risk ${riskScore}): ${decision.reason}`,
      });
      sendJson(res, 200, { ok: true, ...decision, riskScore });
      return;
    }

    // ---- approvals
    if (path === "/api/approvals" && method === "GET") {
      const state = url.searchParams.get("state") ?? undefined;
      sendJson(res, 200, { ok: true, approvals: store.listApprovals(state) });
      return;
    }
    if (path === "/api/approvals" && method === "POST") {
      const server = typeof body.server === "string" ? body.server : "";
      const tool = typeof body.tool === "string" ? body.tool : "";
      if (!server || !tool) {
        throw new HttpError(400, "server and tool are required.");
      }
      const approval: Approval = {
        id:
          typeof body.id === "string" && body.id.trim()
            ? body.id.trim()
            : randomUUID(),
        ts: Date.now(),
        server,
        tool,
        args: body.args ?? {},
        riskScore:
          typeof body.riskScore === "number"
            ? body.riskScore
            : scoreTool({ name: tool }, server).score,
        state: "pending",
      };
      store.createApproval(approval);
      audit({
        type: "approval.created",
        server,
        tool,
        decision: "ask",
        detail: `Approval requested for ${server}/${tool} (risk ${approval.riskScore}).`,
      });
      broadcast("approval", store.getApproval(approval.id));
      sendJson(res, 201, { ok: true, approval: store.getApproval(approval.id) });
      return;
    }
    if (
      segments.length === 4 &&
      segments[1] === "approvals" &&
      segments[3] === "decide" &&
      method === "POST"
    ) {
      const id = decodeURIComponent(segments[2]);
      const state = body.state;
      if (state !== "approved" && state !== "denied") {
        throw new HttpError(400, 'state must be "approved" or "denied".');
      }
      const by = typeof body.by === "string" ? body.by : "admin";
      const existing = store.getApproval(id);
      if (!existing) {
        sendError(res, 404, `Approval "${id}" not found.`);
        return;
      }
      if (!store.decideApproval(id, state, by)) {
        sendError(res, 409, `Approval "${id}" was already decided (${existing.state}).`);
        return;
      }
      audit({
        type: "approval.decided",
        server: existing.server,
        tool: existing.tool,
        decision: state === "approved" ? "allow" : "deny",
        detail: `Approval ${id} ${state} by ${by} for ${existing.server}/${existing.tool}.`,
      });
      const decided = store.getApproval(id);
      broadcast("approval", decided);
      sendJson(res, 200, { ok: true, approval: decided });
      return;
    }

    // ---- audit
    if (path === "/api/audit" && method === "GET") {
      const limitParam = Number(url.searchParams.get("limit") ?? "100");
      const limit = Number.isFinite(limitParam)
        ? Math.min(1000, Math.max(1, Math.floor(limitParam)))
        : 100;
      sendJson(res, 200, { ok: true, events: store.listAudit(limit) });
      return;
    }
    if (path === "/api/audit/verify" && method === "GET") {
      const events = store.listAudit();
      sendJson(res, 200, {
        ok: true,
        valid: verifyAuditChain(events),
        events: events.length,
      });
      return;
    }

    // ---- report
    if (path === "/api/report" && method === "GET") {
      const format = (url.searchParams.get("format") ?? "json").toLowerCase();
      if (format === "csv") {
        const csv = auditToCsv(store.listAudit());
        res.writeHead(200, {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": 'attachment; filename="aegis-audit.csv"',
          "Cache-Control": "no-store",
        });
        res.end(csv);
        return;
      }
      if (format === "sarif") {
        const { findings, risks } = reportFindings();
        const sarif = sarifReport(findings, risks);
        res.writeHead(200, {
          "Content-Type": "application/json; charset=utf-8",
          "Content-Disposition": 'attachment; filename="aegis-report.sarif"',
          "Cache-Control": "no-store",
        });
        res.end(JSON.stringify(sarif, null, 2));
        return;
      }
      if (format === "json") {
        const { findings, risks } = reportFindings();
        sendJson(res, 200, {
          ok: true,
          name: "aegis-mcp",
          version: VERSION,
          generatedAt: new Date().toISOString(),
          stats: store.stats(),
          servers: store.listServers(),
          policies: store.listPolicies(),
          approvals: store.listApprovals(),
          scans: store.listScans(100),
          findings,
          risks,
          audit: store.listAudit(500),
          auditValid: verifyAuditChain(store.listAudit()),
        });
        return;
      }
      throw new HttpError(400, "format must be one of: json, sarif, csv.");
    }

    // ---- demo + events
    if (path === "/api/demo/seed" && method === "POST") {
      const seeded = seedDemo(store, audit);
      sendJson(res, 200, { ok: true, seeded, stats: store.stats() });
      return;
    }
    if (path === "/api/events" && method === "GET") {
      res.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-store",
        Connection: "keep-alive",
        "X-Accel-Buffering": "no",
      });
      res.write(
        `event: hello\ndata: ${JSON.stringify({ ok: true, version: VERSION, stats: store.stats() })}\n\n`,
      );
      sseClients.add(res);
      const heartbeat = setInterval(() => {
        try {
          res.write(`event: heartbeat\ndata: ${JSON.stringify({ ts: Date.now() })}\n\n`);
        } catch {
          clearInterval(heartbeat);
        }
      }, SSE_HEARTBEAT_MS);
      heartbeat.unref?.();
      req.on("close", () => {
        clearInterval(heartbeat);
        sseClients.delete(res);
      });
      return;
    }

    sendError(res, 404, `No such API route: ${method} ${path}`);
  }

  // --------------------------------------------------------------- static

  async function serveStatic(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
  ): Promise<void> {
    if (req.method !== "GET" && req.method !== "HEAD") {
      sendError(res, 405, "Method not allowed.");
      return;
    }
    // Reject encoded dot-segments on the raw path: the URL parser would
    // otherwise normalise /%2e%2e/etc/passwd into /etc/passwd silently.
    const rawPath = (req.url ?? "/").split("?")[0];
    if (/%2e/i.test(rawPath) || rawPath.split("/").includes("..")) {
      sendError(res, 403, "Forbidden.");
      return;
    }
    let pathname: string;
    try {
      pathname = decodeURIComponent(url.pathname);
    } catch {
      sendError(res, 400, "Malformed URL.");
      return;
    }
    if (pathname === "/") pathname = "/index.html";

    // Traversal guard: the resolved file must stay inside publicDir.
    const candidate = resolve(join(publicDir, normalize(`.${pathname}`)));
    if (candidate !== publicDir && !candidate.startsWith(publicDir + sep)) {
      sendError(res, 403, "Forbidden.");
      return;
    }

    const tryServe = async (filePath: string): Promise<boolean> => {
      try {
        const info = await stat(filePath);
        if (!info.isFile()) return false;
        const data = await readFile(filePath);
        res.writeHead(200, {
          "Content-Type":
            CONTENT_TYPES[extname(filePath).toLowerCase()] ??
            "application/octet-stream",
          "Content-Length": data.length,
          "Cache-Control": filePath.endsWith("index.html")
            ? "no-store"
            : "public, max-age=3600",
        });
        res.end(req.method === "HEAD" ? undefined : data);
        return true;
      } catch {
        return false;
      }
    };

    if (await tryServe(candidate)) return;
    // SPA fallback for extensionless paths; real asset misses stay 404.
    if (!extname(pathname)) {
      if (await tryServe(join(publicDir, "index.html"))) return;
    }
    sendError(res, 404, "Not found.");
  }

  const server = createHttpServer((req, res) => {
    securityHeaders(res);
    let url: URL;
    try {
      url = new URL(req.url ?? "/", "http://localhost");
    } catch {
      sendError(res, 400, "Malformed URL.");
      return;
    }
    const work = url.pathname.startsWith("/api/")
      ? handleApi(req, res, url)
      : serveStatic(req, res, url);
    work.catch((error: unknown) => {
      if (res.headersSent) {
        res.end();
        return;
      }
      if (error instanceof HttpError) {
        sendError(res, error.status, error.message);
      } else {
        // Never leak internals; the detail goes to stderr for the operator.
        console.error("[aegis] request failed:", error);
        sendError(res, 500, "Internal server error.");
      }
    });
  });

  // Expose the store for embedders/tests without changing the return type.
  Object.assign(server, { store });
  return server;
}

export function startServer(opts: StartOptions = {}): Promise<StartedServer> {
  const store = opts.store ?? new Store(opts.dataPath ?? ":memory:");
  const server = createServer({ ...opts, store });
  const port = opts.port ?? DEFAULT_PORT;
  const host = opts.host ?? DEFAULT_HOST;
  return new Promise((resolvePromise, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.removeListener("error", reject);
      const address = server.address();
      const actualPort =
        address && typeof address === "object" ? address.port : port;
      resolvePromise({
        server,
        port: actualPort,
        url: `http://${host}:${actualPort}`,
        store,
      });
    });
  });
}

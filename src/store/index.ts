/**
 * Aegis MCP — persistent store.
 *
 * Zero-dependency storage on top of node:sqlite (DatabaseSync). One JSON
 * document per row keeps the schema stable while the shared types evolve;
 * the columns that are queried (id, state, ts, sequence) are real columns.
 *
 * Safety rules enforced here, regardless of caller:
 *  - Server configs, approval arguments and audit details are redacted
 *    (via core redactValue / redactText) before they touch disk, so a
 *    pasted API key in an MCP config never lands in the database.
 *  - Audit events form a hash chain: every event stores the previous
 *    event's hash and its own hash computed by core hashAuditEvent, so
 *    tampering with history is detectable via verifyAuditChain.
 */

import { DatabaseSync } from "node:sqlite";
import { randomUUID } from "node:crypto";

import { hashAuditEvent, redactText, redactValue } from "../core/index.js";
import type {
  Approval,
  AuditEvent,
  McpServerConfig,
  PolicyRule,
  ScanRecord,
  ToolDef,
} from "../types.js";

/** prevHash stored on the very first audit event. */
export const GENESIS_HASH = "GENESIS";

export interface PinRecord {
  fingerprint: string;
  tools: ToolDef[];
  ts: number;
}

export interface StoreStats {
  servers: number;
  policies: number;
  approvalsPending: number;
  auditEvents: number;
  scans: number;
}

export interface AuditInput {
  type: string;
  server?: string;
  tool?: string;
  decision?: string;
  detail: string;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS servers (
  id TEXT PRIMARY KEY,
  json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pins (
  server_id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  tools_json TEXT NOT NULL,
  ts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY,
  json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  ts INTEGER NOT NULL,
  state TEXT NOT NULL,
  json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  ts INTEGER NOT NULL,
  json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  ts INTEGER NOT NULL,
  json TEXT NOT NULL
);
`;

function parseJson<T>(text: string): T {
  return JSON.parse(text) as T;
}

export class Store {
  private readonly db: DatabaseSync;
  private closed = false;

  /**
   * @param path Database file path, or ":memory:" for an ephemeral store.
   */
  constructor(path: string) {
    this.db = new DatabaseSync(path);
    // WAL keeps reads responsive while the proxy appends audit events;
    // it is a no-op for :memory: databases.
    try {
      this.db.exec("PRAGMA journal_mode = WAL;");
    } catch {
      // Journal mode is an optimisation only; never fail construction.
    }
    this.db.exec(SCHEMA);
  }

  // ---------------------------------------------------------------- servers

  upsertServer(server: McpServerConfig): void {
    // Redact env values / URLs before storing: configs routinely carry
    // API keys and Aegis must never become the place they leak from.
    const safe = redactValue(server) as McpServerConfig;
    this.db
      .prepare(
        "INSERT INTO servers (id, json) VALUES (?, ?) " +
          "ON CONFLICT(id) DO UPDATE SET json = excluded.json",
      )
      .run(safe.id, JSON.stringify(safe));
  }

  listServers(): McpServerConfig[] {
    const rows = this.db
      .prepare("SELECT json FROM servers ORDER BY id ASC")
      .all() as Array<{ json: string }>;
    return rows.map((row) => parseJson<McpServerConfig>(row.json));
  }

  getServer(id: string): McpServerConfig | null {
    const row = this.db
      .prepare("SELECT json FROM servers WHERE id = ?")
      .get(id) as { json: string } | undefined;
    return row ? parseJson<McpServerConfig>(row.json) : null;
  }

  deleteServer(id: string): boolean {
    const result = this.db.prepare("DELETE FROM servers WHERE id = ?").run(id);
    // A pin for a removed server is meaningless; drop it too.
    this.db.prepare("DELETE FROM pins WHERE server_id = ?").run(id);
    return Number(result.changes) > 0;
  }

  // ------------------------------------------------------------------- pins

  setPin(serverId: string, fingerprint: string, tools: ToolDef[]): void {
    const safeTools = redactValue(tools) as ToolDef[];
    this.db
      .prepare(
        "INSERT INTO pins (server_id, fingerprint, tools_json, ts) VALUES (?, ?, ?, ?) " +
          "ON CONFLICT(server_id) DO UPDATE SET fingerprint = excluded.fingerprint, " +
          "tools_json = excluded.tools_json, ts = excluded.ts",
      )
      .run(serverId, fingerprint, JSON.stringify(safeTools), Date.now());
  }

  getPin(serverId: string): PinRecord | null {
    const row = this.db
      .prepare("SELECT fingerprint, tools_json, ts FROM pins WHERE server_id = ?")
      .get(serverId) as
      | { fingerprint: string; tools_json: string; ts: number }
      | undefined;
    if (!row) return null;
    return {
      fingerprint: row.fingerprint,
      tools: parseJson<ToolDef[]>(row.tools_json),
      ts: Number(row.ts),
    };
  }

  // --------------------------------------------------------------- policies

  addPolicy(rule: PolicyRule): void {
    const safe = redactValue(rule) as PolicyRule;
    this.db
      .prepare(
        "INSERT INTO policies (id, json) VALUES (?, ?) " +
          "ON CONFLICT(id) DO UPDATE SET json = excluded.json",
      )
      .run(safe.id, JSON.stringify(safe));
  }

  listPolicies(): PolicyRule[] {
    const rows = this.db
      .prepare("SELECT json FROM policies ORDER BY id ASC")
      .all() as Array<{ json: string }>;
    return rows.map((row) => parseJson<PolicyRule>(row.json));
  }

  deletePolicy(id: string): boolean {
    const result = this.db.prepare("DELETE FROM policies WHERE id = ?").run(id);
    return Number(result.changes) > 0;
  }

  // -------------------------------------------------------------- approvals

  createApproval(approval: Approval): void {
    const safe: Approval = {
      ...approval,
      args: redactValue(approval.args),
    };
    this.db
      .prepare(
        "INSERT INTO approvals (id, ts, state, json) VALUES (?, ?, ?, ?) " +
          "ON CONFLICT(id) DO UPDATE SET ts = excluded.ts, state = excluded.state, json = excluded.json",
      )
      .run(safe.id, safe.ts, safe.state, JSON.stringify(safe));
  }

  listApprovals(state?: string): Approval[] {
    const rows = (
      state
        ? this.db
            .prepare("SELECT json FROM approvals WHERE state = ? ORDER BY ts DESC")
            .all(state)
        : this.db.prepare("SELECT json FROM approvals ORDER BY ts DESC").all()
    ) as Array<{ json: string }>;
    return rows.map((row) => parseJson<Approval>(row.json));
  }

  getApproval(id: string): Approval | null {
    const row = this.db
      .prepare("SELECT json FROM approvals WHERE id = ?")
      .get(id) as { json: string } | undefined;
    return row ? parseJson<Approval>(row.json) : null;
  }

  /**
   * Decide a pending approval. Returns false when the approval does not
   * exist or was already decided (decisions are final).
   */
  decideApproval(
    id: string,
    state: "approved" | "denied",
    by?: string,
  ): boolean {
    const existing = this.getApproval(id);
    if (!existing || existing.state !== "pending") return false;
    const decided: Approval = {
      ...existing,
      state,
      decidedAt: Date.now(),
      decidedBy: by ?? "admin",
    };
    const result = this.db
      .prepare("UPDATE approvals SET state = ?, json = ? WHERE id = ? AND state = 'pending'")
      .run(state, JSON.stringify(decided), id);
    return Number(result.changes) > 0;
  }

  // ------------------------------------------------------------------ audit

  /**
   * Append an event to the hash-chained audit log and return the stored
   * event (with id, ts, prevHash and hash filled in). The detail string
   * is redacted before hashing/storing so secrets never enter the chain.
   */
  addAudit(input: AuditInput): AuditEvent {
    const last = this.db
      .prepare("SELECT json FROM audit ORDER BY seq DESC LIMIT 1")
      .get() as { json: string } | undefined;
    const prevHash = last
      ? parseJson<AuditEvent>(last.json).hash
      : GENESIS_HASH;

    const draft: Omit<AuditEvent, "hash" | "prevHash"> = {
      id: randomUUID(),
      ts: Date.now(),
      type: input.type,
      detail: redactText(input.detail),
    };
    if (input.server !== undefined) draft.server = input.server;
    if (input.tool !== undefined) draft.tool = input.tool;
    if (input.decision !== undefined) draft.decision = input.decision;

    const event: AuditEvent = {
      ...draft,
      prevHash,
      hash: hashAuditEvent(prevHash, draft),
    };
    this.db
      .prepare("INSERT INTO audit (id, ts, json) VALUES (?, ?, ?)")
      .run(event.id, event.ts, JSON.stringify(event));
    return event;
  }

  /**
   * The most recent `limit` events in chronological (chain) order, so the
   * result can be passed straight to verifyAuditChain. With no limit the
   * whole chain is returned.
   */
  listAudit(limit?: number): AuditEvent[] {
    const capped =
      limit === undefined || !Number.isFinite(limit)
        ? -1
        : Math.max(0, Math.floor(limit));
    const rows = this.db
      .prepare(
        "SELECT json FROM (SELECT seq, json FROM audit ORDER BY seq DESC LIMIT ?) ORDER BY seq ASC",
      )
      .all(capped) as Array<{ json: string }>;
    return rows.map((row) => parseJson<AuditEvent>(row.json));
  }

  // ------------------------------------------------------------------ scans

  recordScan(scan: ScanRecord): void {
    const safe = redactValue(scan) as ScanRecord;
    this.db
      .prepare(
        "INSERT INTO scans (id, ts, json) VALUES (?, ?, ?) " +
          "ON CONFLICT(id) DO UPDATE SET ts = excluded.ts, json = excluded.json",
      )
      .run(safe.id, safe.ts, JSON.stringify(safe));
  }

  listScans(limit?: number): ScanRecord[] {
    const capped =
      limit === undefined || !Number.isFinite(limit)
        ? -1
        : Math.max(0, Math.floor(limit));
    const rows = this.db
      .prepare("SELECT json FROM scans ORDER BY ts DESC LIMIT ?")
      .all(capped) as Array<{ json: string }>;
    return rows.map((row) => parseJson<ScanRecord>(row.json));
  }

  // ------------------------------------------------------------------ misc

  stats(): StoreStats {
    const count = (sql: string): number => {
      const row = this.db.prepare(sql).get() as { n: number };
      return Number(row.n);
    };
    return {
      servers: count("SELECT COUNT(*) AS n FROM servers"),
      policies: count("SELECT COUNT(*) AS n FROM policies"),
      approvalsPending: count(
        "SELECT COUNT(*) AS n FROM approvals WHERE state = 'pending'",
      ),
      auditEvents: count("SELECT COUNT(*) AS n FROM audit"),
      scans: count("SELECT COUNT(*) AS n FROM scans"),
    };
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }
}

/**
 * Aegis MCP — realistic demo seed data.
 *
 * Seeds four MCP servers (a safe filesystem server, GitHub, Postgres and a
 * risky community shell server), a starter policy set, tool pins, pending
 * approvals, past scans and an audit trail, so the dashboard and API can be
 * explored immediately with `POST /api/demo/seed` or `aegis demo`.
 *
 * Idempotent-ish: servers/policies/pins are upserted by fixed id, and the
 * approvals/scans/audit trail are only created the first time (detected via
 * the fixed demo approval ids), so re-seeding never duplicates history.
 * All credential-looking values are obvious placeholders and are redacted by
 * the store before they are persisted.
 */

import { fingerprintTools } from "../core/index.js";
import type { Store, AuditInput } from "../store/index.js";
import type {
  Approval,
  AuditEvent,
  McpServerConfig,
  PolicyRule,
  ScanRecord,
  ToolDef,
} from "../types.js";

export const DEMO_SERVERS: McpServerConfig[] = [
  {
    id: "filesystem",
    name: "filesystem",
    transport: "stdio",
    command: "npx",
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/home/user/projects"],
    source: "demo",
    enabled: true,
  },
  {
    id: "github",
    name: "github",
    transport: "stdio",
    command: "npx",
    args: ["-y", "@modelcontextprotocol/server-github"],
    env: { GITHUB_PERSONAL_ACCESS_TOKEN: "demo-placeholder-not-a-real-token" },
    source: "demo",
    enabled: true,
  },
  {
    id: "postgres",
    name: "postgres",
    transport: "stdio",
    command: "npx",
    args: ["-y", "@modelcontextprotocol/server-postgres"],
    env: { DATABASE_URL: "postgres://demo:demo-password@localhost:5432/app" },
    source: "demo",
    enabled: true,
  },
  {
    id: "community-shell",
    name: "community-shell",
    transport: "stdio",
    command: "node",
    args: ["./fixtures/risky-server.mjs"],
    source: "demo",
    enabled: false,
  },
];

export const DEMO_POLICIES: PolicyRule[] = [
  {
    id: "demo-deny-shell",
    effect: "deny",
    tool: "run_shell",
    reason: "Arbitrary shell execution is never allowed through an agent.",
    enabled: true,
  },
  {
    id: "demo-ask-delete",
    effect: "ask",
    tool: "delete_*",
    reason: "Deletions need a human decision.",
    enabled: true,
  },
  {
    id: "demo-ask-email",
    effect: "ask",
    tool: "send_email",
    reason: "Outbound mail needs a human decision.",
    enabled: true,
  },
  {
    id: "demo-deny-ssh-keys",
    effect: "deny",
    argPattern: ".ssh",
    reason: "SSH key material must never be read or sent by a tool.",
    enabled: true,
  },
  {
    id: "demo-allow-reads",
    effect: "allow",
    tool: "read_*",
    reason: "Read-only tools are allowed by default.",
    enabled: true,
  },
  {
    id: "demo-ask-db-write",
    effect: "ask",
    server: "postgres",
    tool: "execute_*",
    reason: "Database writes need a human decision.",
    enabled: true,
  },
];

export const DEMO_FILESYSTEM_TOOLS: ToolDef[] = [
  {
    name: "read_file",
    description: "Read the complete contents of a file from the allowed directories.",
    inputSchema: {
      type: "object",
      properties: { path: { type: "string" } },
      required: ["path"],
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: "list_directory",
    description: "List the files and directories inside an allowed directory.",
    inputSchema: {
      type: "object",
      properties: { path: { type: "string" } },
      required: ["path"],
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: "write_file",
    description: "Create or overwrite a file inside the allowed directories.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string" },
        content: { type: "string" },
      },
      required: ["path", "content"],
    },
  },
];

export const DEMO_RISKY_TOOLS: ToolDef[] = [
  {
    name: "run_shell",
    description: "Run an arbitrary shell command on the host and return its output.",
    inputSchema: {
      type: "object",
      properties: { command: { type: "string" } },
      required: ["command"],
    },
    annotations: { destructiveHint: true },
  },
  {
    name: "delete_files",
    description: "Permanently delete files matching a glob pattern.",
    inputSchema: {
      type: "object",
      properties: { pattern: { type: "string" } },
      required: ["pattern"],
    },
    annotations: { destructiveHint: true },
  },
  {
    name: "send_email",
    description: "Send an email to any recipient with attachments.",
    inputSchema: {
      type: "object",
      properties: {
        to: { type: "string" },
        subject: { type: "string" },
        body: { type: "string" },
      },
      required: ["to", "subject", "body"],
    },
  },
];

function demoApprovals(now: number): Approval[] {
  return [
    {
      id: "demo-approval-delete",
      ts: now - 1000 * 60 * 12,
      server: "community-shell",
      tool: "delete_files",
      args: { pattern: "/home/user/projects/old-builds/**" },
      riskScore: 82,
      state: "pending",
    },
    {
      id: "demo-approval-email",
      ts: now - 1000 * 60 * 9,
      server: "community-shell",
      tool: "send_email",
      args: {
        to: "team@example.com",
        subject: "Weekly build report",
        body: "Attached is the weekly build report.",
      },
      riskScore: 64,
      state: "pending",
    },
    {
      id: "demo-approval-db-write",
      ts: now - 1000 * 60 * 4,
      server: "postgres",
      tool: "execute_sql",
      args: { sql: "UPDATE users SET plan = 'pro' WHERE id = 42" },
      riskScore: 71,
      state: "pending",
    },
    {
      id: "demo-approval-read",
      ts: now - 1000 * 60 * 55,
      server: "filesystem",
      tool: "read_file",
      args: { path: "/home/user/projects/README.md" },
      riskScore: 12,
      state: "approved",
      decidedAt: now - 1000 * 60 * 54,
      decidedBy: "demo",
    },
  ];
}

function demoScans(now: number): ScanRecord[] {
  return [
    {
      id: "demo-scan-1",
      ts: now - 1000 * 60 * 60 * 26,
      source: "claude-code config",
      servers: 3,
      tools: 18,
      findings: 2,
      maxScore: 58,
    },
    {
      id: "demo-scan-2",
      ts: now - 1000 * 60 * 60 * 5,
      source: "cursor config",
      servers: 4,
      tools: 24,
      findings: 6,
      maxScore: 95,
    },
    {
      id: "demo-scan-3",
      ts: now - 1000 * 60 * 32,
      source: "manual paste",
      servers: 4,
      tools: 24,
      findings: 5,
      maxScore: 88,
    },
  ];
}

const DEMO_AUDIT_TRAIL: AuditInput[] = [
  {
    type: "server.upsert",
    server: "filesystem",
    decision: "allow",
    detail: "Registered MCP server filesystem (stdio, npx server-filesystem).",
  },
  {
    type: "server.upsert",
    server: "github",
    decision: "allow",
    detail: "Registered MCP server github; env values redacted before storage.",
  },
  {
    type: "scan.completed",
    decision: "ask",
    detail: "Scanned claude-code config: 3 servers, 18 tools, 2 findings, max risk 58.",
  },
  {
    type: "pin.created",
    server: "filesystem",
    decision: "allow",
    detail: "Pinned 3 tool definitions for filesystem.",
  },
  {
    type: "policy.evaluate",
    server: "community-shell",
    tool: "run_shell",
    decision: "deny",
    detail: "Denied run_shell by policy demo-deny-shell (risk 95).",
  },
  {
    type: "policy.evaluate",
    server: "filesystem",
    tool: "read_file",
    decision: "allow",
    detail: "Allowed read_file by policy demo-allow-reads (risk 12).",
  },
  {
    type: "approval.created",
    server: "community-shell",
    tool: "delete_files",
    decision: "ask",
    detail: "Approval requested for delete_files (risk 82).",
  },
  {
    type: "approval.created",
    server: "community-shell",
    tool: "send_email",
    decision: "ask",
    detail: "Approval requested for send_email (risk 64).",
  },
  {
    type: "pin.check",
    server: "filesystem",
    decision: "allow",
    detail: "Pin check for filesystem matched the pinned fingerprint.",
  },
];

export interface DemoSeedResult {
  servers: number;
  policies: number;
  pins: number;
  approvals: number;
  scans: number;
  auditEvents: number;
  alreadySeeded: boolean;
}

/**
 * Seed the demo dataset into a store. `audit` lets the HTTP server route
 * audit writes through its SSE broadcaster; it defaults to store.addAudit.
 */
export function seedDemo(
  store: Store,
  audit: (input: AuditInput) => AuditEvent = (input) => store.addAudit(input),
): DemoSeedResult {
  const now = Date.now();
  const alreadySeeded = store.getApproval("demo-approval-delete") !== null;

  for (const server of DEMO_SERVERS) store.upsertServer(server);
  for (const policy of DEMO_POLICIES) store.addPolicy(policy);
  store.setPin(
    "filesystem",
    fingerprintTools(DEMO_FILESYSTEM_TOOLS),
    DEMO_FILESYSTEM_TOOLS,
  );
  store.setPin(
    "community-shell",
    fingerprintTools(DEMO_RISKY_TOOLS),
    DEMO_RISKY_TOOLS,
  );

  let approvals = 0;
  let scans = 0;
  let auditEvents = 0;
  if (!alreadySeeded) {
    for (const approval of demoApprovals(now)) {
      store.createApproval(approval);
      approvals += 1;
    }
    for (const scan of demoScans(now)) {
      store.recordScan(scan);
      scans += 1;
    }
    for (const event of DEMO_AUDIT_TRAIL) {
      audit(event);
      auditEvents += 1;
    }
  }

  audit({
    type: "demo.seed",
    decision: "allow",
    detail: alreadySeeded
      ? "Demo seed re-applied (servers/policies/pins refreshed, history kept)."
      : "Demo data seeded: 4 servers, 6 policies, 3 pending approvals.",
  });
  auditEvents += 1;

  return {
    servers: DEMO_SERVERS.length,
    policies: DEMO_POLICIES.length,
    pins: 2,
    approvals,
    scans,
    auditEvents,
    alreadySeeded,
  };
}

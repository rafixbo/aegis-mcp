export type Transport = "stdio" | "http" | "sse" | "unknown";
export type Effect = "allow" | "deny" | "ask";
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type ApprovalState = "pending" | "approved" | "denied" | "expired";

export interface McpServerConfig {
  id: string;
  name: string;
  transport: Transport;
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
  source?: string;
  enabled?: boolean;
}

export interface ToolDef {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
}

export interface RiskFinding {
  id: string;
  severity: Severity;
  category: string;
  title: string;
  detail: string;
  server?: string;
  tool?: string;
}

export interface ToolRisk {
  tool: string;
  score: number;
  level: Severity;
  findings: RiskFinding[];
}

export interface PolicyRule {
  id: string;
  effect: Effect;
  server?: string;
  tool?: string;
  pathPattern?: string;
  domain?: string;
  argPattern?: string;
  reason?: string;
  enabled?: boolean;
}

export interface PolicyContext {
  server: string;
  tool: string;
  args?: unknown;
  riskScore?: number;
}

export interface PolicyDecision {
  effect: Effect;
  reason: string;
  ruleId?: string;
}

export interface ToolDiff {
  added: string[];
  removed: string[];
  changed: Array<{ name: string; fields: string[] }>;
}

export interface Approval {
  id: string;
  ts: number;
  server: string;
  tool: string;
  args: unknown;
  riskScore: number;
  state: ApprovalState;
  decidedAt?: number;
  decidedBy?: string;
}

export interface AuditEvent {
  id: string;
  ts: number;
  type: string;
  server?: string;
  tool?: string;
  decision?: string;
  detail: string;
  prevHash: string;
  hash: string;
}

export interface ScanRecord {
  id: string;
  ts: number;
  source: string;
  servers: number;
  tools: number;
  findings: number;
  maxScore: number;
}

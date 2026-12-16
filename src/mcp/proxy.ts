import { evaluatePolicy, scoreTool } from "../core/index.js";
import type { McpServerConfig, PolicyRule, ToolDef } from "../types.js";
import { McpError, MCP_PROTOCOL_VERSION, StdioMcpClient } from "./client.js";

export interface ApprovalRequest {
  server: string;
  tool: string;
  args: unknown;
  riskScore: number;
}

export interface ProxyAuditEvent {
  type: string;
  server?: string;
  tool?: string;
  decision?: string;
  detail: string;
}

export interface PolicyProxyOptions {
  config: McpServerConfig;
  rules: PolicyRule[];
  /** Asked when policy says "ask". Default (or a throw) means deny. */
  onApproval?: (request: ApprovalRequest) => Promise<boolean>;
  onAudit?: (event: ProxyAuditEvent) => void;
  /** Max tools/call attempts per rolling minute. Unset/0 = unlimited. */
  rateLimitPerMinute?: number;
  timeoutMs?: number;
}

type JsonRpcId = string | number | null;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function resultLine(id: JsonRpcId, result: unknown): string {
  return JSON.stringify({ jsonrpc: "2.0", id, result: result ?? {} });
}

function errorLine(
  id: JsonRpcId,
  code: number,
  message: string,
  data?: Record<string, unknown>,
): string {
  const error: Record<string, unknown> = { code, message };
  if (data) error.data = data;
  return JSON.stringify({ jsonrpc: "2.0", id, error });
}

/**
 * Approval firewall between an MCP client and one stdio MCP server.
 *
 * `handleMessage` takes one newline-delimited JSON-RPC line from the client
 * and returns the response line (or null for notifications), which makes the
 * whole interception path testable without sockets. The child server is
 * spawned lazily on first use.
 *
 * tools/call flow: rate limit -> risk-score the tool definition (fetched
 * once from the child, so poisoned descriptions count) -> evaluate policy
 * -> allow forwards, deny answers JSON-RPC error -32001, ask consults
 * onApproval and denies unless it resolves true. Every decision is audited.
 * All other methods pass through untouched.
 */
export class PolicyProxy {
  private readonly config: McpServerConfig;
  private readonly rules: PolicyRule[];
  private readonly onApproval?: PolicyProxyOptions["onApproval"];
  private readonly onAudit?: PolicyProxyOptions["onAudit"];
  private readonly rateLimitPerMinute: number;
  private readonly timeoutMs?: number;
  private client: StdioMcpClient | null = null;
  private toolCache: Map<string, ToolDef> | null = null;
  private callTimestamps: number[] = [];

  constructor(opts: PolicyProxyOptions) {
    this.config = opts.config;
    this.rules = opts.rules;
    this.onApproval = opts.onApproval;
    this.onAudit = opts.onAudit;
    this.rateLimitPerMinute = opts.rateLimitPerMinute ?? 0;
    this.timeoutMs = opts.timeoutMs;
  }

  private audit(event: ProxyAuditEvent): void {
    try {
      this.onAudit?.(event);
    } catch {
      /* auditing must never break the proxied call */
    }
  }

  private ensureClient(): StdioMcpClient {
    if (!this.client) {
      this.client = new StdioMcpClient(this.config, { timeoutMs: this.timeoutMs });
    }
    return this.client;
  }

  /** Tool definitions from the child, fetched once and cached. */
  private async toolDef(name: string): Promise<ToolDef> {
    if (!this.toolCache) {
      try {
        const tools = await this.ensureClient().listTools();
        this.toolCache = new Map(tools.map((tool) => [tool.name, tool]));
      } catch {
        this.toolCache = new Map();
      }
    }
    return this.toolCache.get(name) ?? { name };
  }

  private checkRateLimit(): boolean {
    if (this.rateLimitPerMinute <= 0) return true;
    const now = Date.now();
    this.callTimestamps = this.callTimestamps.filter((ts) => now - ts < 60_000);
    if (this.callTimestamps.length >= this.rateLimitPerMinute) return false;
    this.callTimestamps.push(now);
    return true;
  }

  async handleMessage(line: string): Promise<string | null> {
    const trimmed = line.trim();
    if (trimmed.length === 0) return null;

    let message: unknown;
    try {
      message = JSON.parse(trimmed);
    } catch {
      return errorLine(null, -32700, "Parse error: line is not valid JSON");
    }
    if (!isRecord(message) || typeof message.method !== "string") {
      return null; // a response or junk from the client side: nothing to answer
    }

    const isNotification = message.id === undefined;
    const id: JsonRpcId =
      typeof message.id === "string" || typeof message.id === "number" ? message.id : null;
    const params = isRecord(message.params) ? message.params : {};

    try {
      if (message.method === "tools/call") {
        return await this.handleToolCall(id, params);
      }
      if (isNotification) {
        // The child already received notifications/initialized from our own
        // handshake; forward anything else only if the child is running.
        if (message.method !== "notifications/initialized" && this.client?.connected) {
          this.client.notify(message.method, params);
        }
        return null;
      }
      if (message.method === "initialize") {
        // Answer from our own handshake with the child instead of
        // initializing it twice.
        const { serverInfo, protocolVersion } = await this.ensureClient().connect();
        this.audit({
          type: "proxy.initialize",
          server: this.config.name,
          decision: "allow",
          detail: `Client initialized through proxy for ${this.config.name}`,
        });
        return resultLine(id, {
          protocolVersion: protocolVersion ?? MCP_PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: serverInfo ?? { name: this.config.name, version: "0.0.0" },
        });
      }

      const result = await this.ensureClient().request(message.method, params);
      if (message.method === "tools/list" && isRecord(result) && Array.isArray(result.tools)) {
        const tools = result.tools.filter(
          (tool): tool is ToolDef => isRecord(tool) && typeof tool.name === "string",
        );
        this.toolCache = new Map(tools.map((tool) => [tool.name, tool]));
      }
      return resultLine(id, result);
    } catch (err) {
      if (isNotification) return null;
      const code = err instanceof McpError && typeof err.code === "number" ? err.code : -32603;
      const text = err instanceof Error ? err.message : String(err);
      return errorLine(id, code, text);
    }
  }

  private async handleToolCall(
    id: JsonRpcId,
    params: Record<string, unknown>,
  ): Promise<string> {
    const tool = typeof params.name === "string" ? params.name : "";
    const args = params.arguments ?? {};
    const server = this.config.name;

    if (!tool) return errorLine(id, -32602, "Invalid params: tools/call requires a tool name");

    if (!this.checkRateLimit()) {
      this.audit({
        type: "proxy.tool_call",
        server,
        tool,
        decision: "deny",
        detail: `Rate limit exceeded (${this.rateLimitPerMinute}/min) for ${tool} on ${server}`,
      });
      return errorLine(id, -32002, `Rate limit exceeded for server "${server}"`, {
        decision: "deny",
        reason: "rate-limit",
      });
    }

    const definition = await this.toolDef(tool);
    const risk = scoreTool(definition, server);
    // Rules may name the server by display name or by slug id; try both and
    // prefer whichever actually matched a rule.
    let decision = evaluatePolicy(this.rules, {
      server,
      tool,
      args,
      riskScore: risk.score,
    });
    if (!decision.ruleId && this.config.id !== server) {
      const byId = evaluatePolicy(this.rules, {
        server: this.config.id,
        tool,
        args,
        riskScore: risk.score,
      });
      if (byId.ruleId) decision = byId;
    }

    if (decision.effect === "deny") {
      this.audit({
        type: "proxy.tool_call",
        server,
        tool,
        decision: "deny",
        detail: `Denied ${tool} on ${server} (risk ${risk.score}): ${decision.reason}`,
      });
      return errorLine(id, -32001, `Blocked by Aegis policy: ${decision.reason}`, {
        decision: "deny",
        riskScore: risk.score,
        ...(decision.ruleId ? { ruleId: decision.ruleId } : {}),
      });
    }

    if (decision.effect === "ask") {
      let approved = false;
      if (this.onApproval) {
        try {
          approved = await this.onApproval({ server, tool, args, riskScore: risk.score });
        } catch {
          approved = false;
        }
      }
      if (!approved) {
        this.audit({
          type: "proxy.tool_call",
          server,
          tool,
          decision: "deny",
          detail: `Approval not granted for ${tool} on ${server} (risk ${risk.score}): ${decision.reason}`,
        });
        return errorLine(
          id,
          -32001,
          `Approval required and not granted for tool "${tool}": ${decision.reason}`,
          {
            decision: "ask",
            riskScore: risk.score,
            ...(decision.ruleId ? { ruleId: decision.ruleId } : {}),
          },
        );
      }
      this.audit({
        type: "proxy.tool_call",
        server,
        tool,
        decision: "approved",
        detail: `Approved ${tool} on ${server} (risk ${risk.score}): ${decision.reason}`,
      });
    } else {
      this.audit({
        type: "proxy.tool_call",
        server,
        tool,
        decision: "allow",
        detail: `Allowed ${tool} on ${server} (risk ${risk.score}): ${decision.reason}`,
      });
    }

    try {
      const result = await this.ensureClient().callTool(tool, args);
      return resultLine(id, result);
    } catch (err) {
      const code = err instanceof McpError && typeof err.code === "number" ? err.code : -32603;
      const text = err instanceof Error ? err.message : String(err);
      this.audit({
        type: "proxy.tool_call",
        server,
        tool,
        decision: "error",
        detail: `Tool ${tool} on ${server} failed: ${text}`,
      });
      return errorLine(id, code, text);
    }
  }

  /** Shut down the child server if it was spawned. Idempotent. */
  async close(): Promise<void> {
    const client = this.client;
    this.client = null;
    this.toolCache = null;
    if (client) await client.close();
  }
}

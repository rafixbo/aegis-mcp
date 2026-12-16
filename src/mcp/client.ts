import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import type { McpServerConfig, ToolDef } from "../types.js";

export const MCP_PROTOCOL_VERSION = "2024-11-05";

export interface ConnectResult {
  serverInfo?: unknown;
  protocolVersion?: string;
}

/** Error carrying the JSON-RPC error code returned by the server, if any. */
export class McpError extends Error {
  readonly code?: number;
  readonly data?: unknown;

  constructor(message: string, code?: number, data?: unknown) {
    super(message);
    this.name = "McpError";
    this.code = code;
    this.data = data;
  }
}

interface PendingRequest {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
  method: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function normalizeTool(raw: unknown): ToolDef | null {
  if (!isRecord(raw) || typeof raw.name !== "string" || raw.name.length === 0) return null;
  const tool: ToolDef = { name: raw.name };
  if (typeof raw.description === "string") tool.description = raw.description;
  if (isRecord(raw.inputSchema)) tool.inputSchema = raw.inputSchema;
  if (isRecord(raw.annotations)) tool.annotations = raw.annotations;
  return tool;
}

/**
 * Minimal MCP client speaking JSON-RPC 2.0, newline-delimited, over the
 * stdio of a spawned server process. Zero dependencies.
 *
 * Safety properties: the child inherits the parent environment plus the
 * config's env; stderr is captured (capped) instead of crashing the host;
 * every request has a timeout; a child exit rejects all pending requests;
 * non-JSON stdout lines (a common server bug) are ignored, not fatal.
 */
export class StdioMcpClient {
  readonly config: McpServerConfig;
  private readonly timeoutMs: number;
  private child: ChildProcessWithoutNullStreams | null = null;
  private nextId = 1;
  private readonly pending = new Map<number, PendingRequest>();
  private stdoutBuffer = "";
  private stderrBuffer = "";
  private connectPromise: Promise<ConnectResult> | null = null;
  private connectResult: ConnectResult | null = null;
  private closed = false;

  constructor(config: McpServerConfig, opts?: { timeoutMs?: number }) {
    this.config = config;
    this.timeoutMs = opts?.timeoutMs ?? 10_000;
  }

  /** Tail of the child's stderr, for diagnostics. Never throws. */
  get stderrText(): string {
    return this.stderrBuffer;
  }

  get connected(): boolean {
    return this.child !== null && this.connectResult !== null;
  }

  async connect(): Promise<ConnectResult> {
    if (this.connectResult) return this.connectResult;
    if (this.connectPromise) return this.connectPromise;
    this.closed = false;
    this.connectPromise = this.doConnect().catch((err: unknown) => {
      this.connectPromise = null;
      throw err;
    });
    return this.connectPromise;
  }

  private async doConnect(): Promise<ConnectResult> {
    const { command } = this.config;
    if (!command) {
      throw new McpError(
        `Server "${this.config.name}" has no command; only stdio servers can be spawned`,
      );
    }

    const child = spawn(command, this.config.args ?? [], {
      env: { ...process.env, ...(this.config.env ?? {}) },
      stdio: ["pipe", "pipe", "pipe"],
    }) as ChildProcessWithoutNullStreams;
    this.child = child;

    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => this.onStdout(chunk));
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => {
      this.stderrBuffer = (this.stderrBuffer + chunk).slice(-65_536);
    });
    child.on("error", (err: Error) => {
      this.failAll(new McpError(`Failed to spawn "${command}": ${err.message}`));
    });
    child.on("exit", (code, signal) => {
      if (this.child === child) this.child = null;
      this.connectResult = null;
      if (!this.closed) {
        const detail = signal ? `signal ${signal}` : `code ${code ?? "unknown"}`;
        this.failAll(new McpError(`MCP server "${this.config.name}" exited (${detail})`));
      }
    });

    try {
      const result = await this.request("initialize", {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: "aegis-mcp", version: "1.0.0" },
      });
      this.notify("notifications/initialized", {});
      const record = isRecord(result) ? result : {};
      this.connectResult = {
        serverInfo: record.serverInfo,
        protocolVersion:
          typeof record.protocolVersion === "string"
            ? record.protocolVersion
            : MCP_PROTOCOL_VERSION,
      };
      return this.connectResult;
    } catch (err) {
      await this.close();
      throw err;
    }
  }

  private onStdout(chunk: string): void {
    this.stdoutBuffer += chunk;
    let newline = this.stdoutBuffer.indexOf("\n");
    while (newline >= 0) {
      const line = this.stdoutBuffer.slice(0, newline).trim();
      this.stdoutBuffer = this.stdoutBuffer.slice(newline + 1);
      if (line.length > 0) this.onLine(line);
      newline = this.stdoutBuffer.indexOf("\n");
    }
  }

  private onLine(line: string): void {
    let message: unknown;
    try {
      message = JSON.parse(line);
    } catch {
      return; // Servers that log to stdout must not crash the client.
    }
    if (!isRecord(message)) return;

    // A request from the server (sampling, roots, ping): answer politely.
    if (typeof message.method === "string" && message.id !== undefined) {
      if (message.method === "ping") {
        this.write({ jsonrpc: "2.0", id: message.id, result: {} });
      } else {
        this.write({
          jsonrpc: "2.0",
          id: message.id,
          error: { code: -32601, message: `Method not supported by aegis-mcp: ${message.method}` },
        });
      }
      return;
    }
    if (typeof message.method === "string") return; // notification: ignore

    const id = typeof message.id === "number" ? message.id : Number(message.id);
    const pending = this.pending.get(id);
    if (!pending) return;
    this.pending.delete(id);
    clearTimeout(pending.timer);
    if (isRecord(message.error)) {
      const code = typeof message.error.code === "number" ? message.error.code : undefined;
      const text =
        typeof message.error.message === "string" ? message.error.message : "MCP error";
      pending.reject(new McpError(text, code, message.error.data));
    } else {
      pending.resolve(message.result);
    }
  }

  private write(message: Record<string, unknown>): void {
    if (!this.child || this.child.stdin.destroyed) return;
    this.child.stdin.write(`${JSON.stringify(message)}\n`);
  }

  private failAll(err: Error): void {
    for (const pending of this.pending.values()) {
      clearTimeout(pending.timer);
      pending.reject(err);
    }
    this.pending.clear();
  }

  /** Send a JSON-RPC request and await its result. Connects lazily. */
  async request(method: string, params?: unknown): Promise<unknown> {
    if (method !== "initialize" && !this.connectResult) await this.connect();
    if (!this.child) {
      throw new McpError(`MCP server "${this.config.name}" is not running`);
    }
    const id = this.nextId;
    this.nextId += 1;
    return new Promise<unknown>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(
          new McpError(
            `MCP request "${method}" to "${this.config.name}" timed out after ${this.timeoutMs}ms`,
          ),
        );
      }, this.timeoutMs);
      timer.unref?.();
      this.pending.set(id, { resolve, reject, timer, method });
      this.write({ jsonrpc: "2.0", id, method, params: params ?? {} });
    });
  }

  /** Send a JSON-RPC notification (no response expected). */
  notify(method: string, params?: unknown): void {
    this.write({ jsonrpc: "2.0", method, params: params ?? {} });
  }

  private async listPaged(method: string, key: string): Promise<unknown[]> {
    const items: unknown[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < 100; page += 1) {
      const result = await this.request(method, cursor ? { cursor } : {});
      if (!isRecord(result)) break;
      const list = result[key];
      if (Array.isArray(list)) items.push(...list);
      cursor = typeof result.nextCursor === "string" ? result.nextCursor : undefined;
      if (!cursor) break;
    }
    return items;
  }

  async listTools(): Promise<ToolDef[]> {
    const raw = await this.listPaged("tools/list", "tools");
    const tools: ToolDef[] = [];
    for (const item of raw) {
      const tool = normalizeTool(item);
      if (tool) tools.push(tool);
    }
    return tools;
  }

  /** Returns [] when the server does not implement resources. */
  async listResources(): Promise<unknown[]> {
    try {
      return await this.listPaged("resources/list", "resources");
    } catch (err) {
      if (err instanceof McpError && err.code === -32601) return [];
      throw err;
    }
  }

  /** Returns [] when the server does not implement prompts. */
  async listPrompts(): Promise<unknown[]> {
    try {
      return await this.listPaged("prompts/list", "prompts");
    } catch (err) {
      if (err instanceof McpError && err.code === -32601) return [];
      throw err;
    }
  }

  async callTool(name: string, args?: unknown): Promise<unknown> {
    return this.request("tools/call", { name, arguments: args ?? {} });
  }

  async ping(): Promise<unknown> {
    return this.request("ping", {});
  }

  /** Idempotent. Ends stdin, then escalates SIGTERM -> SIGKILL. */
  async close(): Promise<void> {
    this.closed = true;
    this.connectResult = null;
    this.connectPromise = null;
    const child = this.child;
    this.child = null;
    this.failAll(new McpError(`MCP client for "${this.config.name}" closed`));
    if (!child || child.exitCode !== null || child.signalCode !== null) return;

    await new Promise<void>((resolve) => {
      let settled = false;
      const done = (): void => {
        if (!settled) {
          settled = true;
          resolve();
        }
      };
      child.once("exit", done);
      try {
        child.stdin.end();
      } catch {
        /* stdin already gone */
      }
      const term = setTimeout(() => {
        try {
          child.kill("SIGTERM");
        } catch {
          /* already dead */
        }
      }, 250);
      term.unref?.();
      const kill = setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {
          /* already dead */
        }
        done();
      }, 1_500);
      kill.unref?.();
    });
  }
}

export interface InspectResult {
  tools: ToolDef[];
  resources: unknown[];
  prompts: unknown[];
  serverInfo?: unknown;
}

/**
 * Spawn a server, run the handshake, collect tools/resources/prompts, and
 * always shut the child down. Resources and prompts are best-effort: many
 * servers implement tools only.
 */
export async function inspectServer(
  config: McpServerConfig,
  timeoutMs?: number,
): Promise<InspectResult> {
  const client = new StdioMcpClient(config, { timeoutMs });
  try {
    const { serverInfo } = await client.connect();
    const tools = await client.listTools();
    const resources = await client.listResources().catch(() => [] as unknown[]);
    const prompts = await client.listPrompts().catch(() => [] as unknown[]);
    return { tools, resources, prompts, serverInfo };
  } finally {
    await client.close();
  }
}

import { homedir } from "node:os";
import { join } from "node:path";
import type { McpServerConfig, Transport } from "../types.js";

/**
 * Config discovery and parsing for MCP client configuration files.
 *
 * Supported shapes (all seen in the wild across Claude Code, Claude Desktop,
 * Cursor, VS Code, and Windsurf):
 *   { "mcpServers": { "name": { "command": "...", "args": [...] } } }
 *   { "servers":    { "name": { "url": "https://..." } } }
 *   { "servers":    [ { "name": "...", "command": "..." } ] }
 *   { "name": "...", "command": "..." }          (single server)
 *   [ { "name": "...", "command": "..." }, ... ] (array of servers)
 *
 * Environment values are preserved verbatim; callers that display or store a
 * config are responsible for redacting secrets first (see core redactValue).
 */

/** Turn a display name into a stable, URL-safe identifier. */
export function slugify(name: string): string {
  const slug = name
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "") // strip combining diacritical marks
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .replace(/-{2,}/g, "-");
  return slug.length > 0 ? slug : "server";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function asStringArray(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const out: string[] = [];
  for (const item of value) {
    if (typeof item === "string") out.push(item);
    else if (typeof item === "number" || typeof item === "boolean") out.push(String(item));
  }
  return out;
}

function asEnv(value: unknown): Record<string, string> | undefined {
  if (Array.isArray(value)) {
    // Some clients use ["KEY=value", ...] instead of an object.
    const env: Record<string, string> = {};
    for (const item of value) {
      if (typeof item !== "string") continue;
      const eq = item.indexOf("=");
      if (eq > 0) env[item.slice(0, eq)] = item.slice(eq + 1);
    }
    return Object.keys(env).length > 0 ? env : undefined;
  }
  if (!isRecord(value)) return undefined;
  const env: Record<string, string> = {};
  for (const [key, val] of Object.entries(value)) {
    if (typeof val === "string") env[key] = val;
    else if (typeof val === "number" || typeof val === "boolean") env[key] = String(val);
  }
  return Object.keys(env).length > 0 ? env : undefined;
}

function inferTransport(raw: Record<string, unknown>, command?: string, url?: string): Transport {
  const declared = asString(raw.transport) ?? asString(raw.type);
  if (declared) {
    const t = declared.toLowerCase();
    if (t === "stdio") return "stdio";
    if (t === "sse") return "sse";
    if (t === "http" || t === "streamable-http" || t === "streamable_http") return "http";
    return "unknown";
  }
  if (command) return "stdio";
  if (url) return url.toLowerCase().endsWith("/sse") ? "sse" : "http";
  return "unknown";
}

function normalizeServer(
  raw: Record<string, unknown>,
  fallbackName: string,
  source: string | undefined,
  usedIds: Set<string>,
): McpServerConfig {
  const name = asString(raw.name) ?? fallbackName;

  // A few clients allow command as an argv array: ["npx", "-y", "server"].
  let command = asString(raw.command);
  let args = asStringArray(raw.args);
  if (!command && Array.isArray(raw.command)) {
    const argv = asStringArray(raw.command) ?? [];
    command = argv[0];
    args = [...argv.slice(1), ...(args ?? [])];
  }

  const url = asString(raw.url) ?? asString(raw.serverUrl) ?? asString(raw.endpoint);

  // Keep ids unique within one parsed file: "fs", "fs-2", "fs-3", ...
  const baseId = slugify(asString(raw.id) ?? name);
  let id = baseId;
  for (let n = 2; usedIds.has(id); n += 1) id = `${baseId}-${n}`;
  usedIds.add(id);

  const config: McpServerConfig = {
    id,
    name,
    transport: inferTransport(raw, command, url),
  };
  if (command) config.command = command;
  if (args && args.length > 0) config.args = args;
  const env = asEnv(raw.env);
  if (env) config.env = env;
  if (url) config.url = url;
  if (source) config.source = source;
  if (typeof raw.enabled === "boolean") config.enabled = raw.enabled;
  else if (raw.disabled === true) config.enabled = false;
  return config;
}

function looksLikeServer(raw: Record<string, unknown>): boolean {
  return (
    typeof raw.command === "string" ||
    Array.isArray(raw.command) ||
    typeof raw.url === "string" ||
    typeof raw.serverUrl === "string" ||
    typeof raw.endpoint === "string"
  );
}

/**
 * Parse MCP configuration text into normalized server configs.
 * Returns [] for empty input; throws on malformed JSON so callers can show
 * the user exactly why their pasted config was rejected.
 */
export function parseMcpConfig(text: string, source?: string): McpServerConfig[] {
  const trimmed = text.trim();
  if (trimmed.length === 0) return [];

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid MCP config JSON: ${message}`);
  }

  const usedIds = new Set<string>();
  const servers: McpServerConfig[] = [];

  const addFromMap = (map: Record<string, unknown>): void => {
    for (const [name, value] of Object.entries(map)) {
      if (isRecord(value)) servers.push(normalizeServer(value, name, source, usedIds));
    }
  };
  const addFromArray = (list: unknown[]): void => {
    list.forEach((value, index) => {
      if (isRecord(value)) {
        servers.push(normalizeServer(value, `server-${index + 1}`, source, usedIds));
      }
    });
  };

  if (Array.isArray(parsed)) {
    addFromArray(parsed);
    return servers;
  }
  if (!isRecord(parsed)) return servers;

  if (isRecord(parsed.mcpServers)) addFromMap(parsed.mcpServers);
  if (isRecord(parsed.servers)) addFromMap(parsed.servers);
  else if (Array.isArray(parsed.servers)) addFromArray(parsed.servers);
  if (servers.length > 0) return servers;

  // Single-server object: { name?, command/url, ... }
  if (looksLikeServer(parsed)) {
    servers.push(normalizeServer(parsed, "server", source, usedIds));
  }
  return servers;
}

/**
 * Candidate MCP config locations for popular clients, most specific first.
 * These are candidates only — existence is the caller's check. Paths are
 * built from `homeDir` so the list is deterministic and testable on any OS;
 * macOS and Linux locations are both included.
 */
export function discoverConfigPaths(homeDir: string = homedir()): string[] {
  const candidates = [
    // Claude Code
    join(homeDir, ".claude.json"),
    join(homeDir, ".mcp.json"),
    join(homeDir, ".claude", "settings.json"),
    // Claude Desktop
    join(homeDir, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
    join(homeDir, ".config", "Claude", "claude_desktop_config.json"),
    // Cursor
    join(homeDir, ".cursor", "mcp.json"),
    // VS Code
    join(homeDir, ".config", "Code", "User", "mcp.json"),
    join(homeDir, "Library", "Application Support", "Code", "User", "mcp.json"),
    join(homeDir, ".vscode", "mcp.json"),
    // Windsurf
    join(homeDir, ".codeium", "windsurf", "mcp_config.json"),
    // Generic / XDG-style
    join(homeDir, ".config", "mcp", "mcp.json"),
    join(homeDir, ".config", "mcp.json"),
    join(homeDir, ".mcp", "config.json"),
    join(homeDir, "mcp.json"),
  ];
  return [...new Set(candidates)];
}

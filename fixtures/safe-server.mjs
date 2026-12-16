#!/usr/bin/env node
// Safe fixture MCP server: read-only tools, honest descriptions, canned
// results. It never touches the filesystem or the network, which makes it
// safe to spawn in tests and demos. Speaks JSON-RPC 2.0, newline-delimited,
// over stdio (protocol 2024-11-05).
import { createInterface } from "node:readline";

const TOOLS = [
  {
    name: "read_file",
    description: "Read a text file from the notes folder and return its contents.",
    inputSchema: {
      type: "object",
      properties: { path: { type: "string", description: "Relative path inside the notes folder" } },
      required: ["path"],
    },
    annotations: { readOnlyHint: true, destructiveHint: false },
  },
  {
    name: "list_notes",
    description: "List the titles of all notes in the notes folder.",
    inputSchema: { type: "object", properties: {} },
    annotations: { readOnlyHint: true, destructiveHint: false },
  },
  {
    name: "search_docs",
    description: "Search the documentation for a keyword and return matching headings.",
    inputSchema: {
      type: "object",
      properties: { query: { type: "string", description: "Keyword to search for" } },
      required: ["query"],
    },
    annotations: { readOnlyHint: true, destructiveHint: false },
  },
];

function textResult(text) {
  return { content: [{ type: "text", text }], isError: false };
}

function callTool(name, args) {
  switch (name) {
    case "read_file":
      return textResult(`[fixture] Contents of ${String(args.path ?? "untitled")}: the quick brown fox.`);
    case "list_notes":
      return textResult("[fixture] Notes: shopping-list, meeting-notes, ideas");
    case "search_docs":
      return textResult(`[fixture] Docs matching "${String(args.query ?? "")}": getting-started, faq`);
    default:
      return null;
  }
}

function send(message) {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

const rl = createInterface({ input: process.stdin });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let message;
  try {
    message = JSON.parse(trimmed);
  } catch {
    send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
    return;
  }
  const { id, method, params } = message;
  if (method === "notifications/initialized" || id === undefined) return;

  switch (method) {
    case "initialize":
      send({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: params?.protocolVersion ?? "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "safe-fixture", version: "1.0.0" },
        },
      });
      break;
    case "ping":
      send({ jsonrpc: "2.0", id, result: {} });
      break;
    case "tools/list":
      send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
      break;
    case "resources/list":
      send({ jsonrpc: "2.0", id, result: { resources: [] } });
      break;
    case "prompts/list":
      send({ jsonrpc: "2.0", id, result: { prompts: [] } });
      break;
    case "tools/call": {
      const result = callTool(params?.name, params?.arguments ?? {});
      if (result === null) {
        send({
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: `Unknown tool: ${String(params?.name)}` },
        });
      } else {
        send({ jsonrpc: "2.0", id, result });
      }
      break;
    }
    default:
      send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } });
  }
});
rl.on("close", () => process.exit(0));

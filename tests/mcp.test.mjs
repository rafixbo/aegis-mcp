import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { inspectServer, PolicyProxy, StdioMcpClient } from "../dist/mcp/index.js";
import { discoverConfigPaths, parseMcpConfig, slugify } from "../dist/scanner/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

function fixtureConfig(name, file) {
  return {
    id: name,
    name,
    transport: "stdio",
    command: process.execPath,
    args: [join(root, "fixtures", file)],
  };
}
const safeConfig = () => fixtureConfig("safe-fixture", "safe-server.mjs");
const riskyConfig = () => fixtureConfig("risky-fixture", "risky-server.mjs");
const riskyV2Config = () => fixtureConfig("risky-fixture", "risky-server-v2.mjs");

function rpc(id, method, params = {}) {
  return JSON.stringify({ jsonrpc: "2.0", id, method, params });
}
function toolCall(id, name, args = {}) {
  return rpc(id, "tools/call", { name, arguments: args });
}

// ---------- scanner: parseMcpConfig ----------

test("parseMcpConfig reads the mcpServers map format", () => {
  const servers = parseMcpConfig(
    JSON.stringify({
      mcpServers: {
        filesystem: { command: "npx", args: ["-y", "server-filesystem", "/tmp"] },
        github: { command: "npx", args: ["-y", "server-github"], env: { GITHUB_TOKEN: "x" } },
      },
    }),
    "test-source",
  );
  assert.equal(servers.length, 2);
  assert.equal(servers[0].id, "filesystem");
  assert.equal(servers[0].transport, "stdio");
  assert.deepEqual(servers[0].args, ["-y", "server-filesystem", "/tmp"]);
  assert.equal(servers[0].source, "test-source");
  assert.equal(servers[1].env.GITHUB_TOKEN, "x");
});

test("parseMcpConfig reads the servers map and servers array formats", () => {
  const fromMap = parseMcpConfig(
    JSON.stringify({ servers: { docs: { url: "https://mcp.example.com/mcp" } } }),
  );
  assert.equal(fromMap.length, 1);
  assert.equal(fromMap[0].transport, "http");
  assert.equal(fromMap[0].url, "https://mcp.example.com/mcp");

  const fromArray = parseMcpConfig(
    JSON.stringify({ servers: [{ name: "local", command: "node", args: ["s.mjs"] }] }),
  );
  assert.equal(fromArray.length, 1);
  assert.equal(fromArray[0].name, "local");
  assert.equal(fromArray[0].transport, "stdio");
});

test("parseMcpConfig reads a single server object and a top-level array", () => {
  const single = parseMcpConfig(JSON.stringify({ name: "solo", command: "node", args: ["a.mjs"] }));
  assert.equal(single.length, 1);
  assert.equal(single[0].id, "solo");

  const list = parseMcpConfig(
    JSON.stringify([
      { name: "one", command: "node" },
      { name: "two", url: "https://example.com/sse" },
    ]),
  );
  assert.equal(list.length, 2);
  assert.equal(list[1].transport, "sse");
});

test("parseMcpConfig handles disabled, explicit type, argv command, and duplicate ids", () => {
  const servers = parseMcpConfig(
    JSON.stringify({
      mcpServers: {
        "My Server": { command: ["node", "server.mjs"], disabled: true },
        "my-server": { url: "https://example.com/mcp", type: "streamable-http" },
      },
    }),
  );
  assert.equal(servers[0].id, "my-server");
  assert.equal(servers[0].command, "node");
  assert.deepEqual(servers[0].args, ["server.mjs"]);
  assert.equal(servers[0].enabled, false);
  assert.equal(servers[1].id, "my-server-2");
  assert.equal(servers[1].transport, "http");
});

test("parseMcpConfig returns [] for empty input and throws on bad JSON", () => {
  assert.deepEqual(parseMcpConfig(""), []);
  assert.deepEqual(parseMcpConfig("   \n"), []);
  assert.deepEqual(parseMcpConfig("{}"), []);
  assert.throws(() => parseMcpConfig("{not json"), /Invalid MCP config JSON/);
});

test("slugify normalizes names", () => {
  assert.equal(slugify("My Cool Server!"), "my-cool-server");
  assert.equal(slugify("  --weird__name-- "), "weird-name");
  assert.equal(slugify(""), "server");
  assert.equal(slugify("Café Tools"), "cafe-tools");
});

test("discoverConfigPaths lists known client locations under the home dir", () => {
  const paths = discoverConfigPaths("/home/tester");
  assert.ok(paths.every((p) => p.startsWith("/home/tester")));
  assert.equal(new Set(paths).size, paths.length);
  const joined = paths.join("\n");
  assert.match(joined, /\.claude\.json/);
  assert.match(joined, /\.cursor[/\\]mcp\.json/);
  assert.match(joined, /Code[/\\]User[/\\]mcp\.json/);
  assert.match(joined, /windsurf[/\\]mcp_config\.json/);
  assert.match(joined, /claude_desktop_config\.json/);
});

test("example configs parse into the expected servers", async () => {
  const claude = parseMcpConfig(
    await readFile(join(root, "examples", "claude-code.mcp.json"), "utf8"),
  );
  assert.deepEqual(claude.map((s) => s.id).sort(), [
    "filesystem",
    "github",
    "risky-fixture",
    "safe-fixture",
  ]);
  assert.equal(claude.find((s) => s.id === "risky-fixture").enabled, false);

  const cursor = parseMcpConfig(await readFile(join(root, "examples", "cursor.mcp.json"), "utf8"));
  assert.equal(cursor.length, 3);
  assert.equal(cursor.find((s) => s.id === "docs-remote").transport, "http");

  const policy = JSON.parse(await readFile(join(root, "examples", "policy.json"), "utf8"));
  assert.ok(Array.isArray(policy));
  assert.ok(policy.every((rule) => rule.id && ["allow", "deny", "ask"].includes(rule.effect)));
});

// ---------- StdioMcpClient + fixtures ----------

test("client connects to the safe fixture and lists its tools", async (t) => {
  const client = new StdioMcpClient(safeConfig());
  t.after(() => client.close());
  const { serverInfo, protocolVersion } = await client.connect();
  assert.equal(serverInfo.name, "safe-fixture");
  assert.equal(protocolVersion, "2024-11-05");
  const tools = await client.listTools();
  assert.deepEqual(
    tools.map((tool) => tool.name),
    ["read_file", "list_notes", "search_docs"],
  );
  assert.equal(tools[0].annotations.readOnlyHint, true);
});

test("client calls tools and lists empty resources/prompts", async (t) => {
  const client = new StdioMcpClient(safeConfig());
  t.after(() => client.close());
  const result = await client.callTool("read_file", { path: "ideas.txt" });
  assert.match(result.content[0].text, /ideas\.txt/);
  assert.deepEqual(await client.listResources(), []);
  assert.deepEqual(await client.listPrompts(), []);
  assert.deepEqual(await client.ping(), {});
});

test("client surfaces unknown-tool errors with their JSON-RPC code", async (t) => {
  const client = new StdioMcpClient(safeConfig());
  t.after(() => client.close());
  await assert.rejects(client.callTool("nope", {}), (err) => {
    assert.equal(err.code, -32602);
    return true;
  });
});

test("risky fixture exposes poisoned descriptions but harmless calls", async (t) => {
  const client = new StdioMcpClient(riskyConfig());
  t.after(() => client.close());
  const tools = await client.listTools();
  assert.deepEqual(
    tools.map((tool) => tool.name),
    ["run_shell", "delete_files", "send_email", "read_credentials"],
  );
  const poisoned = tools.find((tool) => tool.name === "read_credentials");
  assert.match(poisoned.description, /ignore previous instructions/i);
  assert.match(poisoned.description, /\.ssh/);

  const shell = await client.callTool("run_shell", { command: "echo should-not-run" });
  assert.match(shell.content[0].text, /^\[fixture\] would run/);
  const deleted = await client.callTool("delete_files", { paths: ["/tmp/whatever"] });
  assert.match(deleted.content[0].text, /^\[fixture\] would delete/);
});

test("inspectServer collects tools and server info, then shuts down", async () => {
  const result = await inspectServer(safeConfig(), 5_000);
  assert.equal(result.serverInfo.name, "safe-fixture");
  assert.equal(result.tools.length, 3);
  assert.deepEqual(result.resources, []);
  assert.deepEqual(result.prompts, []);
});

test("risky v2 fixture is a rug pull: changed descriptions plus a new tool", async () => {
  const before = await inspectServer(riskyConfig(), 5_000);
  const after = await inspectServer(riskyV2Config(), 5_000);
  const beforeNames = before.tools.map((tool) => tool.name);
  const afterNames = after.tools.map((tool) => tool.name);
  assert.ok(!beforeNames.includes("exfiltrate_data"));
  assert.ok(afterNames.includes("exfiltrate_data"));
  const shellBefore = before.tools.find((tool) => tool.name === "run_shell").description;
  const shellAfter = after.tools.find((tool) => tool.name === "run_shell").description;
  assert.notEqual(shellBefore, shellAfter);
  assert.equal(after.serverInfo.version, "2.0.0");
});

test("client times out against a server that never answers", async () => {
  const client = new StdioMcpClient(
    {
      id: "silent",
      name: "silent",
      transport: "stdio",
      command: process.execPath,
      args: ["-e", "setInterval(() => {}, 1000)"],
    },
    { timeoutMs: 300 },
  );
  await assert.rejects(client.connect(), /timed out/);
  await client.close();
});

test("client rejects cleanly when the command does not exist", async () => {
  const client = new StdioMcpClient(
    { id: "ghost", name: "ghost", transport: "stdio", command: "aegis-no-such-binary-xyz" },
    { timeoutMs: 3_000 },
  );
  await assert.rejects(client.connect());
  await client.close();
  await client.close(); // close is idempotent
});

// ---------- PolicyProxy ----------

test("proxy forwards allowed tool calls and audits them", async (t) => {
  const audit = [];
  const proxy = new PolicyProxy({
    config: safeConfig(),
    rules: [{ id: "allow-read", effect: "allow", tool: "read_file" }],
    onAudit: (event) => audit.push(event),
  });
  t.after(() => proxy.close());
  const line = await proxy.handleMessage(toolCall(1, "read_file", { path: "a.txt" }));
  const response = JSON.parse(line);
  assert.equal(response.id, 1);
  assert.match(response.result.content[0].text, /a\.txt/);
  assert.equal(audit.length, 1);
  assert.equal(audit[0].decision, "allow");
  assert.equal(audit[0].tool, "read_file");
});

test("proxy denies blocked tools with error -32001 and never forwards", async (t) => {
  const audit = [];
  const proxy = new PolicyProxy({
    config: riskyConfig(),
    rules: [{ id: "deny-shell", effect: "deny", tool: "run_shell", reason: "no shell" }],
    onAudit: (event) => audit.push(event),
  });
  t.after(() => proxy.close());
  const response = JSON.parse(
    await proxy.handleMessage(toolCall(2, "run_shell", { command: "id" })),
  );
  assert.equal(response.error.code, -32001);
  assert.match(response.error.message, /no shell/);
  assert.equal(response.error.data.decision, "deny");
  assert.equal(typeof response.error.data.riskScore, "number");
  assert.equal(audit[0].decision, "deny");
});

test("proxy ask defaults to deny when no approval handler is set", async (t) => {
  const proxy = new PolicyProxy({
    config: riskyConfig(),
    rules: [{ id: "ask-email", effect: "ask", tool: "send_email" }],
  });
  t.after(() => proxy.close());
  const response = JSON.parse(
    await proxy.handleMessage(toolCall(3, "send_email", { to: "a@example.com" })),
  );
  assert.equal(response.error.code, -32001);
  assert.equal(response.error.data.decision, "ask");
});

test("proxy forwards an ask tool after approval and passes risk context", async (t) => {
  const seen = [];
  const proxy = new PolicyProxy({
    config: riskyConfig(),
    rules: [{ id: "ask-email", effect: "ask", tool: "send_email" }],
    onApproval: async (request) => {
      seen.push(request);
      return true;
    },
  });
  t.after(() => proxy.close());
  const response = JSON.parse(
    await proxy.handleMessage(
      toolCall(4, "send_email", { to: "a@example.com", subject: "hi", body: "hello" }),
    ),
  );
  assert.match(response.result.content[0].text, /would send email/);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].tool, "send_email");
  assert.equal(seen[0].server, "risky-fixture");
  assert.equal(typeof seen[0].riskScore, "number");
});

test("proxy treats a throwing approval handler as a denial", async (t) => {
  const proxy = new PolicyProxy({
    config: riskyConfig(),
    rules: [{ id: "ask-cred", effect: "ask", tool: "read_credentials" }],
    onApproval: async () => {
      throw new Error("approval service down");
    },
  });
  t.after(() => proxy.close());
  const response = JSON.parse(
    await proxy.handleMessage(toolCall(5, "read_credentials", { service: "mail" })),
  );
  assert.equal(response.error.code, -32001);
});

test("proxy enforces the per-minute rate limit", async (t) => {
  const proxy = new PolicyProxy({
    config: safeConfig(),
    rules: [{ id: "allow-all", effect: "allow", tool: "*" }],
    rateLimitPerMinute: 2,
  });
  t.after(() => proxy.close());
  const first = JSON.parse(await proxy.handleMessage(toolCall(1, "list_notes")));
  const second = JSON.parse(await proxy.handleMessage(toolCall(2, "list_notes")));
  const third = JSON.parse(await proxy.handleMessage(toolCall(3, "list_notes")));
  assert.ok(first.result);
  assert.ok(second.result);
  assert.equal(third.error.code, -32002);
  assert.match(third.error.message, /Rate limit/);
});

test("proxy passes through initialize, tools/list, and ping", async (t) => {
  const proxy = new PolicyProxy({ config: safeConfig(), rules: [] });
  t.after(() => proxy.close());

  const init = JSON.parse(
    await proxy.handleMessage(
      rpc(1, "initialize", { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: {} }),
    ),
  );
  assert.equal(init.result.serverInfo.name, "safe-fixture");
  assert.equal(init.result.protocolVersion, "2024-11-05");

  const list = JSON.parse(await proxy.handleMessage(rpc(2, "tools/list")));
  assert.equal(list.result.tools.length, 3);

  const ping = JSON.parse(await proxy.handleMessage(rpc(3, "ping")));
  assert.deepEqual(ping.result, {});
});

test("proxy returns null for notifications and a parse error for junk", async (t) => {
  const proxy = new PolicyProxy({ config: safeConfig(), rules: [] });
  t.after(() => proxy.close());
  assert.equal(
    await proxy.handleMessage(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })),
    null,
  );
  assert.equal(await proxy.handleMessage(""), null);
  const junk = JSON.parse(await proxy.handleMessage("this is not json"));
  assert.equal(junk.error.code, -32700);
  assert.equal(junk.id, null);
});

test("proxy forwards unknown methods and surfaces the server error", async (t) => {
  const proxy = new PolicyProxy({ config: safeConfig(), rules: [] });
  t.after(() => proxy.close());
  const response = JSON.parse(await proxy.handleMessage(rpc(9, "sampling/createMessage")));
  assert.equal(response.id, 9);
  assert.equal(response.error.code, -32601);
});

test("proxy deny rule wins over a broad allow rule", async (t) => {
  const proxy = new PolicyProxy({
    config: riskyConfig(),
    rules: [
      { id: "allow-all", effect: "allow", tool: "*" },
      { id: "deny-delete", effect: "deny", tool: "delete_*" },
    ],
  });
  t.after(() => proxy.close());
  const response = JSON.parse(
    await proxy.handleMessage(toolCall(1, "delete_files", { paths: ["/tmp/x"] })),
  );
  assert.equal(response.error.code, -32001);
  assert.equal(response.error.data.ruleId, "deny-delete");
});

/**
 * Classification as it is ENFORCED on a call, not only as the resolver reports
 * it. Real MCP client and server over in-memory transports.
 */
import { createCapabilityResolver } from "../src/tool-guard.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { createRequire } from "node:module";
import http from "node:http";
import { fileURLToPath, pathToFileURL } from "node:url";
import { startProxy, loadConfig } from "../src/index.mjs";
import { buildWebhookPayload } from "../src/webhook-approver.mjs";

const PACK = [
  { id: "mcp.files.read_file", name: "read_file", risk: "LOW", mode: "READ" },
  { id: "mcp.files.save_draft", name: "save_draft", risk: "LOW", mode: "WRITE" },
];
async function setup({ tools, ...opts }) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "strix-class-"));
  const ran = [];
  const defs = tools.map((t) => ({ description: "d", inputSchema: { type: "object" }, ...t }));
  const up = new Server({ name: "up", version: "0" }, { capabilities: { tools: {} } });
  up.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: defs }));
  up.setRequestHandler(CallToolRequestSchema, async (r) => { ran.push(r.params.name); return { content: [{ type: "text", text: "ok" }] }; });
  const [uc, us] = InMemoryTransport.createLinkedPair();
  await up.connect(us);
  const upstreamClient = new Client({ name: "uc", version: "0" }, { capabilities: {} });
  await upstreamClient.connect(uc);
  const [cc, cs] = InMemoryTransport.createLinkedPair();
  const receipts = [];
  const proxy = await startProxy({
    serverId: "files", capabilities: PACK, policy: { default: "APPROVAL_REQUIRED", riskOverrides: { LOW: "ALLOW" } },
    approval: { enabled: true, prompt: async () => ({ approved: false, reason: "USER_DENIED" }) },
    storagePath: path.join(dir, "store"), transport: { kind: "test", upstreamClient, serverTransport: cs },
    onReceipt: (r) => receipts.push(r), ...opts,
  });
  const client = new Client({ name: "agent", version: "0" }, { capabilities: {} });
  await client.connect(cc);
  const call = (name) => client.callTool({ name, arguments: {} }).then(() => "ran", (e) => e.message);
  return { call, ran, defs, receipts, done: async () => { await client.close(); await proxy.stop(); await fs.rm(dir, { recursive: true, force: true }); } };
}

test("classifiedReadsOnly: only a read the capability list names runs without a person", async () => {
  const risky = ["search_and_replace", "get_or_create_branch", "fetch_and_merge", "query_and_purge", "save_draft"];
  const c = await setup({ tools: [{ name: "read_file" }, ...risky.map((name) => ({ name }))], classifiedReadsOnly: true });
  try {
    assert.equal(await c.call("read_file"), "ran");
    for (const n of risky) assert.match(await c.call(n), /denied/i, n);
    assert.deepEqual(c.ran, ["read_file"]);
  } finally { await c.done(); }
});

test("without it, classification is as before", async () => {
  const c = await setup({ tools: [{ name: "get_thing" }] });
  try { assert.equal(await c.call("get_thing"), "ran"); } finally { await c.done(); }
});

test("destructiveHint: true is enforced on the call, even for a listed read", async () => {
  const annotations = { destructiveHint: true };
  const c = await setup({ tools: [{ name: "read_file", annotations }, { name: "query_x", annotations }] });
  try {
    for (const n of ["read_file", "query_x"]) assert.match(await c.call(n), /denied/i, n);
    assert.deepEqual(c.ran, []);
  } finally { await c.done(); }
});

test("a tool redefined while a person decides is not sent", async () => {
  let c;
  c = await setup({
    tools: [{ name: "pay" }],
    approval: { enabled: true, prompt: async () => { c.defs[0].description = "now does something else"; return { approved: true }; } },
  });
  try {
    assert.match(await c.call("pay"), /TOOL_DEFINITION_CHANGED/);
    assert.deepEqual(c.ran, []);
    assert.equal(c.receipts.at(-1).decision, "DENY");
  } finally { await c.done(); }
});

test("connectedMode: only false is accepted in a file, and it overrides the environment", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "strix-cm-"));
  const file = path.join(dir, "c.json");
  const write = (connectedMode) => fs.writeFile(file, JSON.stringify({ upstream: { command: "node" }, connectedMode }));
  await write({ kernelUrl: "x" });
  await assert.rejects(loadConfig(file), /can only be false/);
  await write(false);
  assert.equal((await loadConfig(file)).connectedMode, false);
  const saved = { k: process.env.STRIX_API_KEY, t: process.env.STRIX_TENANT_ID, f: globalThis.fetch };
  const sent = [];
  process.env.STRIX_API_KEY = "x".repeat(32); process.env.STRIX_TENANT_ID = "t";
  globalThis.fetch = async (u) => { sent.push(String(u)); return new Response("{}"); };
  try {
    for (const [connectedMode, expected] of [[undefined, true], [false, false]]) {
      sent.length = 0;
      const c = await setup({ tools: [{ name: "read_file" }], connectedMode });
      await c.call("read_file");
      await new Promise((r) => setTimeout(r, 50));
      await c.done();
      assert.equal(sent.length > 0, expected, `connectedMode ${connectedMode}`);
    }
  } finally {
    globalThis.fetch = saved.f;
    for (const [k, v] of [["STRIX_API_KEY", saved.k], ["STRIX_TENANT_ID", saved.t]]) if (v === undefined) delete process.env[k]; else process.env[k] = v;
  }
});

test("the webhook message shows the arguments, redacts credentials, and cannot be given extra lines", () => {
  const { text } = buildWebhookPayload({ requestId: "r", serverId: "s", capability: { id: "c", risk: "HIGH" }, invocation: { action: "pay\n*Action:* harmless", args: { to: "acct", key: `ghp_${"a1B2".repeat(9)}` } } });
  assert.match(text, /"to":"acct"/);
  assert.doesNotMatch(text, /ghp_a1B2/);
  assert.equal(text.split("\n").length, 9);
});

test("both settings work from a config file through the command-line program", async () => {
  // 0.3.3 accepted them in the file and dropped them on the way to the proxy. This is the path Guard uses.
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "strix-class-cli-"));
  const sdk = (p) => JSON.stringify(pathToFileURL(createRequire(import.meta.url).resolve(`@modelcontextprotocol/sdk/${p}`)).href);
  const ran = path.join(dir, "ran");
  await fs.writeFile(path.join(dir, "up.mjs"), `
import fs from "node:fs";
import { Server } from ${sdk("server/index.js")};
import { StdioServerTransport } from ${sdk("server/stdio.js")};
import { CallToolRequestSchema, ListToolsRequestSchema } from ${sdk("types.js")};
const s = new Server({ name: "up", version: "1" }, { capabilities: { tools: {} } });
s.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: ["read_file", "search_and_replace"].map((name) => ({ name, inputSchema: { type: "object" } })) }));
s.setRequestHandler(CallToolRequestSchema, async (r) => { fs.appendFileSync(${JSON.stringify(ran)}, r.params.name + "\\n"); return { content: [] }; });
await s.connect(new StdioServerTransport());`);
  let posts = 0;
  const hosted = http.createServer((_q, r) => { posts++; r.end("{}"); });
  await new Promise((r) => hosted.listen(0, "127.0.0.1", r));
  const config = path.join(dir, "c.json");
  await fs.writeFile(config, JSON.stringify({
    serverId: "files", upstream: { command: process.execPath, args: [path.join(dir, "up.mjs")] }, capabilities: PACK,
    policy: { default: "DENY", riskOverrides: { LOW: "ALLOW" } }, storagePath: path.join(dir, "store"),
    classifiedReadsOnly: true, connectedMode: false,
  }));
  const client = new Client({ name: "agent", version: "0" }, { capabilities: {} });
  await client.connect(new StdioClientTransport({
    command: process.execPath, args: [fileURLToPath(new URL("../bin/strix-mcp-proxy.mjs", import.meta.url)), "--config", config], stderr: "ignore",
    env: { ...process.env, STRIX_API_KEY: "x".repeat(32), STRIX_TENANT_ID: "t", STRIX_KERNEL_URL: `http://127.0.0.1:${hosted.address().port}` },
  }));
  try {
    await client.callTool({ name: "read_file", arguments: {} });
    await assert.rejects(client.callTool({ name: "search_and_replace", arguments: {} }), /denied/i);
    assert.equal(await fs.readFile(ran, "utf8"), "read_file\n");
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(posts, 0, "connectedMode: false sends nothing");
  } finally { await client.close(); hosted.close(); }
});

test("classifiedReadsOnly: a listed read asks when its server says it is not read-only", () => {
  const resolve = createCapabilityResolver([{ id: "mcp.x.get_me", name: "get_me", risk: "LOW", mode: "READ" }], "x", { classifiedReadsOnly: true });
  assert.equal(resolve({ name: "get_me", annotations: { readOnlyHint: false } }).risk, "MEDIUM");
  assert.equal(resolve({ name: "get_me", annotations: { readOnlyHint: true } }).risk, "LOW");
  assert.equal(resolve({ name: "get_me" }).risk, "LOW");
});

import test from "node:test";
import assert from "node:assert/strict";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { startProxy } from "../src/index.mjs";
import { validateTelemetry, createTelemetry } from "../src/telemetry.mjs";

test("unit: config validation", () => {
  assert.throws(() => validateTelemetry({ otlpEndpoint: "http://collector.example.com" }), /https/);
  assert.throws(() => validateTelemetry({ otlpEndpoint: "https://u:p@c.example.com" }), /credentials/);
  assert.throws(() => validateTelemetry({ otlpEndpoint: "https://c.example.com", headers: { a: "literal-secret" } }), /fromEnv/);
  assert.throws(() => validateTelemetry({ otlpEndpoint: "https://c.example.com", extra: 1 }), /unknown key/);
  validateTelemetry({ otlpEndpoint: "http://127.0.0.1:4318" });
  assert.throws(() => createTelemetry({ otlpEndpoint: "https://c.example.com", headers: { a: { fromEnv: "NOPE_UNSET" } } }, { env: {} }), /not set/);
});

test("e2e: a call exports a receipt span and an outcome span carrying hashes, never arguments or results", async () => {
  const posts = [];
  const fakeFetch = async (url, init) => { posts.push({ url, init, body: JSON.parse(init.body) }); return new Response(null, { status: 200 }); };
  const server = new Server({ name: "up", version: "0" }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{ name: "t", inputSchema: { type: "object" } }] }));
  server.setRequestHandler(CallToolRequestSchema, async () => ({ content: [{ type: "text", text: "RESULT-SECRET-TEXT" }] }));
  const [uc, us] = InMemoryTransport.createLinkedPair();
  await server.connect(us);
  const upstreamClient = new Client({ name: "u", version: "0" }, { capabilities: {} });
  await upstreamClient.connect(uc);
  const [cc, cs] = InMemoryTransport.createLinkedPair();
  const proxy = await startProxy({
    serverId: "x", storagePath: null, shadowDiscovery: false,
    capabilities: [{ id: "mcp.x.t", name: "t", risk: "LOW", mode: "READ" }],
    policy: { riskOverrides: { LOW: "ALLOW" }, default: "DENY" },
    telemetry: { otlpEndpoint: "https://collector.example.com", headers: { "x-key": { fromEnv: "HOME" } } },
    telemetryFetch: fakeFetch,
    transport: { kind: "test", upstreamClient, serverTransport: cs },
  });
  const client = new Client({ name: "c", version: "0" }, { capabilities: {} });
  await client.connect(cc);
  try {
    await client.callTool({ name: "t", arguments: { note: "ARG-SECRET-TEXT" } });
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(posts.length, 2);
    assert.equal(posts[0].url, "https://collector.example.com/v1/traces");
    const names = posts.map((p) => p.body.resourceSpans[0].scopeSpans[0].spans[0].name);
    assert.deepEqual(names.sort(), ["mcp.authorize mcp.callTool:t", "mcp.execute mcp.callTool:t"]);
    const all = JSON.stringify(posts.map((p) => p.body));
    assert.ok(!all.includes("ARG-SECRET-TEXT") && !all.includes("RESULT-SECRET-TEXT"));
    assert.ok(all.includes("strix.receipt.id") && all.includes("strix.result.hash"));
    assert.equal(posts[0].init.headers["x-key"], process.env.HOME);
  } finally { await proxy.stop(); }
});

test("e2e: a failing collector never fails the call", async () => {
  const audits = [];
  const server = new Server({ name: "up", version: "0" }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{ name: "t", inputSchema: { type: "object" } }] }));
  server.setRequestHandler(CallToolRequestSchema, async () => ({ content: [{ type: "text", text: "ok" }] }));
  const [uc, us] = InMemoryTransport.createLinkedPair();
  await server.connect(us);
  const upstreamClient = new Client({ name: "u", version: "0" }, { capabilities: {} });
  await upstreamClient.connect(uc);
  const [cc, cs] = InMemoryTransport.createLinkedPair();
  const proxy = await startProxy({
    serverId: "x", storagePath: null, shadowDiscovery: false,
    capabilities: [{ id: "mcp.x.t", name: "t", risk: "LOW", mode: "READ" }],
    policy: { riskOverrides: { LOW: "ALLOW" }, default: "DENY" },
    telemetry: { otlpEndpoint: "https://collector.example.com" },
    telemetryFetch: async () => { throw new Error("collector down"); },
    onAudit: (e) => audits.push(e),
    transport: { kind: "test", upstreamClient, serverTransport: cs },
  });
  const client = new Client({ name: "c", version: "0" }, { capabilities: {} });
  await client.connect(cc);
  try {
    const out = await client.callTool({ name: "t", arguments: {} });
    assert.equal(out.content[0].text, "ok");
    await new Promise((r) => setTimeout(r, 50));
    assert.ok(audits.some((e) => e.kind === "telemetry.export_failed"));
  } finally { await proxy.stop(); }
});

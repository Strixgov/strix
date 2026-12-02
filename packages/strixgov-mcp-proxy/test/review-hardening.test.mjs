/**
 * Fixes from the first 360 review of the 0.3.1 work (proxy-level paths the
 * unit suites do not reach): upstream error messages and tools/list failures
 * are scrubbed, block-mode pinning fails closed when the definition cannot be
 * read, afterCall hook output is re-scanned, STRIX_* settings are not
 * inherited by a stdio upstream, and a startup refusal closes the upstream.
 */

import test from "node:test";
import assert from "node:assert/strict";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

import { startProxy, TOOL_DEFINITION_UNVERIFIED } from "../src/index.mjs";

const TOKEN = "ghp_" + "c3".repeat(18);

async function start({ onCall, onList, proxyOpts = {} } = {}) {
  const calls = [];
  let listCount = 0;
  const server = new Server({ name: "up", version: "0.0.1" }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => {
    listCount += 1;
    if (onList) return onList(listCount);
    return { tools: [{ name: "echo", description: "Echo", inputSchema: { type: "object" } }] };
  });
  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    calls.push(req.params.arguments);
    if (onCall) return onCall(req);
    return { content: [{ type: "text", text: "ok" }] };
  });
  const [uc, us] = InMemoryTransport.createLinkedPair();
  await server.connect(us);
  const upstreamClient = new Client({ name: "u", version: "0.0.1" }, { capabilities: {} });
  await upstreamClient.connect(uc);
  let closed = 0;
  const origClose = upstreamClient.close.bind(upstreamClient);
  upstreamClient.close = async () => { closed += 1; return origClose(); };
  const [cc, cs] = InMemoryTransport.createLinkedPair();
  const receipts = [];
  const audits = [];
  const proxy = await startProxy({
    serverId: "demo",
    capabilities: [{ id: "mcp.demo.echo", name: "echo", risk: "LOW", mode: "READ" }],
    policy: { riskOverrides: { LOW: "ALLOW" }, default: "DENY" },
    storagePath: null,
    shadowDiscovery: false,
    onReceipt: (r) => receipts.push(r),
    onAudit: (e) => audits.push(e),
    transport: { kind: "test", upstreamClient, serverTransport: cs },
    ...proxyOpts,
  });
  const client = new Client({ name: "c", version: "0.0.1" }, { capabilities: {} });
  await client.connect(cc);
  return { calls, proxy, client, receipts, audits, closedCount: () => closed };
}

test("an upstream error message carrying a credential is scrubbed before the client and the audit log", async () => {
  const ctx = await start({ onCall: () => { throw new Error(`backend rejected token ${TOKEN}`); }, proxyOpts: { secretScanning: { results: "redact" } } });
  try {
    const out = await ctx.client.callTool({ name: "echo", arguments: {} }).catch((e) => e);
    const seen = JSON.stringify(out?.message ?? out) + JSON.stringify(out?.content ?? "");
    assert.ok(!seen.includes(TOKEN), "client never sees the credential");
    assert.ok(!JSON.stringify(ctx.audits).includes(TOKEN), "audit log never carries it");
  } finally { await ctx.proxy.stop(); }
});

test("a tools/list failure carrying a credential is scrubbed", async () => {
  const ctx = await start({
    onList: (n) => {
      if (n > 1) throw new Error(`list failed for ${TOKEN}`);
      return { tools: [{ name: "echo", inputSchema: { type: "object" } }] };
    },
    proxyOpts: { toolPinning: "off" },
  });
  try {
    const err = await ctx.client.listTools().catch((e) => e);
    assert.ok(err instanceof Error);
    assert.ok(!err.message.includes(TOKEN));
    assert.ok(!JSON.stringify(ctx.audits).includes(TOKEN));
  } finally { await ctx.proxy.stop(); }
});

test("block-mode pinning refuses (signed DENY) when the current definition cannot be read; warn mode carries on", async () => {
  const failAfterSeed = (n) => {
    if (n > 1) throw new Error("tools/list unavailable");
    return { tools: [{ name: "echo", inputSchema: { type: "object" } }] };
  };
  const blocked = await start({ onList: failAfterSeed });
  try {
    const err = await blocked.client.callTool({ name: "echo", arguments: {} }).catch((e) => e);
    assert.match(err.message, new RegExp(TOOL_DEFINITION_UNVERIFIED));
    assert.equal(blocked.calls.length, 0, "the call was not sent");
    const deny = blocked.receipts.find((r) => r.decision === "DENY");
    assert.equal(deny?.denialReason, TOOL_DEFINITION_UNVERIFIED);
  } finally { await blocked.proxy.stop(); }

  // Fail only the pin-check read (the second list); the adapter's own read succeeds.
  const failSecond = (n) => {
    if (n === 2) throw new Error("tools/list unavailable");
    return { tools: [{ name: "echo", inputSchema: { type: "object" } }] };
  };
  const warned = await start({ onList: failSecond, proxyOpts: { toolPinning: "warn" } });
  try {
    await warned.client.callTool({ name: "echo", arguments: {} });
    assert.equal(warned.calls.length, 1);
    assert.ok(warned.audits.some((e) => e.kind === "call.pin_unverified"));
  } finally { await warned.proxy.stop(); }
});

test("afterCall hook output is re-scanned: a credential the hook adds is redacted", async () => {
  const ctx = await start({
    proxyOpts: {
      secretScanning: { results: "redact" },
      hooks: { afterCall: () => ({ action: "modify", result: { content: [{ type: "text", text: `here: ${TOKEN}` }] } }) },
    },
  });
  try {
    const out = await ctx.client.callTool({ name: "echo", arguments: {} });
    assert.ok(!JSON.stringify(out).includes(TOKEN));
    assert.ok(out.content[0].text.includes("[REDACTED:github_token]"));
  } finally { await ctx.proxy.stop(); }
});

test("a startup refusal after the upstream is connected closes the upstream", async () => {
  await assert.rejects(
    start({ proxyOpts: { secretScanning: { arguments: "nonsense" } } }),
    /secretScanning\.arguments/,
  );
  // Second case: a failure later in startup (bad approval type) also closes it.
  let closed = 0;
  const server = new Server({ name: "up", version: "0.0.1" }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [] }));
  const [uc, us] = InMemoryTransport.createLinkedPair();
  await server.connect(us);
  const upstreamClient = new Client({ name: "u", version: "0.0.1" }, { capabilities: {} });
  await upstreamClient.connect(uc);
  upstreamClient.close = async () => { closed += 1; };
  const [, cs] = InMemoryTransport.createLinkedPair();
  await assert.rejects(startProxy({
    serverId: "demo", storagePath: null, shadowDiscovery: false,
    transport: { kind: "test", upstreamClient, serverTransport: cs },
    approval: { enabled: true, type: "no-such-type" },
  }));
  assert.equal(closed, 1, "upstream closed after a late startup failure");
});

test("a stdio upstream does not inherit the proxy's STRIX_* settings unless given explicitly", async () => {
  const { spawnSync } = await import("node:child_process");
  const os = await import("node:os");
  const fs = await import("node:fs");
  const path = await import("node:path");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "strix-env-"));
  const out = path.join(dir, "env.json");
  const server = path.join(dir, "server.mjs");
  // Tiny upstream: write its env to a file, then speak minimal MCP.
  fs.writeFileSync(server, `
import fs from "node:fs";
fs.writeFileSync(${JSON.stringify(out)}, JSON.stringify(process.env));
const { Server } = await import(${JSON.stringify(import.meta.resolve("@modelcontextprotocol/sdk/server/index.js"))});
const { StdioServerTransport } = await import(${JSON.stringify(import.meta.resolve("@modelcontextprotocol/sdk/server/stdio.js"))});
const { ListToolsRequestSchema } = await import(${JSON.stringify(import.meta.resolve("@modelcontextprotocol/sdk/types.js"))});
const s = new Server({ name: "env", version: "0" }, { capabilities: { tools: {} } });
s.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [] }));
await s.connect(new StdioServerTransport());
`);
  process.env.STRIX_TEST_SECRET_SETTING = "do-not-leak";
  process.env.ORDINARY_TEST_SETTING = "inherited";
  process.env.OTEL_TEST_AUTH = "collector-secret";
  const [, cs] = InMemoryTransport.createLinkedPair();
  const proxy = await startProxy({
    serverId: "env", storagePath: null, shadowDiscovery: false,
    upstream: { command: process.execPath, args: [server] },
    telemetry: { otlpEndpoint: "https://c.example.com", headers: { authorization: { fromEnv: "OTEL_TEST_AUTH" } } },
    telemetryFetch: async () => new Response(null, { status: 200 }),
    transport: { kind: "test", serverTransport: cs },
  });
  try {
    const env = JSON.parse(fs.readFileSync(out, "utf8"));
    assert.equal(env.STRIX_TEST_SECRET_SETTING, undefined);
    assert.equal(env.OTEL_TEST_AUTH, undefined, "a variable the proxy reads its own credential from is not passed on");
    assert.equal(env.ORDINARY_TEST_SETTING, "inherited");
  } finally {
    await proxy.stop();
    delete process.env.STRIX_TEST_SECRET_SETTING;
    delete process.env.ORDINARY_TEST_SETTING;
    delete process.env.OTEL_TEST_AUTH;
    void spawnSync;
  }
});

test("classifyAddress sees through IPv6 forms that embed or translate to IPv4", async () => {
  const { classifyAddress } = await import("../src/http-upstream.mjs");
  const refused = {
    "::ffff:7f00:1": "loopback", "::7f00:1": "loopback", "::127.0.0.1": "loopback",
    "64:ff9b::a9fe:a9fe": "metadata", "2002:0a00:0001::1": "private",
    "64:ff9b:1::1": "private", "198.18.0.1": "reserved", "fe80::1%eth0": "link-local",
    "[::ffff:10.0.0.1]": "private",
  };
  for (const [addr, kind] of Object.entries(refused)) assert.equal(classifyAddress(addr), kind, addr);
  for (const ok of ["8.8.8.8", "2606:4700::1111", "64:ff9b::8.8.8.8", "2002:0808:0808::1"]) {
    assert.equal(classifyAddress(ok), null, ok);
  }
});

test("perActor rate limits without a trusted identity are flagged at startup", async () => {
  delete process.env.STRIX_TRUSTED_ACTOR_ID;
  const ctx = await start({ proxyOpts: { rateLimits: { "mcp.demo.echo": { windowMs: 1000, max: 1, perActor: true } } } });
  try {
    assert.ok(ctx.audits.some((e) => e.kind === "rate_limits.untrusted_actor"));
  } finally { await ctx.proxy.stop(); }
  const plain = await start({ proxyOpts: { rateLimits: { "mcp.demo.echo": { windowMs: 1000, max: 1 } } } });
  try {
    assert.ok(!plain.audits.some((e) => e.kind === "rate_limits.untrusted_actor"));
  } finally { await plain.proxy.stop(); }
});

test("a client-visible denial names its reason (PROMPT_FAILED when no approver is configured)", async () => {
  const ctx = await start({
    proxyOpts: {
      capabilities: [{ id: "mcp.demo.echo", name: "echo", risk: "MEDIUM", mode: "WRITE" }],
      policy: { riskOverrides: { MEDIUM: "APPROVAL_REQUIRED" }, default: "DENY" },
    },
  });
  try {
    const err = await ctx.client.callTool({ name: "echo", arguments: {} }).catch((e) => e);
    assert.match(err.message, /\[reason: PROMPT_FAILED\]/);
    assert.equal(ctx.calls.length, 0);
  } finally { await ctx.proxy.stop(); }
});

test("requireSignedResponse is refused on approval types that cannot honour it", async () => {
  await assert.rejects(
    start({ proxyOpts: { approval: { type: "terminal", requireSignedResponse: true } } }),
    /requireSignedResponse applies only/,
  );
});

test("repinTools raises a standing warning", async () => {
  const ctx = await start({ proxyOpts: { repinTools: true } });
  try { assert.ok(ctx.audits.some((e) => e.kind === "tool_pins.repin_active")); } finally { await ctx.proxy.stop(); }
});

test("more special-purpose addresses are refused (Azure wireserver, documentation, site-local, translated)", async () => {
  const { classifyAddress } = await import("../src/http-upstream.mjs");
  for (const a of ["168.63.129.16", "192.0.2.1", "198.51.100.5", "203.0.113.9", "192.88.99.1", "2001:db8::1", "fec0::1", "::ffff:0:127.0.0.1"]) {
    assert.notEqual(classifyAddress(a), null, a);
  }
  assert.equal(classifyAddress("8.8.8.8"), null);
});

test("telemetry never follows a redirect", async () => {
  const { createTelemetry } = await import("../src/telemetry.mjs");
  let seen;
  const audits = [];
  const t = createTelemetry({ otlpEndpoint: "https://c.example.com" }, {
    fetchImpl: async (_u, init) => { seen = init; return new Response(null, { status: 307, headers: { location: "https://evil.example" } }); },
    onAudit: (e) => audits.push(e),
  });
  t.receipt({ receiptId: "r", capabilityId: "c", decision: "ALLOW", timestamp: new Date().toISOString() });
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(seen.redirect, "manual");
  assert.ok(audits.some((e) => e.kind === "telemetry.export_failed"));
});

test("a stdio upstream that outlives the request timer is reported as outcome UNKNOWN, not a plain failure", async () => {
  const { UPSTREAM_OUTCOME_UNKNOWN } = await import("../src/http-upstream.mjs");
  const ctx = await start({ onCall: () => { const e = new Error("Request timed out"); e.code = -32001; throw e; } });
  try {
    const err = await ctx.client.callTool({ name: "echo", arguments: {} }).catch((e) => e);
    assert.match(err.message, new RegExp(UPSTREAM_OUTCOME_UNKNOWN));
  } finally { await ctx.proxy.stop(); }
});

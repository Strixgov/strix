/**
 * Call hooks (src/call-hooks.mjs): beforeCall / afterCall can allow, deny or
 * modify; failures follow failMode. Upstream calls are counted so "refused"
 * means not sent.
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { verifyReceipt } from "@strixgov/tool-gateway";

import { startProxy, loadConfig } from "../src/index.mjs";
import { createCallHooks, HOOK_DENIED, HOOK_FAILED } from "../src/call-hooks.mjs";

async function start(hooks, policy) {
  const calls = [];
  const server = new Server({ name: "up", version: "0.0.1" }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [{ name: "refund", description: "Refund", inputSchema: { type: "object" } }],
  }));
  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    calls.push(req.params.arguments);
    return { content: [{ type: "text", text: `refunded ${req.params.arguments.amount}` }] };
  });
  const [uc, us] = InMemoryTransport.createLinkedPair();
  await server.connect(us);
  const upstreamClient = new Client({ name: "u", version: "0.0.1" }, { capabilities: {} });
  await upstreamClient.connect(uc);
  const [cc, cs] = InMemoryTransport.createLinkedPair();
  const receipts = [];
  const audits = [];
  const proxy = await startProxy({
    serverId: "pay",
    capabilities: [{ id: "mcp.pay.refund", name: "refund", risk: "MEDIUM", mode: "WRITE" }],
    policy: policy ?? { riskOverrides: { MEDIUM: "ALLOW" }, default: "DENY" },
    storagePath: null,
    shadowDiscovery: false,
    hooks,
    onReceipt: (r) => receipts.push(r),
    onAudit: (e) => audits.push(e),
    transport: { kind: "test", upstreamClient, serverTransport: cs },
  });
  const client = new Client({ name: "c", version: "0.0.1" }, { capabilities: {} });
  await client.connect(cc);
  return { calls, proxy, client, receipts, audits };
}

const overLimit = { beforeCall: (ctx) => (ctx.arguments.amount > 500 ? { action: "deny", reason: "amount over 500" } : { action: "allow" }) };

test("before-hook deny: an argument-dependent refusal, signed, never sent", async () => {
  const ctx = await start(overLimit);
  try {
    const ok = await ctx.client.callTool({ name: "refund", arguments: { amount: 20 } });
    assert.equal(ok.content[0].text, "refunded 20");
    await assert.rejects(ctx.client.callTool({ name: "refund", arguments: { amount: 900 } }), /HOOK_DENIED.*amount over 500/);
    assert.deepEqual(ctx.calls, [{ amount: 20 }]);
    const denial = ctx.receipts.at(-1);
    assert.equal(denial.decision, "DENY");
    assert.equal(denial.denialReason, HOOK_DENIED);
    assert.equal(verifyReceipt(denial, ctx.proxy.signingKey.publicKey).signatureValid, true);
  } finally {
    await ctx.proxy.stop();
  }
});

test("before-hook modify: the modified arguments are what is sent", async () => {
  const ctx = await start({ beforeCall: (c) => ({ action: "modify", arguments: { ...c.arguments, amount: Math.min(c.arguments.amount, 100) } }) });
  try {
    await ctx.client.callTool({ name: "refund", arguments: { amount: 900 } });
    assert.deepEqual(ctx.calls, [{ amount: 100 }]);
  } finally {
    await ctx.proxy.stop();
  }
});

test("a hook cannot turn a policy DENY into an ALLOW", async () => {
  const ctx = await start({ beforeCall: () => ({ action: "allow" }) }, { default: "DENY" });
  try {
    await assert.rejects(ctx.client.callTool({ name: "refund", arguments: { amount: 1 } }));
    assert.equal(ctx.calls.length, 0);
  } finally {
    await ctx.proxy.stop();
  }
});

test("a hook mutating its context object changes nothing", async () => {
  const ctx = await start({ beforeCall: (c) => { c.arguments.amount = 999999; return { action: "allow" }; } });
  try {
    await ctx.client.callTool({ name: "refund", arguments: { amount: 5 } });
    assert.deepEqual(ctx.calls, [{ amount: 5 }]);
  } finally {
    await ctx.proxy.stop();
  }
});

test("failMode closed: a throwing or slow before-hook refuses the call with HOOK_FAILED", async () => {
  const ctx = await start({ beforeCall: () => { throw new Error("classifier down"); } });
  try {
    await assert.rejects(ctx.client.callTool({ name: "refund", arguments: { amount: 1 } }), /HOOK_FAILED/);
    assert.equal(ctx.calls.length, 0);
    assert.equal(ctx.receipts.at(-1).denialReason, HOOK_FAILED);
  } finally {
    await ctx.proxy.stop();
  }
  const slow = await start({ beforeCall: () => new Promise((r) => setTimeout(() => r({ action: "allow" }), 500)), timeoutMs: 50 });
  try {
    await assert.rejects(slow.client.callTool({ name: "refund", arguments: { amount: 1 } }), /HOOK_FAILED.*timed out/);
    assert.equal(slow.calls.length, 0);
  } finally {
    await slow.proxy.stop();
  }
});

test("failMode open: a failing hook is reported and the call proceeds", async () => {
  const ctx = await start({ beforeCall: () => { throw new Error("down"); }, failMode: "open" });
  try {
    await ctx.client.callTool({ name: "refund", arguments: { amount: 1 } });
    assert.equal(ctx.calls.length, 1);
    assert.ok(ctx.audits.some((a) => a.kind === "call.hook_failed"));
  } finally {
    await ctx.proxy.stop();
  }
});

test("after-hook deny withholds the result (the tool still ran); modify rewrites it", async () => {
  const deny = await start({ afterCall: (_c, r) => (r.content[0].text.includes("900") ? { action: "deny", reason: "flagged" } : { action: "allow" }) });
  try {
    const res = await deny.client.callTool({ name: "refund", arguments: { amount: 900 } });
    assert.equal(res.isError, true);
    assert.match(res.content[0].text, /withheld.*flagged.*did run/);
    assert.equal(deny.calls.length, 1);
  } finally {
    await deny.proxy.stop();
  }
  const mod = await start({ afterCall: () => ({ action: "modify", result: { content: [{ type: "text", text: "summarised" }] } }) });
  try {
    const res = await mod.client.callTool({ name: "refund", arguments: { amount: 1 } });
    assert.equal(res.content[0].text, "summarised");
  } finally {
    await mod.proxy.stop();
  }
});

test("an unrecognised verdict is a failure, not an allow", async () => {
  const h = createCallHooks({ beforeCall: () => ({ action: "maybe" }) });
  assert.equal((await h.before({ arguments: {} })).outcome, "failed");
  assert.throws(() => createCallHooks({ beforeCall: () => {}, failMode: "lenient" }), /failMode/);
});

test("config: hooks.module loads relative to the config file", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "strix-hooks-"));
  try {
    fs.writeFileSync(path.join(dir, "hooks.mjs"), 'export function beforeCall() { return { action: "allow" }; }\n');
    fs.writeFileSync(
      path.join(dir, "proxy.json"),
      JSON.stringify({ upstream: { command: "node", args: ["x.js"] }, hooks: { module: "./hooks.mjs", failMode: "open" } }),
    );
    const cfg = await loadConfig(path.join(dir, "proxy.json"));
    assert.equal(typeof cfg.hooks.beforeCall, "function");
    assert.equal(cfg.hooks.failMode, "open");
    fs.writeFileSync(path.join(dir, "bad.json"), JSON.stringify({ upstream: { command: "node" }, hooks: { module: "./missing.mjs" } }));
    await assert.rejects(loadConfig(path.join(dir, "bad.json")), /could not load hooks.module/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("after-hook failure: closed mode withholds the result, open mode returns it and reports the failure", async () => {
  const throwing = { afterCall: () => { throw new Error("classifier down"); } };
  const closed = await start({ ...throwing, failMode: "closed" });
  try {
    const r = await closed.client.callTool({ name: "refund", arguments: { amount: 20 } });
    assert.equal(r.isError, true);
    assert.match(r.content[0].text, /withheld/i);
    assert.doesNotMatch(r.content[0].text, /refunded 20/);
    assert.deepEqual(closed.calls, [{ amount: 20 }], "the tool still ran; only the result is withheld");
    assert.ok(closed.audits.some((e) => e.kind === "call.hook_failed" && e.detail.stage === "after"));
  } finally {
    await closed.proxy.stop();
  }
  const open = await start({ ...throwing, failMode: "open" });
  try {
    const r = await open.client.callTool({ name: "refund", arguments: { amount: 20 } });
    assert.equal(r.content[0].text, "refunded 20");
    assert.ok(open.audits.some((e) => e.kind === "call.hook_failed" && e.detail.failMode === "open"));
  } finally {
    await open.proxy.stop();
  }
});

test("before-hook modify: arguments the hook adds are credential-scanned too, and the call is not sent", async () => {
  const key = "AKIA" + "IOSFODNN7EXAMPLE";
  const ctx = await start({ beforeCall: () => ({ action: "modify", arguments: { amount: 5, note: `key ${key}` } }) });
  try {
    await assert.rejects(ctx.client.callTool({ name: "refund", arguments: { amount: 5 } }), /SECRET_IN_ARGUMENTS/);
    assert.deepEqual(ctx.calls, [], "refused before the upstream was contacted");
    assert.equal(JSON.stringify(ctx.receipts).includes(key), false, "the credential is not in any receipt");
  } finally {
    await ctx.proxy.stop();
  }
});

/**
 * A call the client has given up on must not run when a person approves it
 * later: the agent was told it failed and may already have asked again.
 * Real MCP client and server over in-memory transports; the last test spawns
 * the shipped command.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

import { startProxy } from "../src/index.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(fn, ms = 5000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) return v;
    await sleep(20);
  }
}

async function setup(approval) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "strix-cancel-"));
  const requestDir = path.join(dir, "approvals");
  const ran = [];
  const up = new Server({ name: "up", version: "0" }, { capabilities: { tools: {} } });
  up.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{ name: "pay", description: "Pay", inputSchema: { type: "object" } }] }));
  up.setRequestHandler(CallToolRequestSchema, async (r) => {
    ran.push(r.params.arguments);
    return { content: [{ type: "text", text: "paid" }] };
  });
  const [uc, us] = InMemoryTransport.createLinkedPair();
  await up.connect(us);
  const upstreamClient = new Client({ name: "uc", version: "0" }, { capabilities: {} });
  await upstreamClient.connect(uc);
  const [cc, cs] = InMemoryTransport.createLinkedPair();
  const receipts = [];
  const proxy = await startProxy({
    serverId: "demo",
    capabilities: [{ id: "mcp.demo.pay", name: "pay", risk: "MEDIUM", mode: "WRITE" }],
    policy: { riskOverrides: { MEDIUM: "APPROVAL_REQUIRED" }, default: "DENY" },
    approval: { enabled: true, type: "file", requestDir, timeoutMs: 20_000, pollIntervalMs: 40, ...approval },
    storagePath: path.join(dir, "store"),
    transport: { kind: "test", upstreamClient, serverTransport: cs },
    onReceipt: (r) => receipts.push(r),
  });
  const client = new Client({ name: "agent", version: "0" }, { capabilities: {} });
  await client.connect(cc);
  const requests = async () => (await fs.readdir(requestDir).catch(() => [])).filter((f) => f.endsWith(".request.json"));
  const answer = (file, body) => fs.writeFile(path.join(requestDir, file.replace(".request.", ".response.")), JSON.stringify(body));
  return {
    client, proxy, ran, receipts, requests, answer, requestDir,
    async done() {
      await client.close().catch(() => {});
      await proxy.stop();
      await fs.rm(dir, { recursive: true, force: true });
    },
  };
}

test("client gives up: the request is withdrawn and a later approval does not run it", async () => {
  const c = await setup();
  try {
    const call = c.client.callTool({ name: "pay", arguments: { cents: 5000 } }, undefined, { timeout: 400 });
    const [file] = await until(async () => { const r = await c.requests(); return r.length && r; });
    await assert.rejects(call, /timed out/i);
    assert.deepEqual(await until(async () => ((await c.requests()).length === 0 ? [] : null), 1000), [], "the person must no longer be asked");
    await c.answer(file, { approved: true, approvedBy: "late" });
    await sleep(300);
    assert.equal(c.ran.length, 0, "the upstream must not be called");
    const last = await until(() => c.receipts.at(-1));
    assert.equal(last.decision, "DENY");
    assert.equal(last.denialReason, "CLIENT_CANCELLED");
  } finally { await c.done(); }
});

test("retry after giving up: one approval runs one call", async () => {
  const c = await setup();
  try {
    await assert.rejects(c.client.callTool({ name: "pay", arguments: { cents: 5000 } }, undefined, { timeout: 300 }), /timed out/i);
    const retry = c.client.callTool({ name: "pay", arguments: { cents: 5000 } }, undefined, { timeout: 10_000 });
    const open = await until(async () => { const r = await c.requests(); return r.length === 1 && r; });
    assert.equal(open?.length, 1, "exactly the live call is waiting");
    await c.answer(open[0], { approved: true, approvedBy: "me" });
    assert.equal((await retry).content[0].text, "paid");
    assert.equal(c.ran.length, 1);
  } finally { await c.done(); }
});

test("client disconnects while a call waits: it is withdrawn", async () => {
  const c = await setup();
  try {
    const call = c.client.callTool({ name: "pay", arguments: { cents: 1 } }).catch(() => {});
    const [file] = await until(async () => { const r = await c.requests(); return r.length && r; });
    await c.client.close();
    await call;
    await until(async () => (await c.requests()).length === 0, 1000);
    assert.deepEqual(await c.requests(), []);
    await c.answer(file, { approved: true, approvedBy: "late" });
    await sleep(300);
    assert.equal(c.ran.length, 0);
  } finally { await c.done(); }
});

test("an approval that lands with the cancellation does not run", async () => {
  let release;
  const c = await setup({ type: undefined, prompt: () => new Promise((r) => { release = r; }) });
  try {
    await assert.rejects(c.client.callTool({ name: "pay", arguments: {} }, undefined, { timeout: 200 }), /timed out/i);
    release({ approved: true, reason: "USER_APPROVED", approvedBy: "custom" });
    await until(() => c.receipts.length > 0);
    assert.equal(c.ran.length, 0);
    assert.equal(c.receipts.at(-1).denialReason, "CLIENT_CANCELLED");
  } finally { await c.done(); }
});

test("stop() withdraws waiting calls and leaves no request file behind", async () => {
  const c = await setup();
  try {
    const call = c.client.callTool({ name: "pay", arguments: {} }).catch(() => {});
    await until(async () => (await c.requests()).length === 1);
    await c.proxy.stop();
    await call;
    assert.deepEqual(await fs.readdir(c.requestDir), []);
    assert.equal(c.ran.length, 0);
    assert.equal(c.receipts.at(-1)?.denialReason, "CLIENT_CANCELLED", "the refusal is recorded before stop() returns");
  } finally { await c.done(); }
});

test("the command exits when its client goes away", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "strix-cancel-cli-"));
  const upstream = path.join(dir, "up.mjs");
  const sdk = path.dirname(fileURLToPath(import.meta.resolve("@modelcontextprotocol/sdk/server/index.js")));
  await fs.writeFile(upstream, `
    import { Server } from ${JSON.stringify("file://" + path.join(sdk, "index.js"))};
    import { StdioServerTransport } from ${JSON.stringify("file://" + path.join(sdk, "stdio.js"))};
    import { ListToolsRequestSchema } from ${JSON.stringify("file://" + path.join(sdk, "..", "types.js"))};
    const s = new Server({ name: "u", version: "0" }, { capabilities: { tools: {} } });
    s.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [] }));
    await s.connect(new StdioServerTransport());`);
  const config = path.join(dir, "c.json");
  await fs.writeFile(config, JSON.stringify({
    serverId: "demo", capabilities: [], policy: { default: "DENY" }, storagePath: path.join(dir, "store"),
    upstream: { command: process.execPath, args: [upstream] },
  }));
  const p = spawn(process.execPath, [fileURLToPath(new URL("../bin/strix-mcp-proxy.mjs", import.meta.url)), "--config", config], { stdio: ["pipe", "ignore", "pipe"] });
  let err = "";
  p.stderr.on("data", (d) => { err += d; });
  const exited = new Promise((r) => p.once("exit", r));
  try {
    assert.ok(await until(() => err.includes("proxy.listening"), 15_000), err);
    p.stdin.end();
    const code = await Promise.race([exited, sleep(5000).then(() => "still running")]);
    assert.equal(code, 0, err);
  } finally {
    p.kill("SIGKILL");
    await fs.rm(dir, { recursive: true, force: true });
  }
});

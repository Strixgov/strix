/** Personal data in results, the receipt id sent upstream, and the second receipt copy. All values are made up. */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

import { startProxy, loadConfig } from "../src/index.mjs";
import { createPersonalDataFilter } from "../src/personal-data.mjs";

const CARD = "4111 1111 1111 1111";
const filter = (spec = { fields: ["name", "date_of_birth"] }) => createPersonalDataFilter(spec);
const textOf = (value, f = filter()) => f.checkResult("t", { content: [{ type: "text", text: value }] }).result.content[0].text;

test("formats are hidden in any text, and near misses are left alone", () => {
  const out = textOf(`mail ann.o'neil+x@mail.example.co.uk, call (415) 555-1234 or +44 20 7946 0958, ssn 123-45-6789, card ${CARD}.`);
  assert.equal(out, "mail [HIDDEN:email], call [HIDDEN:phone] or [HIDDEN:phone], ssn [HIDDEN:us_ssn], card [HIDDEN:payment_card].");
  for (const keep of [
    "2026-12-25T03:10:00Z", "550e8400-e29b-41d4-a716-446655440000", "192.168.100.200", "order 1234567890",
    "4111 1111 1111 1112", "000-12-3456", "v1.2.3", "$1,234,567.89", "@handle",
  ]) assert.equal(textOf(keep), keep);
});

test("listed fields are hidden whole, whatever the spelling, and the rest of the JSON is unchanged", () => {
  const row = '{"Name":"Ann Lee","dateOfBirth":{"y":1990},"date-of-birth":null,"id":12345678901234567890,"ratio":1.10,"note":"hi"}';
  assert.equal(textOf(`[${row}]`), '[{"Name":"[HIDDEN:name]","dateOfBirth":"[HIDDEN:date_of_birth]","date-of-birth":null,"id":12345678901234567890,"ratio":1.10,"note":"hi"}]');
  const clean = '{ "id" : 12345678901234567890,\n "x":1.0 }';
  assert.equal(textOf(clean), clean, "nothing to hide: byte for byte the same");
});

test("a number, JSON inside a string, a key and structuredContent are all checked", () => {
  const r = filter().checkResult("t", {
    content: [{ type: "text", text: JSON.stringify({ card: 4111111111111111, inner: JSON.stringify({ name: "Ann" }), "a@b.co": 1, "c@d.co": 2 }) },
      { type: "resource", resource: { uri: "db://x", text: '{"name":"Ann"}' } },
      { type: "image", data: "YUBiLmNv", mimeType: "image/png" }],
    structuredContent: { rows: [{ name: "Ann", __proto__: null }] },
    _meta: { who: "a@b.co" },
  });
  const all = JSON.stringify(r.result);
  assert.ok(!/Ann|4111|a@b|c@d/.test(all), all);
  assert.equal(Object.keys(JSON.parse(r.result.content[0].text)).length, 4, "two hidden keys stay two keys");
  assert.equal(r.result.content[2].data, "YUBiLmNv");
  const hostile = textOf('{"__proto__":{"name":"Ann"}}');
  assert.equal(hostile, '{"__proto__":{"name":"[HIDDEN:name]"}}');
});

test("keys a server adds outside the protocol are checked too", () => {
  const out = filter().checkResult("t", {
    content: [{ type: "text", text: "ok", row: { name: "Ann" }, data: "a@b.co" }],
    isError: false, rows: [{ name: "Ann", mail: "a@b.co" }], name: "Ann", next: "c@d.co",
  }).result;
  assert.ok(!/Ann|a@b|c@d/.test(JSON.stringify(out)), JSON.stringify(out));
  assert.deepEqual([out.isError, out.content[0].type, out.content[0].text, out.name], [false, "text", "ok", "[HIDDEN:name]"]);
});

test("the report has kinds and counts, never the data; plain text is reported as not checked for fields", () => {
  const r = filter().checkResult("t", { content: [{ type: "text", text: "Ann Lee, ann@x.co, bob@x.co" }] });
  assert.deepEqual(r.report.map((e) => [e.kind, e.detail.counts]), [["result.personal_data", { email: 2 }], ["result.fields_not_checked", undefined]]);
  assert.ok(!/ann|bob/i.test(JSON.stringify(r.report)));
  assert.match(r.result.content[0].text, /^Ann Lee/, "documented limit: a name in plain text is not found");
});

test("warn reports and changes nothing; a result too deep to check is withheld", () => {
  const input = { content: [{ type: "text", text: "a@b.co" }] };
  const warn = filter({ mode: "warn" }).checkResult("t", input);
  assert.equal(warn.result, input);
  assert.equal(warn.report.length, 1);
  let deep = "a@b.co";
  for (let i = 0; i < 50; i++) deep = [deep];
  const r = filter().checkResult("t", { content: [], structuredContent: deep });
  assert.equal(r.withheld, true);
  assert.ok(!JSON.stringify(r.result).includes("a@b"));
});

test("hostile text does not stall it", () => {
  const started = Date.now();
  for (const s of ["a", "1 ", "4111-", "a.", "(", "+1", "a@b.", "{", "[\"1", "1-"]) textOf(s.repeat(100_000));
  assert.ok(Date.now() - started < 4000);
});

test("a wrong setting is refused at startup, never ignored", async () => {
  for (const bad of [true, [], {feilds: ["name"] }, { mode: "off" }, { formats: ["passport"] }, { fields: "name" }, { fields: ["_"] }, { formats: [] }]) {
    assert.throws(() => filter(bad), TypeError, JSON.stringify(bad));
  }
  assert.equal(filter(false), null);
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "strix-pd-")), "c.json");
  const base = { serverId: "db", upstream: { command: "node", args: ["x.mjs"] }, capabilities: [{ id: "mcp.db.q", name: "q", risk: "LOW", mode: "READ" }] };
  for (const extra of [{ personalData: { feilds: [] } }, { receiptWitnessFile: 5 }, { forwardReceiptId: "yes" }]) {
    fs.writeFileSync(file, JSON.stringify({ ...base, ...extra }));
    await assert.rejects(async () => loadConfig(file), Object.keys(extra)[0] === "personalData" ? /personalData\.feilds/ : /receiptWitnessFile|forwardReceiptId/);
  }
  fs.writeFileSync(file, JSON.stringify({ ...base, personalData: { fields: ["name"] }, receiptWitnessFile: "/w/x", forwardReceiptId: true }));
  assert.deepEqual((await loadConfig(file)).personalData, { fields: ["name"] });
});

async function start(opts, reply) {
  const metas = [];
  const server = new Server({ name: "up", version: "0.0.1" }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{ name: "q", description: "Q", inputSchema: { type: "object" } }] }));
  server.setRequestHandler(CallToolRequestSchema, async (req) => { metas.push(req.params._meta); return reply(); });
  const [uc, us] = InMemoryTransport.createLinkedPair();
  await server.connect(us);
  const upstreamClient = new Client({ name: "u", version: "0.0.1" }, { capabilities: {} });
  await upstreamClient.connect(uc);
  const [cc, cs] = InMemoryTransport.createLinkedPair();
  const receipts = [], audits = [];
  const proxy = await startProxy({
    serverId: "db", capabilities: [{ id: "mcp.db.q", name: "q", risk: "LOW", mode: "WRITE" }],
    policy: { default: "DENY", riskOverrides: { LOW: "ALLOW" } }, storagePath: null, shadowDiscovery: false,
    onReceipt: (r) => receipts.push(r), onAudit: (e) => audits.push(e),
    transport: { kind: "test", upstreamClient, serverTransport: cs }, ...opts,
  });
  const client = new Client({ name: "c", version: "0.0.1" }, { capabilities: {} });
  await client.connect(cc);
  return { proxy, client, receipts, audits, metas, call: () => client.callTool({ name: "q", arguments: {} }) };
}
const reply = () => ({ content: [{ type: "text", text: '{"name":"Ann","mail":"ann@x.co"}' }] });

test("through the proxy: results, hook output and errors are all cleaned, and so is the audit log", async () => {
  const personalData = { fields: ["name"] };
  const a = await start({ personalData }, reply);
  assert.equal((await a.call()).content[0].text, '{"name":"[HIDDEN:name]","mail":"[HIDDEN:email]"}');
  assert.ok(!/Ann|ann@/.test(JSON.stringify(a.audits)));
  assert.equal(a.metas[0]?.["com.strixgov/receipt-id"], undefined, "off by default");
  await a.proxy.stop();

  const b = await start({ personalData, hooks: { afterCall: () => ({ action: "modify", result: { content: [{ type: "text", text: "see eve@x.co" }] } }) } }, reply);
  assert.equal((await b.call()).content[0].text, "see [HIDDEN:email]");
  await b.proxy.stop();

  const c = await start({ personalData }, () => { throw new Error("duplicate key (email)=(ann@x.co)"); });
  await assert.rejects(c.call(), (e) => /\[HIDDEN:email\]/.test(e.message) && !/ann@/.test(e.message));
  assert.ok(!/ann@/.test(JSON.stringify(c.audits)));
  await c.proxy.stop();
});

test("forwardReceiptId sends the id of the receipt that allowed the call", async () => {
  const p = await start({ forwardReceiptId: true }, reply);
  await p.call();
  assert.equal(p.metas[0]["com.strixgov/receipt-id"], p.receipts[0].receiptId);
  await p.proxy.stop();
});

test("receiptWitnessFile must be somewhere else, exist and be absolute", async () => {
  const storagePath = fs.mkdtempSync(path.join(os.tmpdir(), "strix-store-"));
  const other = fs.mkdtempSync(path.join(os.tmpdir(), "strix-other-"));
  fs.mkdirSync(path.join(storagePath, "sub"));
  const run = (receiptWitnessFile) => start({ storagePath, receiptWitnessFile }, reply);
  await assert.rejects(run(path.join(storagePath, "w.jsonl")), /inside storagePath/);
  await assert.rejects(run(path.join(storagePath, "sub", "w.jsonl")), /inside storagePath/);
  await assert.rejects(run(path.join(other, "none", "w.jsonl")), /does not exist/);
  await assert.rejects(run("w.jsonl"), /absolute/);
  if (process.platform !== "win32") {
    fs.symlinkSync(storagePath, path.join(other, "link"));
    await assert.rejects(run(path.join(other, "link", "w.jsonl")), /inside storagePath/);
  }
  const p = await run(path.join(other, "w.jsonl"));
  await p.call();
  assert.equal(JSON.parse(fs.readFileSync(path.join(other, "w.jsonl"), "utf8").trim()).receiptId, p.receipts[0].receiptId);
  await p.proxy.stop();
});

test("set in a config file, all three work through the command-line program", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "strix-pd-cli-"));
  const sdk = (p) => JSON.stringify(pathToFileURL(createRequire(import.meta.url).resolve(`@modelcontextprotocol/sdk/${p}`)).href);
  fs.writeFileSync(path.join(dir, "up.mjs"), `
import { Server } from ${sdk("server/index.js")};
import { StdioServerTransport } from ${sdk("server/stdio.js")};
import { CallToolRequestSchema, ListToolsRequestSchema } from ${sdk("types.js")};
const s = new Server({ name: "up", version: "1" }, { capabilities: { tools: {} } });
s.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{ name: "q", inputSchema: { type: "object" } }] }));
s.setRequestHandler(CallToolRequestSchema, async (r) => ({ content: [{ type: "text", text: JSON.stringify({ name: "Ann", id: r.params._meta["com.strixgov/receipt-id"] }) }] }));
await s.connect(new StdioServerTransport());`);
  const witness = path.join(dir, "w.jsonl");
  const config = path.join(dir, "c.json");
  fs.writeFileSync(config, JSON.stringify({
    serverId: "db", upstream: { command: process.execPath, args: [path.join(dir, "up.mjs")] },
    capabilities: [{ id: "mcp.db.q", name: "q", risk: "LOW", mode: "READ" }],
    policy: { default: "DENY", riskOverrides: { LOW: "ALLOW" } }, storagePath: path.join(dir, "store"),
    personalData: { fields: ["name"] }, forwardReceiptId: true, receiptWitnessFile: witness,
  }));
  const client = new Client({ name: "c", version: "1" }, { capabilities: {} });
  const bin = fileURLToPath(new URL("../bin/strix-mcp-proxy.mjs", import.meta.url));
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [bin, "--config", config], stderr: "ignore" }));
  try {
    const row = JSON.parse((await client.callTool({ name: "q", arguments: {} })).content[0].text);
    assert.equal(row.name, "[HIDDEN:name]");
    assert.equal(row.id, JSON.parse(fs.readFileSync(witness, "utf8").trim()).receiptId);
  } finally {
    await client.close();
  }
});

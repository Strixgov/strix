/**
 * The browser approval page: what it refuses, and that a yes from it is accepted
 * by the real tool-gateway (skipped in an installed copy). Synthetic only.
 */
import { after, test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createApproverKey } from "../src/approver.mjs";
import { startApprovalPage } from "../src/page.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const gwPath = path.resolve(here, "../../tool-gateway/src/approval.mjs");
const PASS = "correct horse battery staple";
const ID = "ab".repeat(16);
const pages = [];
after(() => Promise.all(pages.map((p) => p.close())));

async function rig() {
  const home = await fs.mkdtemp(path.join(os.tmpdir(), "strix-guard-page-"));
  const env = { STRIX_GUARD_HOME: home };
  const pub = await createApproverKey({ passphrase: PASS, label: "alice", env });
  const dir = path.join(home, "approvals");
  await fs.mkdir(dir);
  const page = await startApprovalPage({ env });
  pages.push(page);
  const { origin, port, hash } = new URL(page.url);
  /** Raw request, so Host and Origin can be forged. */
  const call = (method, url, { headers = {}, body } = {}) => new Promise((resolve, reject) => {
    const base = { host: `127.0.0.1:${port}`, "x-strix-page-code": hash.slice(1), ...(method === "POST" && { origin, "content-type": "application/json" }) };
    const merged = Object.fromEntries(Object.entries({ ...base, ...headers }).filter(([, v]) => v !== undefined));
    const req = http.request({ host: "127.0.0.1", port, method, path: url, headers: merged }, async (res) => {
      let text = "";
      for await (const c of res) text += c;
      resolve({ status: res.statusCode, headers: res.headers, text, json: () => JSON.parse(text) });
    });
    req.on("error", reject);
    req.end(typeof body === "string" ? body : body && JSON.stringify(body));
  });
  const ask = async (over = {}, id = ID) => {
    const request = { requestId: id, requestedAt: new Date().toISOString(), timeoutMs: 60_000, capability: { id: "mcp.crm.delete_customer", risk: "HIGH" }, invocation: { action: "mcp.callTool:delete_customer", args: { customer_id: 42 } }, ...over };
    await fs.writeFile(path.join(dir, `${id}.request.json`), JSON.stringify(request, null, 2));
    return (await call("GET", "/waiting")).json().waiting.find((w) => w.requestId === id);
  };
  const answer = async (id = ID) => JSON.parse(await fs.readFile(path.join(dir, `${id}.response.json`), "utf8").catch(() => "null"));
  const decide = (item, over = {}, opts = {}) => call("POST", "/decide", { ...opts, body: { requestId: item.requestId, sha256: item.sha256, approved: true, passphrase: PASS, ...over } });
  return { env, dir, pub, page, call, ask, answer, decide };
}

test("a yes from the page is accepted by the real gateway, and a no is refused", { skip: existsSync(gwPath) ? false : "monorepo only" }, async () => {
  const { fileApprover } = await import(gwPath);
  const r = await rig();
  const prompt = fileApprover({ requestDir: r.dir, timeoutMs: 8000, pollIntervalMs: 5, requireSignedResponse: true, approverKeys: [{ publicKey: r.pub.publicKey, label: "alice" }] });
  for (const approved of [true, false]) {
    const outcome = prompt({ id: "mcp.crm.delete_customer", risk: "HIGH" }, { capabilityId: "mcp.crm.delete_customer", action: "x", args: { id: 1 } });
    let item;
    while (!item) [item] = (await r.call("GET", "/waiting")).json().waiting;
    assert.equal((await r.decide(item, { approved, passphrase: approved ? PASS : undefined })).status, 200);
    const result = await outcome;
    assert.deepEqual([result.approved, result.reason], approved ? [true, "USER_APPROVED"] : [false, "USER_DENIED"]);
  }
});

test("reaching the page is not enough to approve: the passphrase is needed every time", async () => {
  const r = await rig();
  const item = await r.ask();
  assert.equal((await r.decide(item, { passphrase: undefined })).status, 400);
  assert.equal((await r.decide(item, { passphrase: "wrong passphrase here" })).status, 403);
  assert.equal(await r.answer(), null);
  assert.equal((await r.decide(item)).status, 200);
  const second = await r.ask({}, "cd".repeat(16));
  assert.equal((await r.decide(second, { passphrase: "" })).status, 400, "the first approval unlocks nothing");
  assert.equal(await r.answer("cd".repeat(16)), null);
});

test("only the call that was shown can be approved", async () => {
  const r = await rig();
  const item = await r.ask();
  await r.ask({ invocation: { action: "x", args: { customer_id: "*" } } });
  assert.equal((await r.decide(item)).status, 409);
  assert.equal((await r.decide(item, { sha256: undefined })).status, 409);
  assert.equal(await r.answer(), null);
});

test("answered, expired, unknown and oversized calls cannot be approved", async () => {
  const r = await rig();
  const item = await r.ask();
  assert.equal((await r.decide(item)).status, 200);
  const first = await r.answer();
  assert.equal((await r.decide(item, { approved: false })).status, 410, "a sent answer is not replaced");
  assert.deepEqual(await r.answer(), first);
  const old = "ef".repeat(16);
  assert.equal(await r.ask({ requestedAt: new Date(Date.now() - 61_000).toISOString() }, old), undefined);
  assert.equal((await r.decide({ requestId: old, sha256: "x" })).status, 410);
  assert.equal((await r.decide({ requestId: "../../etc/passwd", sha256: "x" })).status, 400);
  const big = await r.ask({ invocation: { action: "x", args: { note: "n".repeat(300_000) } } }, "12".repeat(16));
  assert.equal(big.tooLarge, true);
  assert.equal(big.text, undefined);
  assert.equal((await r.decide(big)).status, 413);
});

test("the page deletes requests that timed out", async () => {
  const r = await rig();
  await r.ask();
  const old = "ef".repeat(16);
  assert.equal(await r.ask({ requestedAt: new Date(Date.now() - 120_000).toISOString() }, old), undefined);
  assert.deepEqual(await fs.readdir(r.dir), [`${ID}.request.json`]);
});

test("another site, another host name, or no code gets nothing", async () => {
  const r = await rig();
  const item = await r.ask();
  for (const headers of [{ "x-strix-page-code": undefined }, { "x-strix-page-code": "guess" }]) {
    const res = await r.call("GET", "/waiting", { headers });
    assert.equal(res.status, 401);
    assert.equal(res.text.includes("customer"), false);
  }
  assert.equal((await r.call("GET", "/waiting", { headers: { host: "evil.example" } })).status, 421);
  assert.equal((await r.call("GET", "/", { headers: { host: "evil.example" } })).status, 421);
  for (const origin of ["https://evil.example", "null", undefined]) assert.equal((await r.decide(item, {}, { headers: { origin } })).status, 403);
  assert.equal((await r.decide(item, {}, { headers: { "content-type": "text/plain" } })).status, 415);
  assert.equal((await r.call("POST", "/decide", { body: JSON.stringify({ pad: "x".repeat(5000) }) })).status, 413);
  assert.equal((await r.call("POST", "/decide", { body: "null" })).status, 400);
  assert.equal((await r.call("GET", "/../package.json")).status, 404);
  assert.equal(await r.answer(), null);
});

test("the page cannot be framed, cached or made to load anything else, and does not contain its code", async () => {
  const r = await rig();
  const a = await r.call("GET", "/", { headers: { "x-strix-page-code": undefined } });
  assert.equal(a.status, 200);
  assert.match(a.headers["content-security-policy"], /default-src 'none'.*frame-ancestors 'none'/);
  assert.equal(a.headers["cache-control"], "no-store");
  assert.equal(a.headers["access-control-allow-origin"], undefined);
  assert.equal(a.text.includes(new URL(r.page.url).hash.slice(1)), false);
  assert.equal(a.text.includes("__NONCE__"), false);
  assert.doesNotMatch(a.text, /innerHTML|insertAdjacentHTML|document\.write/);
  const b = await r.call("GET", "/");
  assert.notEqual(a.headers["content-security-policy"], b.headers["content-security-policy"]);
});

test("no approver key: refuses to start", async () => {
  const home = await fs.mkdtemp(path.join(os.tmpdir(), "strix-guard-nokey-"));
  await assert.rejects(startApprovalPage({ env: { STRIX_GUARD_HOME: home } }), /approver key/);
});

test("command line: prints a loopback link and keeps running", async () => {
  const r = await rig();
  const child = spawn(process.execPath, [path.join(here, "../bin/strix-guard.mjs"), "page"], { env: { ...process.env, ...r.env } });
  let out = "";
  for await (const c of child.stdout) { out += c; if (out.includes("Ctrl+C")) break; }
  const url = out.match(/http:\/\/127\.0\.0\.1:\d+\/#[\w-]{43}/)?.[0];
  assert.ok(url, out);
  assert.equal((await fetch(url)).status, 200);
  child.kill();
});

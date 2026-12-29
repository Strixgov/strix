/**
 * A gateway killed while it waits leaves its request file, and that file holds
 * the call's arguments. fileApprover removes those, and only those.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { fileApprover } from "../src/approval.mjs";

const MIN = 60_000;
const id = (c) => c.repeat(32);
const freshDir = () => fs.mkdtemp(path.join(os.tmpdir(), "strix-leftovers-"));
const ago = (ms) => new Date(Date.now() - ms);
const request = (over) => JSON.stringify({ requestedAt: new Date().toISOString(), timeoutMs: 5 * MIN, invocation: { args: { secret: "x" } }, ...over });
const names = async (dir) => (await fs.readdir(dir)).sort();

async function until(check, ms = 5000) {
  const end = Date.now() + ms;
  while (!(await check())) {
    assert.ok(Date.now() < end, "timed out waiting");
    await new Promise((r) => setTimeout(r, 20));
  }
}

test("a killed gateway's request is removed after its timeout, by a gateway that only starts", async () => {
  const dir = await freshDir();
  const src = new URL("../src/approval.mjs", import.meta.url).href;
  const child = spawn(process.execPath, ["--input-type=module", "-e",
    `const { fileApprover } = await import(${JSON.stringify(src)});
     await fileApprover({ requestDir: ${JSON.stringify(dir)}, timeoutMs: 60000 })({ id: "c", risk: "HIGH" }, { args: { secret: "patient" } });`]);
  await until(async () => (await names(dir)).length === 1);
  child.kill("SIGKILL");
  await once(child, "exit");
  const [left] = await names(dir);
  const file = path.join(dir, left);
  assert.match(await fs.readFile(file, "utf8"), /patient/);

  // Leave 0.3 s of its timeout and grace, so the restart has to come back for it.
  const req = JSON.parse(await fs.readFile(file, "utf8"));
  await fs.writeFile(file, JSON.stringify({ ...req, requestedAt: ago(90_000 - 300).toISOString() }));
  fileApprover({ requestDir: dir });
  await new Promise((r) => setTimeout(r, 100));
  assert.deepEqual(await names(dir), [left], "kept until it has expired");
  const hold = setInterval(() => {}, 1000); // the cleanup timer must not keep a process alive by itself
  try { await until(async () => (await names(dir)).length === 0); } finally { clearInterval(hold); }
});

test("only expired requests are removed", async () => {
  const dir = await freshDir();
  const put = async (name, text, mtime) => {
    await fs.writeFile(path.join(dir, name), text);
    if (mtime) await fs.utimes(path.join(dir, name), mtime, mtime);
  };
  const old = request({ requestedAt: ago(6 * MIN).toISOString() });
  const gone = {
    [`${id("a")}.request.json`]: [old],
    [`${id("a")}.response.json`]: ["{}"],
    [`${id("b")}.request.json`]: ['{"requestedAt": "20', ago(2 * MIN)], // half written
    [`${id("c")}.request.json`]: [request({ timeoutMs: undefined }), ago(25 * 60 * MIN)],
  };
  const kept = {
    [`${id("d")}.request.json`]: [request()], // another gateway is waiting
    [`${id("d")}.response.json`]: ["{}"],
    [`${id("e")}.request.json`]: [request({ requestedAt: ago(5 * MIN + 5000).toISOString() })], // in the grace period
    [`${id("f")}.request.json`]: ['{"requestedAt": "20'], // being written now
    [`${id("0")}.request.json`]: [request({ timeoutMs: undefined }), ago(60 * MIN)], // records no timeout
    "notes.json": [old],
    "my.request.json": [old],
  };
  for (const [name, args] of Object.entries({ ...gone, ...kept })) await put(name, ...args);
  await fs.mkdir(path.join(dir, `${id("1")}.request.json`));
  await fs.symlink(path.join(dir, "notes.json"), path.join(dir, `${id("2")}.request.json`));
  fileApprover({ requestDir: dir });
  const want = [...Object.keys(kept), `${id("1")}.request.json`, `${id("2")}.request.json`].sort();
  await until(async () => (await names(dir)).length <= want.length);
  await new Promise((r) => setTimeout(r, 100));
  assert.deepEqual(await names(dir), want);
});

test("a call also cleans up, and a missing folder is fine", async () => {
  const dir = path.join(await freshDir(), "later");
  const prompt = fileApprover({ requestDir: dir, timeoutMs: 300, pollIntervalMs: 10 });
  await new Promise((r) => setTimeout(r, 50));
  await fs.mkdir(dir);
  await fs.writeFile(path.join(dir, `${id("a")}.request.json`), request({ requestedAt: ago(6 * MIN).toISOString() }));
  assert.equal((await prompt({ id: "c", risk: "HIGH" }, { args: {} })).reason, "TIMEOUT");
  assert.deepEqual(await names(dir), []);
});

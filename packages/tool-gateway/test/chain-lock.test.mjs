// Several processes on one receipt directory: two editor windows with the same MCP server.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { computeProofChainHash } from "../src/receipts.mjs";
import { createGateway, JsonlStorage, loadOrCreateSigningKey } from "../src/index.mjs";

const index = new URL("../src/index.mjs", import.meta.url).href;
const tmp = () => fs.mkdtemp(path.join(os.tmpdir(), "gw-lock-"));
const child = (code, ...args) => new Promise((resolve, reject) => {
  const p = spawn(process.execPath, ["--input-type=module", "-e", code, ...args], { stdio: ["ignore", "pipe", "inherit"] });
  let out = "";
  p.stdout.on("data", (d) => (out += d));
  p.on("exit", (c) => (c === 0 ? resolve(out) : reject(new Error(`exit ${c}`))));
});

test("processes sharing a receipt directory write one unbroken chain under one key", async () => {
  const dir = await tmp();
  const code = `import { createGateway, JsonlStorage, loadOrCreateSigningKey } from ${JSON.stringify(index)};
    const dir = process.argv[1];
    const signingKey = await loadOrCreateSigningKey({ keyPath: dir + "/keys", kid: "k" });
    const gw = createGateway({ signingKey, storage: new JsonlStorage({ dir }), policy: { default: "ALLOW" }, capabilities: { c: { id: "c", name: "c", risk: "LOW", mode: "READ" } } });
    for (let i = 0; i < 15; i++) await gw.execute({ capabilityId: "c", action: "a", args: { i } }, async () => 1);
    process.stdout.write(signingKey.publicKeyJwk.x);`;
  const keys = await Promise.all([1, 2, 3, 4].map(() => child(code, dir)));
  assert.equal(new Set(keys).size, 1, "every process signs with the same key");
  const all = await new JsonlStorage({ dir }).listReceipts();
  assert.equal(all.length, 60);
  for (let i = 1; i < all.length; i++) assert.equal(all[i].proofChainHash, computeProofChainHash({ previousChainHash: all[i - 1].proofChainHash, evidenceHash: all[i].evidenceHash }), `link ${i}`);
  assert.deepEqual((await fs.readdir(dir)).filter((f) => f.includes("lock")), [], "no lock left behind");
});

test("a lock left by a process that died is cleared; a live one is respected", async () => {
  const dir = await tmp();
  const s = new JsonlStorage({ dir });
  const lock = path.join(dir, "chain.lock");
  await fs.mkdir(dir, { recursive: true });
  await fs.writeFile(lock, "dead");
  const old = new Date(Date.now() - 60_000);
  await fs.utimes(lock, old, old);
  assert.equal(await s.withChainLock(async () => "ran"), "ran");
  await fs.writeFile(lock, "live");
  let ran = false;
  const waiting = s.withChainLock(async () => { ran = true; });
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(ran, false);
  await fs.unlink(lock);
  await waiting;
  assert.equal(ran, true);
});

test("a private key without its public file is kept, never replaced", async () => {
  const dir = await tmp();
  const a = await loadOrCreateSigningKey({ keyPath: dir, kid: "k" });
  await fs.unlink(path.join(dir, "public-jwk.json"));
  const b = await loadOrCreateSigningKey({ keyPath: dir, kid: "k" });
  assert.equal(b.publicKeyJwk.x, a.publicKeyJwk.x);
  assert.equal((await loadOrCreateSigningKey({ keyPath: dir })).publicKeyJwk.x, a.publicKeyJwk.x);
});

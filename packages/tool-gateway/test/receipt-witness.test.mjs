/** receiptWitness: a second copy of each receipt's id and chain hash, written before the call runs. */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { JsonlStorage, MemoryStorage, createGateway, fileReceiptWitness, generateSigningKey } from "../src/index.mjs";

const capabilities = {
  "db.write": { id: "db.write", name: "db.write", risk: "LOW", mode: "WRITE" },
  "db.wipe": { id: "db.wipe", name: "db.wipe", risk: "CRITICAL", mode: "WRITE" },
};
const call = (capabilityId) => ({ capabilityId, action: "x", args: { secretNote: "hello" }, actorId: "agent" });
function rig(receiptWitness) {
  const storage = new MemoryStorage();
  const gateway = createGateway({
    signingKey: generateSigningKey("local-test"), storage, capabilities, receiptWitness,
    policy: { default: "DENY", riskOverrides: { LOW: "ALLOW" } },
  });
  return { storage, gateway };
}

test("allowed and refused calls are both copied, in order, without call details", async () => {
  const file = path.join(await fs.mkdtemp(path.join(os.tmpdir(), "strix-witness-")), "heads.jsonl");
  const { gateway } = rig(fileReceiptWitness(file));
  const a = await gateway.execute(call("db.write"), async () => 1);
  const b = await gateway.execute(call("db.wipe"), async () => 1);
  const c = await gateway.recordDenial({ invocation: call("db.write"), capability: capabilities["db.write"], reason: "HOOK_DENIED" });
  const text = await fs.readFile(file, "utf8");
  assert.ok(!text.includes("hello"));
  assert.deepEqual(
    text.trim().split("\n").map((l) => JSON.parse(l)),
    [a.receipt, b.receipt, c].map(({ receiptId, proofChainHash, timestamp }) => ({ receiptId, proofChainHash, timestamp })),
  );
  if (process.platform !== "win32") assert.equal((await fs.stat(file)).mode & 0o777, 0o600);
});

test("the copy is written before the tool runs, and the tool is told its receipt", async () => {
  const seen = [];
  const { gateway } = rig({ append: async (h) => { seen.push(h.receiptId); } });
  const out = await gateway.execute(call("db.write"), async (_args, { receipt }) => {
    assert.deepEqual(seen, [receipt.receiptId]);
    return receipt.receiptId;
  });
  assert.equal(out.result, out.receipt.receiptId);
});

test("if the copy cannot be written the tool does not run, and a refusal is recorded", async () => {
  const { gateway, storage } = rig({ append: async () => { throw new Error("disk full"); } });
  let ran = 0;
  const out = await gateway.execute(call("db.write"), async () => { ran++; });
  assert.equal(ran, 0);
  assert.equal(out.ok, false);
  assert.equal(out.error.code, "RECEIPT_WITNESS_FAILED");
  const stored = await storage.listReceipts();
  assert.deepEqual(stored.map((r) => [r.decision, r.denialReason]), [["DENY", "RECEIPT_WITNESS_FAILED"]]);
});

test("the folder is not created for you, and a witness without append is refused", async () => {
  const { gateway } = rig(fileReceiptWitness(path.join(os.tmpdir(), "strix-no-such-folder", "heads.jsonl")));
  assert.equal((await gateway.execute(call("db.write"), async () => 1)).ok, false);
  assert.throws(() => rig({}));
});

test("two gateways sharing a folder keep the copy in the same order as the receipts", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "strix-shared-"));
  const file = path.join(await fs.mkdtemp(path.join(os.tmpdir(), "strix-witness-")), "heads.jsonl");
  const signingKey = generateSigningKey("local-test");
  const gateways = [0, 1].map(() => createGateway({
    signingKey, storage: new JsonlStorage({ dir }), capabilities, receiptWitness: fileReceiptWitness(file),
    policy: { default: "DENY", riskOverrides: { LOW: "ALLOW" } },
  }));
  await Promise.all(Array.from({ length: 12 }, (_, i) => gateways[i % 2].execute(call("db.write"), async () => 1)));
  const ids = async (f) => (await fs.readFile(f, "utf8")).trim().split("\n").map((l) => JSON.parse(l).receiptId);
  assert.deepEqual(await ids(file), await ids(path.join(dir, "receipts.jsonl")));
});

test("a second copy that never answers refuses the call, before another process could take the chain lock", async () => {
  const { gateway } = rig({ append: () => new Promise(() => {}) });
  const started = Date.now();
  let ran = false;
  const out = await gateway.execute(call("db.write"), async () => { ran = true; });
  assert.equal(out.error.code, "RECEIPT_WITNESS_FAILED");
  assert.equal(ran, false);
  assert.ok(Date.now() - started < 8_000, "well under the 10 s after which the lock counts as abandoned");
});

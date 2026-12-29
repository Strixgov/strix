/**
 * approval.keepEvidence: the signed approval is stored beside the receipt, and
 * a call whose approval cannot be stored does not run.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  JsonlStorage, MemoryStorage, approverKeyId, createGateway, fileApprover, generateSigningKey, sha256Hex, signApprovalResponse,
} from "../src/index.mjs";

const cap = { id: "db.delete", name: "db.delete", risk: "HIGH", mode: "WRITE" };
const call = { capabilityId: "db.delete", action: "delete", args: { id: 42 }, actorId: "agent" };

async function rig({ storage, approval = {}, sign = true, whileDeciding = () => {} } = {}) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "strix-evidence-"));
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const x = publicKey.export({ format: "jwk" }).x;
  const kid = approverKeyId(x);
  const store = storage ?? new JsonlStorage({ dir });
  const gateway = createGateway({
    signingKey: generateSigningKey("local-test"),
    storage: store,
    policy: { default: "DENY", riskOverrides: { HIGH: "APPROVAL_REQUIRED" } },
    capabilities: { "db.delete": cap },
    approval: {
      keepEvidence: true,
      prompt: fileApprover({
        requestDir: path.join(dir, "asks"), timeoutMs: 3000, pollIntervalMs: 10,
        requireSignedResponse: sign, approverKeys: [{ publicKey: x, label: "alice" }],
        onRequestWritten: async (file, requestId) => {
          whileDeciding();
          const requestSha256 = sha256Hex(await fs.readFile(file, "utf8"));
          const decidedAt = new Date().toISOString();
          const signature = signApprovalResponse({ privateKey, kid, requestId, requestSha256, approved: true, decidedAt });
          await fs.writeFile(file.replace(".request.", ".response."), JSON.stringify({ approved: true, decidedAt, kid, signature }));
        },
      }),
      ...approval,
    },
  });
  let runs = 0;
  const execute = (c = call) => gateway.execute(c, async () => { runs++; return "done"; });
  return { dir, store, gateway, execute, runs: () => runs };
}

test("an approved call stores exactly what the approver signed, in its own file", async () => {
  const r = await rig();
  const result = await r.execute();
  assert.equal(result.ok, true);
  const file = path.join(r.dir, "signed-approvals.jsonl");
  const records = (await fs.readFile(file, "utf8")).trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(records.length, 1);
  assert.equal(records[0].receiptId, result.receipt.receiptId);
  assert.deepEqual(JSON.parse(records[0].request).invocation.args, { id: 42 });
  if (process.platform !== "win32") assert.equal((await fs.stat(file)).mode & 0o777, 0o600);
  // The receipt still holds only a hash of the call.
  const receipts = await fs.readFile(path.join(r.dir, "receipts.jsonl"), "utf8");
  assert.equal(receipts.includes("signature"), true);
  assert.equal(receipts.includes("requestedAt"), false);
  assert.equal("evidence" in result.receipt, false);
});

test("off by default: nothing extra is written", async () => {
  const r = await rig({ approval: { keepEvidence: undefined } });
  assert.equal((await r.execute()).ok, true);
  await assert.rejects(fs.access(path.join(r.dir, "signed-approvals.jsonl")));
});

const refused = async (r, c) => {
  const denials = [];
  r.gateway.on("denial", (d) => denials.push(d));
  const result = await r.execute(c);
  assert.equal(result.ok, false);
  assert.equal(result.error.code, "APPROVAL_EVIDENCE_FAILED");
  assert.equal(result.receipt.decision, "DENY");
  assert.equal(result.receipt.denialReason, "APPROVAL_EVIDENCE_FAILED");
  assert.equal(result.receipt.approvedBy, undefined);
  assert.equal(denials.length, 1);
  assert.equal("evidence" in denials[0].approval, false);
  assert.equal(r.runs(), 0, "the call must not run");
};

test("a failed write denies the call", async () => {
  const storage = new MemoryStorage();
  storage.appendApprovalEvidence = async () => { throw new Error("disk full"); };
  await refused(await rig({ storage }));
});

test("an unsigned approval denies the call", async () => {
  await refused(await rig({ sign: false }));
  // A custom approver that hands over the request but no signature.
  const request = JSON.stringify({ requestId: "x", invocation: call });
  const prompt = async () => ({ approved: true, reason: "USER_APPROVED", evidence: { request, response: { approved: true } } });
  await refused(await rig({ approval: { prompt } }));
});

test("a call changed while the approver was deciding is denied", async () => {
  const moving = { ...call, args: { id: 42 } };
  const r = await rig({ whileDeciding: () => { moving.args = { id: 43 }; } });
  await refused(r, moving);
});

test("settings that could never keep an approval are refused at startup", async () => {
  await assert.rejects(rig({ approval: { autoApprove: true } }), /autoApprove/);
  await assert.rejects(rig({ approval: { keepEvidence: "yes" } }), /true or false/);
  await assert.rejects(rig({ storage: { appendReceipt() {}, lastReceipt() {}, listReceipts() {}, getReceipt() {} } }), /appendApprovalEvidence/);
});

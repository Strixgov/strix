/**
 * `strix-verify chain --approvals`: who approved, checked against receipts and
 * approvals written by the real tool-gateway. One fault per test.
 */
import { before, test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  JsonlStorage, approverKeyId, computeInvocationHash, createGateway, fileApprover, generateSigningKey, sha256Hex, signApprovalResponse,
} from "../../tool-gateway/src/index.mjs";
import { verifyReceiptApprovals, verifyReceiptChain } from "../src/index.mjs";
import { receiptInvocationHash } from "../src/receipt-approvals.mjs";

const CLI = fileURLToPath(new URL("../bin/verify.mjs", import.meta.url));
const human = crypto.generateKeyPairSync("ed25519");
const publicKey = human.publicKey.export({ format: "jwk" }).x;
const stranger = crypto.generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }).x;
let dir, receipts, records, jwks;

before(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), "strix-approvals-"));
  const signingKey = generateSigningKey("local-test");
  jwks = { keys: [{ ...signingKey.publicKeyJwk, kid: signingKey.kid }] };
  await fs.writeFile(path.join(dir, "jwks.json"), JSON.stringify(jwks));
  const kid = approverKeyId(publicKey);
  const gateway = createGateway({
    signingKey, storage: new JsonlStorage({ dir }),
    policy: { default: "DENY", riskOverrides: { LOW: "ALLOW", HIGH: "APPROVAL_REQUIRED" } },
    capabilities: {
      "db.read": { id: "db.read", name: "db.read", risk: "LOW", mode: "READ" },
      "db.delete": { id: "db.delete", name: "db.delete", risk: "HIGH", mode: "WRITE" },
    },
    approval: {
      keepEvidence: true,
      prompt: fileApprover({
        requestDir: path.join(dir, "asks"), timeoutMs: 3000, pollIntervalMs: 10,
        requireSignedResponse: true, approverKeys: [{ publicKey }],
        onRequestWritten: async (file, requestId) => {
          const requestSha256 = sha256Hex(await fs.readFile(file, "utf8"));
          const decidedAt = new Date().toISOString();
          const signature = signApprovalResponse({ privateKey: human.privateKey, kid, requestId, requestSha256, approved: true, decidedAt });
          await fs.writeFile(file.replace(".request.", ".response."), JSON.stringify({ approved: true, decidedAt, kid, signature }));
        },
      }),
    },
  });
  const run = (capabilityId, args) => gateway.execute({ capabilityId, action: "x", args, actorId: "agent" }, async () => 1);
  await run("db.read", { id: 1 });
  await run("db.delete", { id: 42, note: "é \u2028", nested: { b: [1.5, null], a: true } });
  await run("db.delete", { id: 42, note: "é \u2028", nested: { b: [1.5, null], a: true } }); // same call again
  await run("db.delete", { id: 7 });
  const lines = async (f) => (await fs.readFile(path.join(dir, f), "utf8")).trim().split("\n").map((l) => JSON.parse(l));
  receipts = await lines("receipts.jsonl");
  records = await lines("signed-approvals.jsonl");
  assert.equal(records.length, 3);
});

const copy = (v) => structuredClone(v);
async function verify({ r = receipts, a = records, keys = [{ publicKey }], ...rest } = {}) {
  const chain = await verifyReceiptChain(r, { jwks });
  return verifyReceiptApprovals({ receipts: r, receiptResults: chain.receipts, records: a, approverKeys: keys, ...rest });
}
const only = (result, status, reason) => {
  assert.equal(result.ok, false);
  assert.deepEqual(result.receipts.filter((x) => x.status !== "APPROVED").map((x) => [x.status, x.reason]), [[status, reason]]);
};

test("genuine approvals verify, and reads that needed none are not counted", async () => {
  const result = await verify({ requireFor: ["HIGH", "CRITICAL"] });
  assert.deepEqual([result.ok, result.approved, result.checked], [true, 3, 3]);
});

test("both packages hash a call the same way", () => {
  for (const c of [{ capabilityId: "a", action: "b" }, { capabilityId: "a", action: "b", args: { z: 1, a: [null, "é", { y: -1.5e-7 }] }, actorId: "x", actorRole: "r" }]) {
    assert.equal(receiptInvocationHash(c), computeInvocationHash(c));
  }
});

test("altered approval text", async () => {
  const a = copy(records); a[2].request = a[2].request.replace('"id": 7', '"id": 8');
  only(await verify({ a }), "INVALID", "SIGNATURE_INVALID");
});

test("altered decision time", async () => {
  const a = copy(records); a[2].response.decidedAt = new Date(Date.parse(a[2].response.decidedAt) + 1000).toISOString();
  only(await verify({ a }), "INVALID", "SIGNATURE_INVALID");
});

test("a real approval moved onto a different call", async () => {
  const a = copy(records); [a[1].receiptId, a[2].receiptId] = [a[2].receiptId, a[1].receiptId];
  const result = await verify({ a });
  assert.deepEqual(result.receipts.map((x) => x.reason), [undefined, "DIFFERENT_CALL", "DIFFERENT_CALL"]);
});

test("one approval used for two identical calls", async () => {
  const a = copy(records); a[1] = { ...copy(a[0]), receiptId: a[1].receiptId };
  const result = await verify({ a });
  assert.deepEqual(result.receipts.map((x) => x.reason), ["APPROVAL_REUSED", "APPROVAL_REUSED", undefined]);
});

test("two approvals for one receipt", async () => {
  const a = copy(records); a[1].receiptId = a[0].receiptId;
  const result = await verify({ a });
  assert.deepEqual(result.receipts.map((x) => x.reason), ["MORE_THAN_ONE_APPROVAL", "NO_SIGNED_APPROVAL", undefined]);
});

test("an approval that is far too old for its receipt", async () => {
  // Re-signed by the real approver, so only the time is wrong.
  const a = copy(records);
  const asked = JSON.parse(a[2].request);
  const decidedAt = new Date(Date.parse(receipts[3].timestamp) - 60 * 60_000).toISOString();
  const signature = signApprovalResponse({ privateKey: human.privateKey, kid: a[2].response.kid, requestId: asked.requestId, requestSha256: sha256Hex(a[2].request), approved: true, decidedAt });
  a[2].response = { ...a[2].response, decidedAt, signature };
  only(await verify({ a }), "INVALID", "OUTSIDE_TIME_WINDOW");
  assert.equal((await verify({ a, maxAgeMs: 2 * 60 * 60_000 })).ok, true);
});

test("a key the caller did not supply is unverifiable, not invalid", async () => {
  const result = await verify({ keys: [{ publicKey: stranger }] });
  assert.deepEqual([...new Set(result.receipts.map((x) => `${x.status} ${x.reason}`))], ["UNVERIFIABLE APPROVER_KEY_NOT_SUPPLIED"]);
  assert.equal(result.ok, false);
});

test("a missing approval, and one hidden by stripping the unsigned hint", async () => {
  only(await verify({ a: records.slice(0, 2) }), "MISSING", "NO_SIGNED_APPROVAL");
  const r = copy(receipts); delete r[3].approvalReason;
  assert.equal((await verify({ r, a: records.slice(0, 2) })).ok, true, "why --require-approval exists");
  only(await verify({ r, a: records.slice(0, 2), requireFor: ["HIGH"] }), "MISSING", "NO_SIGNED_APPROVAL");
});

test("removing the last receipt leaves its approval behind", async () => {
  const r = receipts.slice(0, 3);
  assert.equal((await verifyReceiptChain(r, { jwks })).chainValid, true, "the chain alone cannot see this");
  const result = await verify({ r });
  assert.equal(result.ok, false);
  assert.deepEqual(result.unmatched.map((u) => u.receiptId), [receipts[3].receiptId]);
});

test("an altered receipt cannot be vouched for by its approval", async () => {
  const r = copy(receipts); r[3].risk = "LOW";
  only(await verify({ r }), "INVALID", "RECEIPT_NOT_VERIFIED");
});

test("malformed records fail without throwing; bad settings throw", async () => {
  for (const bad of [{ request: "not json" }, { request: 5 }, { response: null }, { response: { ...records[2].response, approved: false } }]) {
    const result = await verify({ a: [...records.slice(0, 2), { ...copy(records[2]), ...bad }] });
    assert.equal(result.ok, false);
  }
  only(await verify({ a: [...records.slice(0, 2), { ...records[2], schemaVersion: "2" }] }), "UNVERIFIABLE", "UNKNOWN_RECORD_VERSION");
  await assert.rejects(verify({ requireFor: ["high"] }), /unknown risk level/);
  await assert.rejects(verify({ keys: [{ publicKey: "short" }] }), /32 bytes/);
  await assert.rejects(verify({ r: [], a: [] }), /no receipts/);
});

const cli = (...extra) => spawnSync(process.execPath, [CLI, "chain", path.join(dir, "receipts.jsonl"), "--jwks", path.join(dir, "jwks.json"), ...extra], { encoding: "utf8" });

test("command line: names the approver, exits 1 on a bad approval and 2 on a mistake", async () => {
  const file = path.join(dir, "signed-approvals.jsonl");
  const good = cli("--approvals", file, "--approver-key", `alice=${publicKey}`, "--require-approval", "HIGH,CRITICAL");
  assert.equal(good.status, 0, good.stdout + good.stderr);
  assert.match(good.stdout, /Signed approvals:  3\/3/);
  assert.match(good.stdout, /APPROVED {2}alice \[key/);
  assert.equal(cli().status, 0, "unchanged without the new options");
  assert.equal(cli("--approvals", file, "--approver-key", stranger).status, 1);
  assert.equal(cli("--require-approval", "HIGH").status, 1);
  const json = cli("--json", "--approvals", file, "--approver-key", publicKey);
  assert.equal(JSON.parse(json.stdout).approvals.approved, 3);
  for (const wrong of [["--approvals", file], ["--approvals"], ["--approvals", "--json"], ["--require-approval", "high"], ["--approval-max-age", "5m", "--approver-key", publicKey]]) {
    assert.equal(cli(...wrong).status, 2, wrong.join(" "));
  }
});

test("command line: repeated --require-approval options add up", () => {
  const status = (...levels) => cli("--approvals", path.join(dir, "signed-approvals.jsonl"), "--approver-key", publicKey,
    ...levels.flatMap((l) => ["--require-approval", l])).status;
  assert.equal(status("LOW", "CRITICAL"), 1, "the allowed LOW read has no approval");
  assert.equal(status("CRITICAL"), 0, "control");
});

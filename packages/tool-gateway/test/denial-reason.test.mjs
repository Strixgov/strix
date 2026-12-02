// A DENY receipt carries the reason it was denied, as an UNSIGNED field set at
// mint time so it is persisted with the receipt (it used to be attached after
// the write, so the file store never kept it). The signed payload is frozen and
// must not change.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  createGateway, generateSigningKey, JsonlStorage, MemoryStorage,
  fixedApprover, alwaysDenyApprover, verifyReceipt,
} from "../src/index.mjs";

const caps = {
  "x.read": { id: "x.read", risk: "LOW", mode: "READ" },
  "x.write": { id: "x.write", risk: "HIGH", mode: "WRITE" },
  "x.del": { id: "x.del", risk: "CRITICAL", mode: "WRITE" },
};
const policy = {
  rules: { "x.read": "ALLOW", "x.write": "APPROVAL_REQUIRED", "x.del": "DENY" },
  default: "DENY",
  rateLimits: { "x.read": { windowMs: 60_000, max: 1 } },
};
const inv = (c) => ({ capabilityId: c, action: c, args: {} });
const mk = (storage, approval = { prompt: alwaysDenyApprover }) =>
  createGateway({ signingKey: generateSigningKey("local-test"), storage, policy, capabilities: caps, approval });

test("policy deny, rate limit, declined approval and disabled approval each persist a reason to disk", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "dr-"));
  const g = mk(new JsonlStorage({ dir }));
  await g.execute(inv("x.del"), () => 1);                 // policy deny
  await g.execute(inv("x.read"), () => 1);                // allowed (uses the 1 slot)
  await g.execute(inv("x.read"), () => 1);                // rate limited
  await g.execute(inv("x.write"), () => 1);               // approval declined
  const g2 = mk(new JsonlStorage({ dir }), { enabled: false });
  await g2.execute(inv("x.write"), () => 1);              // approval disabled
  const lines = (await fs.readFile(path.join(dir, "receipts.jsonl"), "utf8")).trim().split("\n").map((l) => JSON.parse(l));
  const byCap = lines.map((r) => [r.capabilityId, r.decision, r.denialReason]);
  assert.deepEqual(byCap, [
    ["x.del", "DENY", "EXACT_RULE"],
    ["x.read", "ALLOW", undefined],
    ["x.read", "DENY", "RATE_LIMITED"],
    ["x.write", "DENY", "USER_DENIED"],
    ["x.write", "DENY", "PROMPT_FAILED"],
  ]);
});

test("an unknown capability denies with UNKNOWN_CAPABILITY", async () => {
  const g = mk(new MemoryStorage());
  const out = await g.execute(inv("nope.nope"), () => 1);
  assert.equal(out.receipt.denialReason, "UNKNOWN_CAPABILITY");
});

test("recordDenial persists the adapter's reason", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "dr-"));
  const g = mk(new JsonlStorage({ dir }));
  await g.recordDenial({ invocation: inv("x.write"), capability: caps["x.write"], reason: "HARDFAIL_PATTERN" });
  const [r] = (await fs.readFile(path.join(dir, "receipts.jsonl"), "utf8")).trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(r.denialReason, "HARDFAIL_PATTERN");
});

test("ALLOW receipts carry no reason, and the reason is outside the signature", async () => {
  const sk = generateSigningKey("local-test");
  const g = createGateway({ signingKey: sk, storage: new MemoryStorage(), policy, capabilities: caps });
  const allow = await g.execute(inv("x.read"), () => 1);
  assert.equal("denialReason" in allow.receipt, false);
  const deny = await g.execute(inv("x.del"), () => 1);
  assert.equal(verifyReceipt(deny.receipt, sk.publicKey).status, "VERIFIED");
  // Editing or removing the unsigned reason does not break verification: it is advisory, not proof.
  const edited = { ...deny.receipt, denialReason: "SOMETHING_ELSE" };
  assert.equal(verifyReceipt(edited, sk.publicKey).status, "VERIFIED");
});

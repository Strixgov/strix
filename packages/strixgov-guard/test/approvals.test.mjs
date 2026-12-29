/**
 * strix-guard pending/approve/deny — the human side of the file-approver
 * contract. Pins: listing reads request files, approve/deny write the
 * response shape the gateway's fileApprover consumes, vanished requests
 * error (never a retroactive approval), request-id input is validated.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { listPending, removeExpiredRequests, respond } from "../src/approvals.mjs";
import { guardPaths } from "../src/paths.mjs";

const REQUEST_ID = "a1b2c3d4e5f60718a1b2c3d4e5f60718";

async function fixture() {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "strix-guard-appr-"));
  const home = path.join(dir, "guard-home");
  const paths = guardPaths(home);
  await fs.mkdir(paths.approvalsDir, { recursive: true });
  await fs.writeFile(
    path.join(paths.approvalsDir, `${REQUEST_ID}.request.json`),
    JSON.stringify({
      requestId: REQUEST_ID,
      requestedAt: "2026-07-06T12:00:00.000Z",
      capability: { id: "notion.pages.create", risk: "MEDIUM" },
      invocation: { capabilityId: "notion.pages.create", action: "call", args: { title: "x" } },
    }),
  );
  return { dir, paths, env: { STRIX_GUARD_HOME: home } };
}

test("listPending surfaces waiting requests", async () => {
  const f = await fixture();
  try {
    const pending = await listPending({ env: f.env });
    assert.equal(pending.length, 1);
    assert.equal(pending[0].requestId, REQUEST_ID);
    assert.equal(pending[0].capabilityId, "notion.pages.create");
    assert.equal(pending[0].risk, "MEDIUM");
  } finally {
    await fs.rm(f.dir, { recursive: true, force: true });
  }
});

test("approve writes the fileApprover response shape", async () => {
  const f = await fixture();
  try {
    const result = await respond(REQUEST_ID, { approved: true, allowUnsignedApproval: true, by: "alice", env: f.env });
    assert.equal(result.approved, true);
    const resp = JSON.parse(
      await fs.readFile(path.join(f.paths.approvalsDir, `${REQUEST_ID}.response.json`), "utf8"),
    );
    assert.deepEqual(resp, { approved: true, approvedBy: "alice", reason: "USER_APPROVED" });
    // First-approval activation moment recorded, local only.
    const state = JSON.parse(await fs.readFile(f.paths.statePath, "utf8"));
    assert.ok(state.firstApprovalAt);
  } finally {
    await fs.rm(f.dir, { recursive: true, force: true });
  }
});

test("deny writes approved:false", async () => {
  const f = await fixture();
  try {
    await respond(REQUEST_ID, { approved: false, by: "bob", env: f.env });
    const resp = JSON.parse(
      await fs.readFile(path.join(f.paths.approvalsDir, `${REQUEST_ID}.response.json`), "utf8"),
    );
    assert.equal(resp.approved, false);
    assert.equal(resp.reason, "USER_DENIED");
  } finally {
    await fs.rm(f.dir, { recursive: true, force: true });
  }
});

test("responding to a vanished request errors — never a retroactive approval", async () => {
  const f = await fixture();
  try {
    const gone = "0123456789abcdef0123456789abcdef";
    await assert.rejects(
      () => respond(gone, { approved: true, allowUnsignedApproval: true, env: f.env }),
      /no pending request/,
    );
  } finally {
    await fs.rm(f.dir, { recursive: true, force: true });
  }
});

test("request-id input is validated (no path traversal via id)", async () => {
  const f = await fixture();
  try {
    await assert.rejects(
      () => respond("../../etc/passwd", { approved: true, env: f.env }),
      /does not look like a request id/,
    );
  } finally {
    await fs.rm(f.dir, { recursive: true, force: true });
  }
});


test("unsigned approval API refuses by default without writing approval or activation state", async () => {
  const f = await fixture();
  try {
    await assert.rejects(() => respond(REQUEST_ID, { approved: true, env: f.env }), /unsigned approval refused by default/);
    await assert.rejects(fs.access(path.join(f.paths.approvalsDir, REQUEST_ID + ".response.json")), { code: "ENOENT" });
    await assert.rejects(fs.access(f.paths.statePath), { code: "ENOENT" });
  } finally {
    await fs.rm(f.dir, { recursive: true, force: true });
  }
});

test("CLI refuses implicit unsigned approval; explicit development opt-out still works", async () => {
  const f = await fixture();
  try {
    const cli = fileURLToPath(new URL("../bin/strix-guard.mjs", import.meta.url));
    const env = { ...process.env, ...f.env };
    const refused = spawnSync(process.execPath, [cli, "approve", REQUEST_ID], { env, encoding: "utf8" });
    assert.equal(refused.status, 1, refused.stderr);
    assert.match(refused.stderr, /unsigned approval refused by default/);
    const responsePath = path.join(f.paths.approvalsDir, REQUEST_ID + ".response.json");
    await assert.rejects(fs.access(responsePath), { code: "ENOENT" });
    const permitted = spawnSync(process.execPath, [cli, "approve", REQUEST_ID, "--unsigned-approvals"], { env, encoding: "utf8" });
    assert.equal(permitted.status, 0, permitted.stderr);
    assert.match(permitted.stderr, /explicitly writing an UNSIGNED approval/);
    assert.equal(JSON.parse(await fs.readFile(responsePath, "utf8")).approved, true);
  } finally {
    await fs.rm(f.dir, { recursive: true, force: true });
  }
});

test("CLI denial remains available with no signing key", async () => {
  const f = await fixture();
  try {
    const cli = fileURLToPath(new URL("../bin/strix-guard.mjs", import.meta.url));
    const result = spawnSync(process.execPath, [cli, "deny", REQUEST_ID], { env: { ...process.env, ...f.env }, encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
    const resp = JSON.parse(await fs.readFile(path.join(f.paths.approvalsDir, REQUEST_ID + ".response.json"), "utf8"));
    assert.equal(resp.approved, false);
  } finally {
    await fs.rm(f.dir, { recursive: true, force: true });
  }
});

test("requests nobody is waiting on are deleted, not listed", async () => {
  const f = await fixture();
  const put = (id, ms, over) => fs.writeFile(
    path.join(f.paths.approvalsDir, `${id}.request.json`),
    JSON.stringify({ requestedAt: new Date(Date.now() - ms).toISOString(), timeoutMs: 60_000, capability: { id }, ...over }),
  );
  const [old, justTimedOut, waiting] = ["a", "b", "c"].map((c) => c.repeat(32));
  try {
    await put(old, 120_000);
    await fs.writeFile(path.join(f.paths.approvalsDir, `${old}.response.json`), "{}");
    await put(justTimedOut, 61_000);
    await put(waiting, 1000);
    assert.deepEqual((await listPending({ env: f.env })).map((p) => p.requestId).sort(), [REQUEST_ID, waiting].sort());
    // The fixture request records no timeout, so Guard cannot tell and keeps it.
    assert.deepEqual((await fs.readdir(f.paths.approvalsDir)).sort(), [REQUEST_ID, justTimedOut, waiting].map((id) => `${id}.request.json`).sort());
    assert.equal(await removeExpiredRequests({ env: f.env, now: () => Date.now() + 300_000 }), 2);
    assert.equal(await removeExpiredRequests({ env: { STRIX_GUARD_HOME: path.join(f.dir, "none") } }), 0);
  } finally {
    await fs.rm(f.dir, { recursive: true, force: true });
  }
});

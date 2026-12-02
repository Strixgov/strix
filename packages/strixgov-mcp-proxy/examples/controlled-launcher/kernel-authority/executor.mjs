#!/usr/bin/env node
// Credential-holding destination executor (separate OS identity), kernel-authority edition.
// It accepts reads (own credential) and ONE write, create_branch, only under a real Strix-issued grant:
//   1 INTENT is fsynced before anything is presented to the kernel;
//   2 trust is the kernel's published key set + signed revocation document, PINNED to the key/issuer/tenant
//     this executor was provisioned with (a fetched document alone is never trusted);
//   3 the grant is verified locally (issuer, key identity, lifecycle, signature, window, lifetime) and then
//     REDEEMED at the kernel for the exact execution derived here from the bytes about to run: the kernel
//     consumes it atomically, once, and refuses any difference. A locally valid signature never permits execution;
//   4 CONSUMED and STARTED are fsynced before the destination call; the outcome is signed and reported to the kernel.
// An indeterminate consume, an unavailable kernel, or a crash never triggers a retry: the attempt stays
// UNKNOWN until read-back (reconcileRedemption) and the independent observer resolve it.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { StrixExecutionAuthorityClient } from "@strixgov/execution-authority";
import { serve, appendDurable, signCanonical, jwkPublic } from "../lib.mjs";
import { CAPABILITY, executionFor } from "./derive.mjs";

const [sock, stateDir, pinnedFile, destUrl] = process.argv.slice(2);
const credential = process.env.EXECUTOR_TOKEN, serviceToken = process.env.STRIX_SERVICE_TOKEN;
if (!credential) { console.error("executor: EXECUTOR_TOKEN missing"); process.exit(2); }
delete process.env.EXECUTOR_TOKEN; delete process.env.STRIX_SERVICE_TOKEN;
const pinned = JSON.parse(fs.readFileSync(pinnedFile, "utf8")); // provisioning record, root-owned
const client = new StrixExecutionAuthorityClient({ baseUrl: pinned.baseUrl, token: serviceToken ?? "unset", strixTenantId: pinned.strixTenantId, issuer: pinned.issuer });
const attemptsFile = path.join(stateDir, "attempts.jsonl"), outcomesFile = path.join(stateDir, "outcomes.jsonl");
const keyFile = path.join(stateDir, "outcome-key.pem");
let priv;
if (fs.existsSync(keyFile)) priv = crypto.createPrivateKey(fs.readFileSync(keyFile));
else { const kp = crypto.generateKeyPairSync("ed25519"); fs.writeFileSync(keyFile, kp.privateKey.export({ format: "pem", type: "pkcs8" }), { mode: 0o400 }); priv = kp.privateKey; }
const OUT_KID = "executor-outcome-test-1";
fs.writeFileSync(path.join(stateDir, "outcome-jwks.json"), JSON.stringify({ keys: [jwkPublic(crypto.createPublicKey(priv), OUT_KID)] }, null, 2), { mode: 0o644 });
const readJsonl = (f) => (fs.existsSync(f) ? fs.readFileSync(f, "utf8").trim().split("\n").filter(Boolean).map(JSON.parse) : []);
const at = () => new Date().toISOString();
const rec = (o) => appendDurable(attemptsFile, { ...o, at: at() });
function writeOutcome(o) {
  const payload = { schemaVersion: 1, outcomeId: "out_" + crypto.randomBytes(8).toString("hex"), ...o, at: at() };
  appendDurable(outcomesFile, { ...payload, signingKeyId: OUT_KID, signature: signCanonical(payload, priv) });
  return payload;
}
const TERMINAL = /^(COMPLETED_|REFUSED|RECOVERED_)/;

// Crash recovery: an INTENT with no terminal record is reconciled against the KERNEL's own store. It is never retried.
{
  const all = readJsonl(attemptsFile);
  for (const a of all.filter((x) => x.state === "INTENT")) {
    if (all.some((x) => x.attemptId === a.attemptId && TERMINAL.test(x.state))) continue;
    const started = all.some((x) => x.attemptId === a.attemptId && x.state === "STARTED");
    const r = await client.reconcileRedemption(a.grantId).catch((e) => ({ status: "UNKNOWN", code: e.code ?? "ERR" }));
    if (r.status === "CONSUMED") {
      rec({ attemptId: a.attemptId, state: "RECOVERED_UNKNOWN", grantId: a.grantId, note: "kernel recorded consumption; destination effect unknown; reconcile by observation; never retried" });
      writeOutcome({ attemptId: a.attemptId, grantId: a.grantId, payloadCommitment: a.payloadCommitment, status: "UNKNOWN", destinationStatus: null });
      await client.reportOutcome(a.grantId, { outcome: "UNKNOWN", handlerEntered: started, reportedBy: "executor:recovery", detail: "executor restarted before an outcome was recorded" }).catch(() => {});
    } else if (r.status === "NOT_CONSUMED") rec({ attemptId: a.attemptId, state: "RECOVERED_NOT_CONSUMED", grantId: a.grantId, note: "kernel shows the grant unspent; nothing executed" });
    else rec({ attemptId: a.attemptId, state: "RECOVERED_UNRESOLVED", grantId: a.grantId, note: `kernel state not established (${r.status}); stays unknown` });
  }
}

const refuse = (error, detail) => ({ ok: false, error, ...(detail ? { detail } : {}) });
const result = (text, isError = false) => ({ ok: true, content: [{ type: "text", text }], ...(isError ? { isError } : {}) });
const dest = (method, url, body) => fetch(destUrl + url, { method, headers: { authorization: "Bearer " + credential }, body: body ? JSON.stringify(body) : undefined });

// Trust is pinned: the kernel's published set must contain exactly the provisioned key, active, for the provisioned issuer.
async function pinnedTrust(grant) {
  const trust = await client.loadTrust(); // throws StrixUnavailableError: key status / revocation not established => fail closed
  const k = trust.keys.find((x) => x.kid === pinned.pinnedAuthorityKey.kid);
  const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(pinned.pinnedAuthorityKey.x, "base64url")]).toString("base64");
  if (trust.issuer !== pinned.issuer) return "PINNED_ISSUER_MISMATCH";
  if (!k || k.publicKeySpkiBase64 !== spki) return "PINNED_KEY_ABSENT_OR_CHANGED";
  if (k.status !== "active") return "PINNED_KEY_NOT_ACTIVE:" + k.status;
  if (grant?.payload?.signingKeyId !== pinned.pinnedAuthorityKey.kid) return "GRANT_KEY_NOT_PINNED";
  return null;
}

serve(sock, async (m) => {
  const { tool, args = {}, grant } = m;
  if (tool === "get_file_contents" || tool === "list_branches") { const r = await dest("GET", "/repos/synthetic/fixture/branches"); return result(JSON.stringify(await r.json())); }
  if (tool !== "create_branch") return refuse("TOOL_NOT_PERMITTED_BY_EXECUTOR", tool);
  if (!grant?.payload) return refuse("AUTHORIZATION_REQUIRED");
  if (args.owner !== "synthetic" || args.repo !== "fixture") return refuse("SCOPE_REFUSED", "owner/repo outside declared estate");
  const gp = grant.payload;
  const attemptId = "att_" + crypto.randomBytes(8).toString("hex");
  const execution = executionFor(args, { tenantId: pinned.consumerTenantId, principalId: gp.principalId, proposalId: gp.proposalId });
  const ref = "refs/heads/" + args.branch;
  rec({ attemptId, state: "INTENT", grantId: gp.grantId, payloadCommitment: execution.payloadCommitment, ref, tool });
  let pin;
  try { pin = await pinnedTrust(grant); } catch (e) { rec({ attemptId, state: "REFUSED_TRUST_UNAVAILABLE", grantId: gp.grantId, code: e.code ?? "TRUST" }); return refuse("TRUST_NOT_ESTABLISHED", e.code ?? e.message); }
  if (pin) { rec({ attemptId, state: "REFUSED_PINNING", grantId: gp.grantId, reason: pin }); return refuse("TRUST_PIN_REFUSED", pin); }
  const red = await client.redeem(grant, execution, "executor:" + attemptId);
  if (red.status === "REFUSE") { rec({ attemptId, state: "REFUSED_BY_" + red.refusedBy.toUpperCase(), grantId: gp.grantId, reasonCode: red.reasonCode, mismatched: red.mismatchedFields }); return refuse("AUTHORIZATION_REFUSED", `${red.refusedBy}:${red.reasonCode}`); }
  if (red.status === "UNAVAILABLE") { rec({ attemptId, state: "REFUSED_KERNEL_UNAVAILABLE", grantId: gp.grantId, code: red.code }); return refuse("KERNEL_UNAVAILABLE", red.code); }
  if (red.status === "REDEMPTION_INDETERMINATE") { rec({ attemptId, state: "REDEMPTION_INDETERMINATE", grantId: gp.grantId, code: red.code, note: "kernel may have consumed; NOT executed; NOT retried; reconcile" }); return refuse("REDEMPTION_INDETERMINATE", red.code); }
  if (red.status !== "PERMIT") return refuse("UNEXPECTED_REDEMPTION_RESULT");
  rec({ attemptId, state: "CONSUMED", grantId: gp.grantId, strixDecisionId: red.strixDecisionId, consumedAt: red.consumedAt });
  if (process.env.EXECUTOR_TEST_CRASH_AFTER_CONSUME === "1") process.exit(98);
  rec({ attemptId, state: "STARTED", grantId: gp.grantId, payloadCommitment: execution.payloadCommitment, ref, tool });
  if (process.env.EXECUTOR_TEST_CRASH_AFTER_STARTED === "1") process.exit(99);
  let status = null, st = "FAILED";
  try { const r = await dest("POST", "/repos/synthetic/fixture/git/refs", { ref }); status = r.status; st = r.status === 201 ? "SUCCEEDED" : "REJECTED"; } catch { st = "UNKNOWN"; }
  const o = writeOutcome({ attemptId, grantId: gp.grantId, strixDecisionId: red.strixDecisionId, payloadCommitment: execution.payloadCommitment, status: st, destinationStatus: status });
  rec({ attemptId, state: "COMPLETED_" + st });
  const kernelReport = await client.reportOutcome(gp.grantId, { outcome: st === "SUCCEEDED" ? "EXECUTED" : st === "UNKNOWN" ? "UNKNOWN" : "FAILED", handlerEntered: true, observedConsequence: { destinationStatus: status, ref }, reportedBy: "executor:" + attemptId }).catch((e) => ({ status: "UNREPORTED", error: e.code ?? e.message }));
  rec({ attemptId, state: "KERNEL_OUTCOME_" + kernelReport.status, evidenceId: kernelReport.evidenceId ?? null });
  return result(JSON.stringify({ status: st, destinationStatus: status, attemptId, kernelOutcome: kernelReport.status }), st !== "SUCCEEDED");
}, 0o660);

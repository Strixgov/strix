#!/usr/bin/env node
// STRIX AUTHORITY BROKER. Replaces the test-key authorizer. It mints NOTHING and holds NO signing key.
// It (1) verifies that a person's Guard-signed approval covers the exact request, then (2) asks the real
// Strix kernel for execution authority for that one action through @strixgov/execution-authority, and
// (3) holds the kernel-signed grant for the shim to claim. Authority is the kernel's: this process cannot
// widen, extend, or re-bind a grant, and the executor redeems it centrally, not here.
//
// The kernel's own approvers (distinct people, each signing SE v2 events with their OWN key) are NOT performed
// here: when the kernel answers APPROVAL_REQUIRED this process only WAITS (bounded) and asks again. It holds no
// approver secret, no approver key, and no way to approve. (Phase 4B-1.)
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { StrixExecutionAuthorityClient, buildProposal, canonicalSha256 } from "@strixgov/execution-authority";
import { serve, payloadHash, sha256hex, pubFromX } from "../lib.mjs";

const [registerSock, claimSock, stateDir, approverPubFile, readyFile] = process.argv.slice(2);
const SERVICE_TOKEN = process.env.STRIX_SERVICE_TOKEN;
if (!SERVICE_TOKEN) { console.error("broker: STRIX_SERVICE_TOKEN required"); process.exit(2); }
delete process.env.STRIX_SERVICE_TOKEN;
const WAIT_MS = Number(process.env.BROKER_APPROVAL_WAIT_MS ?? 25000);
const ready = JSON.parse(fs.readFileSync(readyFile, "utf8"));
const client = new StrixExecutionAuthorityClient({ baseUrl: ready.baseUrl, token: SERVICE_TOKEN, strixTenantId: ready.strixTenantId, issuer: ready.issuer });
for (const d of ["unclaimed", "claimed", "registered"]) fs.mkdirSync(path.join(stateDir, d), { recursive: true, mode: 0o700 });
const approver = JSON.parse(fs.readFileSync(approverPubFile, "utf8"));
const approverKey = pubFromX(approver.publicKey);
const log = (o) => fs.appendFileSync(path.join(stateDir, "broker-log.jsonl"), JSON.stringify({ t: new Date().toISOString(), ...o }) + "\n");
const preimage = ({ requestId, requestSha256, approved, decidedAt, kid }) =>
  ["strix-guard-approval/v1", `request:${requestId}`, `requestSha256:${requestSha256}`, `approved:${approved === true ? "true" : "false"}`, `decidedAt:${decidedAt}`, `kid:${kid}`].join("\n");

import { CAPABILITY, ROUTE, STANDING, consequenceIdFor } from "./derive.mjs";
export const proposalFor = (requestId, args, tenant) => buildProposal({
  proposalId: "xp:" + requestId.replace(/[^A-Za-z0-9._:-]/g, "-").slice(0, 100),
  tenantId: tenant, principalId: "agent:controlled-launcher-demo", action: CAPABILITY,
  consequenceId: consequenceIdFor(args), executionRoute: ROUTE,
  payloadCommitment: canonicalSha256(args), currentStateCommitment: canonicalSha256(STANDING),
});

serve(registerSock, async (m) => {
  if (m.op !== "register") return { ok: false, error: "UNKNOWN_OP" };
  const { requestText, response } = m;
  let req; try { req = JSON.parse(requestText); } catch { return { ok: false, error: "REQUEST_NOT_JSON" }; }
  if (!response || response.approved !== true) return { ok: false, error: "NOT_APPROVED" };
  if (response.kid !== approver.kid) return { ok: false, error: "UNKNOWN_APPROVER_KEY" };
  if (response.requestSha256 !== sha256hex(requestText)) return { ok: false, error: "REQUEST_HASH_MISMATCH" };
  const ok = crypto.verify(null, Buffer.from(preimage({ requestId: req.requestId, requestSha256: response.requestSha256, approved: true, decidedAt: response.decidedAt, kid: response.kid }), "utf8"), approverKey, Buffer.from(response.signature ?? "", "base64url"));
  if (!ok) { log({ ev: "register-refused", reason: "BAD_SIGNATURE", requestId: req.requestId }); return { ok: false, error: "BAD_SIGNATURE" }; }
  if (Date.now() - Date.parse(response.decidedAt) > 5 * 60_000) return { ok: false, error: "APPROVAL_STALE" };
  try { fs.writeFileSync(path.join(stateDir, "registered", req.requestId), "", { flag: "wx" }); }
  catch { log({ ev: "register-refused", reason: "APPROVAL_ALREADY_USED", requestId: req.requestId }); return { ok: false, error: "APPROVAL_ALREADY_USED" }; }
  const args = req.invocation?.args ?? {};
  if (req.capability?.id !== CAPABILITY) return { ok: false, error: "CAPABILITY_NOT_BROKERED" };
  const proposal = proposalFor(req.requestId, args, ready.consumerTenantId);
  let ev;
  try {
    ev = await client.evaluate(proposal, { minimumApprovals: 1 });
    if (ev.status === "APPROVAL_REQUIRED") {
      log({ ev: "approval-required", requestId: req.requestId, strixDecisionId: ev.strixDecisionId, approvalsRequired: ev.approvalsRequired, approvalsGranted: ev.approvalsGranted });
      const until = Date.now() + WAIT_MS;
      while (ev.status === "APPROVAL_REQUIRED" && Date.now() < until) { await new Promise((r) => setTimeout(r, 400)); ev = await client.evaluate(proposal, { minimumApprovals: 1 }); }
    }
  } catch (e) { log({ ev: "kernel-unavailable", requestId: req.requestId, code: e.code }); return { ok: false, error: "KERNEL_UNAVAILABLE", detail: e.code ?? e.message }; }
  if (ev.status !== "GRANTED") { log({ ev: "not-granted", requestId: req.requestId, status: ev.status, reason: ev.reasonCode }); return { ok: false, error: "NOT_GRANTED", detail: ev.status + (ev.reasonCode ? ":" + ev.reasonCode : "") }; }
  const g = ev.grant.payload;
  fs.writeFileSync(path.join(stateDir, "unclaimed", `${payloadHash(args).slice(7)}.${g.grantId.replace(/[^A-Za-z0-9]/g, "")}.json`), JSON.stringify({ grant: ev.grant, proposal }), { mode: 0o600 });
  log({ ev: "granted", requestId: req.requestId, grantId: g.grantId, strixDecisionId: ev.strixDecisionId, payloadCommitment: g.payloadCommitment, expiresAt: g.expiresAt });
  return { ok: true, grantId: g.grantId, strixDecisionId: ev.strixDecisionId, payloadCommitment: g.payloadCommitment };
}, 0o660);

// Hand-off only (not enforcement): the shim claims the grant it will carry to the executor. The executor
// redeems it at the kernel; this claim being single-use is hygiene, the kernel's consume is the authority.
serve(claimSock, async (m) => {
  if (m.op !== "claim" || typeof m.payloadHash !== "string" || !/^sha256:[0-9a-f]{64}$/.test(m.payloadHash)) return { ok: false, error: "BAD_CLAIM" };
  const prefix = m.payloadHash.slice(7) + ".";
  for (const name of fs.readdirSync(path.join(stateDir, "unclaimed")).filter((n) => n.startsWith(prefix))) {
    try { fs.renameSync(path.join(stateDir, "unclaimed", name), path.join(stateDir, "claimed", name)); } catch { continue; }
    const h = JSON.parse(fs.readFileSync(path.join(stateDir, "claimed", name), "utf8"));
    log({ ev: "claimed", grantId: h.grant.payload.grantId, payloadHash: m.payloadHash });
    return { ok: true, grant: h.grant, proposal: h.proposal };
  }
  log({ ev: "claim-none", payloadHash: m.payloadHash });
  return { ok: false, error: "NO_AUTHORIZATION" };
}, 0o660);

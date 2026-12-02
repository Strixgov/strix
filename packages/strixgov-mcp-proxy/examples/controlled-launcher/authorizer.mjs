#!/usr/bin/env node
// TEST-KEY authorization service (stands in for the Strix kernel; NOT a production minter).
// Mints an execution_authorization_v1 token only from an approver-signed approval of the EXACT request,
// pinned to the Guard approver public key. The token binds payloadHash = SHA-256(SCJ v1(args)).
// Tokens are claimed once (atomic rename); an approval request id can be registered once.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { serve, payloadHash, sha256hex, signCanonical, jwkPublic, pubFromX, canonicalizeJSON } from "./lib.mjs";

const [registerSock, claimSock, stateDir, approverPubFile, tenantId, environment] = process.argv.slice(2);
const KID = "mode3-authz-test-1";
for (const d of ["unclaimed", "claimed", "registered"]) fs.mkdirSync(path.join(stateDir, d), { recursive: true, mode: 0o700 });
const keyFile = path.join(stateDir, "private.pem");
let priv;
if (fs.existsSync(keyFile)) priv = crypto.createPrivateKey(fs.readFileSync(keyFile));
else {
  const kp = crypto.generateKeyPairSync("ed25519");
  fs.writeFileSync(keyFile, kp.privateKey.export({ format: "pem", type: "pkcs8" }), { mode: 0o400 });
  priv = kp.privateKey;
}
const pub = crypto.createPublicKey(priv);
fs.writeFileSync(path.join(stateDir, "jwks.json"), JSON.stringify({ keys: [jwkPublic(pub, KID)] }, null, 2), { mode: 0o644 });
const approver = JSON.parse(fs.readFileSync(approverPubFile, "utf8"));
const approverKey = pubFromX(approver.publicKey);
const log = (o) => fs.appendFileSync(path.join(stateDir, "authorizer-log.jsonl"), JSON.stringify({ t: new Date().toISOString(), ...o }) + "\n");

// Mirrors @strixgov/guard approvalPreimage (strix-guard-approval/v1).
const preimage = ({ requestId, requestSha256, approved, decidedAt, kid }) =>
  ["strix-guard-approval/v1", `request:${requestId}`, `requestSha256:${requestSha256}`, `approved:${approved === true ? "true" : "false"}`, `decidedAt:${decidedAt}`, `kid:${kid}`].join("\n");

serve(registerSock, async (m) => {
  if (m.op !== "register") return { ok: false, error: "UNKNOWN_OP" };
  const { requestText, response } = m;
  let req;
  try { req = JSON.parse(requestText); } catch { return { ok: false, error: "REQUEST_NOT_JSON" }; }
  if (!response || response.approved !== true) return { ok: false, error: "NOT_APPROVED" };
  if (response.kid !== approver.kid) return { ok: false, error: "UNKNOWN_APPROVER_KEY" };
  if (response.requestSha256 !== sha256hex(requestText)) return { ok: false, error: "REQUEST_HASH_MISMATCH" };
  const ok = crypto.verify(null, Buffer.from(preimage({ requestId: req.requestId, requestSha256: response.requestSha256, approved: true, decidedAt: response.decidedAt, kid: response.kid }), "utf8"), approverKey, Buffer.from(response.signature ?? "", "base64url"));
  if (!ok) { log({ ev: "register-refused", reason: "BAD_SIGNATURE", requestId: req.requestId }); return { ok: false, error: "BAD_SIGNATURE" }; }
  if (Date.now() - Date.parse(response.decidedAt) > 5 * 60_000) return { ok: false, error: "APPROVAL_STALE" };
  try { fs.writeFileSync(path.join(stateDir, "registered", req.requestId), "", { flag: "wx" }); }
  catch { log({ ev: "register-refused", reason: "APPROVAL_ALREADY_USED", requestId: req.requestId }); return { ok: false, error: "APPROVAL_ALREADY_USED" }; }
  const args = req.invocation?.args ?? {};
  const now = Date.now();
  const payload = {
    schemaVersion: 1, authorizationId: "authz_" + crypto.randomBytes(8).toString("hex"), decisionId: "dec_" + req.requestId,
    capabilityId: req.capability.id, actorId: "agent:controlled-launcher-demo", actorClass: "agent",
    payloadHash: payloadHash(args), tenantId, environment, nonce: crypto.randomBytes(16).toString("hex"),
    issuedAt: new Date(now).toISOString().replace(/\.\d+Z$/, "Z"), expiresAt: new Date(now + Number(process.env.AUTHZ_TTL_MS ?? 60000)).toISOString().replace(/\.\d+Z$/, "Z"),
  };
  const token = { ...payload, signingKeyId: KID, signature: signCanonical(payload, priv) };
  const file = path.join(stateDir, "unclaimed", `${payload.payloadHash.slice(7)}.${payload.authorizationId}.json`);
  fs.writeFileSync(file, JSON.stringify(token), { mode: 0o600 });
  log({ ev: "minted", requestId: req.requestId, authorizationId: payload.authorizationId, payloadHash: payload.payloadHash, capabilityId: payload.capabilityId });
  return { ok: true, authorizationId: payload.authorizationId, payloadHash: payload.payloadHash };
}, 0o660);

serve(claimSock, async (m) => {
  if (m.op !== "claim" || typeof m.payloadHash !== "string" || !/^sha256:[0-9a-f]{64}$/.test(m.payloadHash)) return { ok: false, error: "BAD_CLAIM" };
  const prefix = m.payloadHash.slice(7) + ".";
  for (const name of fs.readdirSync(path.join(stateDir, "unclaimed")).filter((n) => n.startsWith(prefix))) {
    try { fs.renameSync(path.join(stateDir, "unclaimed", name), path.join(stateDir, "claimed", name)); }
    catch { continue; } // lost the race: another claimant took it
    const token = JSON.parse(fs.readFileSync(path.join(stateDir, "claimed", name), "utf8"));
    if (m.capabilityId && token.capabilityId !== m.capabilityId) { log({ ev: "claim-capability-mismatch", name }); continue; }
    log({ ev: "claimed", authorizationId: token.authorizationId, payloadHash: m.payloadHash });
    return { ok: true, token };
  }
  log({ ev: "claim-none", payloadHash: m.payloadHash });
  return { ok: false, error: "NO_AUTHORIZATION" };
}, 0o660);

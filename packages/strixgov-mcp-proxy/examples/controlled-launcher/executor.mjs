#!/usr/bin/env node
// Credential-holding destination executor (separate OS identity). Accepts ONLY:
//   reads  -> performed with its own credential (no token needed)
//   create_branch -> requires a valid, exact-payload, single-use execution_authorization_v1 token
// Everything else is refused. It trusts neither the shim nor the proxy: the token is validated here with
// the published @strixgov/mcp-token-validator against the authorizer's JWKS.
// Write-ahead attempt accounting: STARTED is fsynced BEFORE the destination is called. A crash leaves STARTED
// with no outcome; on restart it is recorded UNKNOWN (never auto-retried) and reconciled by the observer.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { validateAuthorization } from "@strixgov/mcp-token-validator";
import { serve, payloadHash, appendDurable, burnOnce, signCanonical, jwkPublic } from "./lib.mjs";

const [sock, stateDir, authzJwksFile, destUrl, tenantId, environment] = process.argv.slice(2);
const credential = process.env.EXECUTOR_TOKEN; // delivered only to this process's environment
if (!credential) { console.error("executor: EXECUTOR_TOKEN missing"); process.exit(2); }
delete process.env.EXECUTOR_TOKEN;
fs.mkdirSync(path.join(stateDir, "nonces"), { recursive: true, mode: 0o755 });
const attemptsFile = path.join(stateDir, "attempts.jsonl");
const outcomesFile = path.join(stateDir, "outcomes.jsonl");
const keyFile = path.join(stateDir, "outcome-key.pem");
let priv;
if (fs.existsSync(keyFile)) priv = crypto.createPrivateKey(fs.readFileSync(keyFile));
else { const kp = crypto.generateKeyPairSync("ed25519"); fs.writeFileSync(keyFile, kp.privateKey.export({ format: "pem", type: "pkcs8" }), { mode: 0o400 }); priv = kp.privateKey; }
const OUT_KID = "executor-outcome-test-1";
fs.writeFileSync(path.join(stateDir, "outcome-jwks.json"), JSON.stringify({ keys: [jwkPublic(crypto.createPublicKey(priv), OUT_KID)] }, null, 2), { mode: 0o644 });

// Crash recovery: STARTED without a terminal record -> UNKNOWN (reconcile against the destination; never retried here).
const readJsonl = (f) => (fs.existsSync(f) ? fs.readFileSync(f, "utf8").trim().split("\n").filter(Boolean).map(JSON.parse) : []);
{
  const done = new Set(readJsonl(outcomesFile).map((o) => o.attemptId));
  for (const a of readJsonl(attemptsFile).filter((x) => x.state === "STARTED" && !done.has(x.attemptId))) {
    appendDurable(attemptsFile, { attemptId: a.attemptId, state: "RECOVERED_UNKNOWN", at: new Date().toISOString(), note: "no outcome recorded before restart; reconcile against destination" });
    writeOutcome({ attemptId: a.attemptId, authorizationId: a.authorizationId, payloadHash: a.payloadHash, status: "UNKNOWN", destinationStatus: null });
  }
}

function writeOutcome(o) {
  const payload = { schemaVersion: 1, outcomeId: "out_" + crypto.randomBytes(8).toString("hex"), ...o, at: new Date().toISOString() };
  appendDurable(outcomesFile, { ...payload, signingKeyId: OUT_KID, signature: signCanonical(payload, priv) });
  return payload;
}
const authzJwks = () => JSON.parse(fs.readFileSync(authzJwksFile, "utf8"));
const refuse = (error, detail) => ({ ok: false, error, ...(detail ? { detail } : {}) });
const result = (text, isError = false) => ({ ok: true, content: [{ type: "text", text }], ...(isError ? { isError } : {}) });
const dest = (method, url, body) => fetch(destUrl + url, { method, headers: { authorization: "Bearer " + credential }, body: body ? JSON.stringify(body) : undefined });

serve(sock, async (m) => {
  const { tool, args = {}, token } = m;
  if (tool === "get_file_contents" || tool === "list_branches") {
    const r = await dest("GET", "/repos/synthetic/fixture/branches");
    return result(JSON.stringify(await r.json()));
  }
  if (tool !== "create_branch") return refuse("TOOL_NOT_PERMITTED_BY_EXECUTOR", tool);
  if (!token) return refuse("AUTHORIZATION_REQUIRED");
  if (args.owner !== "synthetic" || args.repo !== "fixture") return refuse("SCOPE_REFUSED", "owner/repo outside declared estate");
  const ph = payloadHash(args);
  const v = await validateAuthorization(token, {
    jwks: authzJwks(), expectedTenantId: tenantId, expectedEnvironment: environment, expectedActorClass: "agent",
    burnNonce: async (n) => burnOnce(path.join(stateDir, "nonces"), n),
  });
  if (!v.ok) return refuse("AUTHORIZATION_INVALID", v.reason);
  if (v.capabilityId !== "mcp.github.create_branch") return refuse("AUTHORIZATION_CAPABILITY_MISMATCH");
  if (v.payloadHash !== ph) return refuse("AUTHORIZATION_PAYLOAD_MISMATCH"); // nonce already burned: a mismatched use consumes the token
  const attemptId = "att_" + crypto.randomBytes(8).toString("hex");
  appendDurable(attemptsFile, { attemptId, state: "STARTED", authorizationId: v.authorizationId, payloadHash: ph, tool, ref: "refs/heads/" + args.branch, at: new Date().toISOString() });
  if (process.env.EXECUTOR_TEST_CRASH_AFTER_STARTED === "1") process.exit(99); // test hook: crash-recovery scenario
  let status = null, st = "FAILED";
  try { const r = await dest("POST", "/repos/synthetic/fixture/git/refs", { ref: "refs/heads/" + args.branch }); status = r.status; st = r.status === 201 ? "SUCCEEDED" : "REJECTED"; } catch { st = "UNKNOWN"; }
  const o = writeOutcome({ attemptId, authorizationId: v.authorizationId, payloadHash: ph, status: st, destinationStatus: status });
  appendDurable(attemptsFile, { attemptId, state: "COMPLETED_" + st, at: o.at });
  return result(JSON.stringify({ status: st, destinationStatus: status, attemptId }), st !== "SUCCEEDED");
}, 0o660);

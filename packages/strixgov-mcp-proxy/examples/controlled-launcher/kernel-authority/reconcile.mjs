#!/usr/bin/env node
// Independent observer (separate OS identity, read-only destination credential), kernel-authority edition.
// Three evidence classes stay SEPARATE in every row:
//   authorization  - the kernel's consumption fact (CONSUMED record; never evidence the branch exists)
//   executorReport - the executor's signed outcome (self-report)
//   observation    - the destination state this process read itself
// Every attempt that reached CONSUMED gets a row; attempts refused before consumption are counted, not judged.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { canonicalizeJSON } from "../lib.mjs";
const [stateDir, destUrl, out] = process.argv.slice(2);
const jl = (f) => (fs.existsSync(f) ? fs.readFileSync(f, "utf8").trim().split("\n").filter(Boolean).map(JSON.parse) : []);
const pub = crypto.createPublicKey({ key: JSON.parse(fs.readFileSync(path.join(stateDir, "outcome-jwks.json"), "utf8")).keys[0], format: "jwk" });
const attempts = jl(path.join(stateDir, "attempts.jsonl")), outcomes = jl(path.join(stateDir, "outcomes.jsonl"));
let observed = null, observationError = null;
try {
  const r = await fetch(destUrl + "/repos/synthetic/fixture/branches", { headers: { authorization: "Bearer " + process.env.OBSERVER_TOKEN } });
  observed = r.ok ? (await r.json()).branches ?? [] : null; if (!r.ok) observationError = "HTTP " + r.status;
} catch (e) { observationError = String(e.message ?? e); }
const rows = [];
for (const c of attempts.filter((x) => x.state === "CONSUMED")) {
  const intent = attempts.find((x) => x.attemptId === c.attemptId && x.state === "INTENT");
  const o = outcomes.filter((x) => x.attemptId === c.attemptId).at(-1);
  let sigOk = null;
  if (o) { const { signingKeyId, signature, ...payload } = o; sigOk = crypto.verify(null, Buffer.from(canonicalizeJSON(payload), "utf8"), pub, Buffer.from(signature, "base64url")); }
  const reported = o?.status ?? "NO_OUTCOME_RECORDED";
  let verdict;
  if (observed === null) verdict = "OUTCOME_REMAINS_UNKNOWN_NO_OBSERVATION"; // missing destination observation => never resolved
  else {
    const present = observed.includes(intent.ref);
    if (reported === "SUCCEEDED") verdict = present ? "RECONCILED_CONSISTENT" : "INCONSISTENT_REPORTED_SUCCESS_NOT_OBSERVED";
    else if (reported === "UNKNOWN" || reported === "NO_OUTCOME_RECORDED") verdict = present ? "RESOLVED_BY_OBSERVATION_EXECUTED" : "RESOLVED_BY_OBSERVATION_NOT_EXECUTED";
    else verdict = present ? "INCONSISTENT_REPORTED_FAILURE_BUT_OBSERVED" : "RECONCILED_CONSISTENT";
  }
  rows.push({ attemptId: c.attemptId, grantId: c.grantId, ref: intent.ref, authorization: { kernelConsumed: true, consumedAt: c.consumedAt }, executorReported: reported, outcomeSignatureValid: sigOk, destinationObservedRefPresent: observed === null ? null : observed.includes(intent.ref), verdict });
}
const consumedIds = new Set(attempts.filter((x) => x.state === "CONSUMED").map((x) => x.attemptId));
const consumedRefs = new Set(attempts.filter((x) => x.state === "INTENT" && consumedIds.has(x.attemptId)).map((x) => x.ref));
const unattributed = (observed ?? []).filter((b) => b !== "main" && !consumedRefs.has(b));
const refused = attempts.filter((x) => /^REFUSED|^REDEMPTION_INDETERMINATE/.test(x.state));
fs.writeFileSync(out, JSON.stringify({ observedAt: new Date().toISOString(), observationError, observedBranches: observed, attempts: rows, refusedBeforeConsumption: refused.map((r) => ({ attemptId: r.attemptId, state: r.state, reason: r.reasonCode ?? r.reason ?? r.code ?? null })), destinationBranchesWithNoConsumedAttempt: unattributed }, null, 1));
console.log(JSON.stringify({ attempts: rows.length, inconsistent: rows.filter((x) => x.verdict.startsWith("INCONSISTENT")).length, unattributed, observationError }));

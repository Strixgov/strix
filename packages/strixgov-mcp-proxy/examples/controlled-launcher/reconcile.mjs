#!/usr/bin/env node
// Independent observer (separate OS identity, read-only credential). Reconciles executor-reported outcomes
// against destination state. Reports each attempt separately; it never infers success from a receipt.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { canonicalizeJSON } from "./lib.mjs";
const [stateDir, destUrl, out] = process.argv.slice(2);
const jl = (f) => (fs.existsSync(f) ? fs.readFileSync(f, "utf8").trim().split("\n").filter(Boolean).map(JSON.parse) : []);
const jwk = JSON.parse(fs.readFileSync(path.join(stateDir, "outcome-jwks.json"), "utf8")).keys[0];
const pub = crypto.createPublicKey({ key: jwk, format: "jwk" });
const attempts = jl(path.join(stateDir, "attempts.jsonl")), outcomes = jl(path.join(stateDir, "outcomes.jsonl"));
const r = await fetch(destUrl + "/repos/synthetic/fixture/branches", { headers: { authorization: "Bearer " + process.env.OBSERVER_TOKEN } });
const observed = (await r.json()).branches ?? [];
const rows = [];
for (const a of attempts.filter((x) => x.state === "STARTED")) {
  const o = outcomes.filter((x) => x.attemptId === a.attemptId).at(-1);
  let sigOk = null;
  if (o) { const { signingKeyId, signature, ...payload } = o; sigOk = crypto.verify(null, Buffer.from(canonicalizeJSON(payload), "utf8"), pub, Buffer.from(signature, "base64url")); }
  const present = observed.includes(a.ref);
  const reported = o?.status ?? "NO_OUTCOME_RECORDED";
  let verdict;
  if (reported === "SUCCEEDED") verdict = present ? "RECONCILED_CONSISTENT" : "INCONSISTENT_REPORTED_SUCCESS_NOT_OBSERVED";
  else if (reported === "UNKNOWN" || reported === "NO_OUTCOME_RECORDED") verdict = present ? "RESOLVED_BY_OBSERVATION_EXECUTED" : "RESOLVED_BY_OBSERVATION_NOT_EXECUTED";
  else verdict = present ? "INCONSISTENT_REPORTED_FAILURE_BUT_OBSERVED" : "RECONCILED_CONSISTENT";
  rows.push({ attemptId: a.attemptId, authorizationId: a.authorizationId, ref: a.ref, executorReported: reported, outcomeSignatureValid: sigOk, destinationObservedRefPresent: present, verdict });
}
const unattributed = observed.filter((b) => b !== "main" && !attempts.some((a) => a.ref === b));
fs.writeFileSync(out, JSON.stringify({ observedAt: new Date().toISOString(), observedBranches: observed, attempts: rows, destinationBranchesWithNoAttemptRecord: unattributed }, null, 1));
console.log(JSON.stringify({ attempts: rows.length, inconsistent: rows.filter((x) => x.verdict.startsWith("INCONSISTENT")).length, unattributed }));

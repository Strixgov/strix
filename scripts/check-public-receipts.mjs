// Run the existing public synthetic receipt fixtures against the local verifier.
// No installs, network requests, hosted records, signing keys or live actions.
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

const root = fileURLToPath(new URL("../", import.meta.url));
const fixtures = resolve(root, "packages/strixgov-verifier/examples");
const cli = resolve(root, "packages/strixgov-verifier/bin/verify.mjs");
const jwks = resolve(fixtures, "test-jwks.json");

const checks = [
  ["receipt", "receipt-verified.json", 0, /Status:\s+VERIFIED\b/],
  ["receipt", "receipt-tampered.json", 1, /Status:\s+TAMPERED\b/],
  ["chain", "receipts-chain.jsonl", 0, /Chain valid:\s+true\b/],
  ["chain", "receipts-chain-broken.jsonl", 1, /Chain valid:\s+false\b/],
];

let passed = 0;
for (const [command, file, expected, pattern] of checks) {
  const result = spawnSync(process.execPath, [
    cli, command, resolve(fixtures, file), "--jwks", jwks,
  ], { encoding: "utf8", timeout: 15000, stdio: ["ignore", "pipe", "pipe"] });
  const output = (result.stdout ?? "") + (result.stderr ?? "");
  const ok = !result.error && result.status === expected && pattern.test(output);
  console.log(`${ok ? "PASS" : "FAIL"} ${file}: exit ${result.status}, expected ${expected}`);
  if (ok) passed++;
  else {
    if (result.error) console.error(result.error.message);
    if (output) console.error(output);
  }
}
console.log(`${passed}/${checks.length} synthetic verifier checks passed. This does not establish identity, policy standing, execution outcome, coverage or completeness.`);
process.exitCode = passed === checks.length ? 0 : 1;

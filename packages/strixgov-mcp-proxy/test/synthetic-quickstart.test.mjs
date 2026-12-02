import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync, existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const dir = path.join(root, "examples", "synthetic-server");

test("synthetic quickstart files ship and the config classifies every server tool", () => {
  for (const f of ["server.mjs", "proxy-config.json", "quickstart.mjs"]) {
    assert.ok(existsSync(path.join(dir, f)), `${f} is missing`);
  }
  const cfg = JSON.parse(readFileSync(path.join(dir, "proxy-config.json"), "utf8"));
  const names = cfg.capabilities.map((c) => c.name).sort();
  assert.deepEqual(names, ["delete_notes", "read_note", "write_note"]);
  assert.equal(cfg.policy.default, "DENY");
});

test("quickstart: read passes, write waits and then runs only after approval, refusals never run, receipts are signed", () => {
  const r = spawnSync(process.execPath, [path.join(dir, "quickstart.mjs")], { encoding: "utf8", timeout: 60_000 });
  assert.equal(r.status, 0, `quickstart exited ${r.status}\n${r.stdout}\n${r.stderr}`);
  const out = r.stdout;
  // The write had not run while it waited for a person.
  assert.match(out, /notes file lines while paused: 2 \(was 2\) -> the write has not run/);
  // It ran only after approval.
  assert.match(out, /result: appended; notes file lines now: 3/);
  // A person's refusal and a policy denial both leave the file untouched.
  assert.match(out, /ran: false; the client was told: .*write_note.* denied/);
  assert.match(out, /notes file lines: 3 \(unchanged\)/);
  assert.match(out, /ran: false; the client was told: .*delete_notes.* denied/);
  assert.match(out, /notes file still exists: true/);
  // Four receipts, in order, all signed.
  const rec = [...out.matchAll(/^\s+(synthetic\.\w+)\s+decision=(\w+)\s+signed=(\w+)/gm)].map((m) => m.slice(1));
  assert.deepEqual(rec, [
    ["synthetic.read_note", "ALLOW", "true"],
    ["synthetic.write_note", "ALLOW", "true"],
    ["synthetic.write_note", "DENY", "true"],
    ["synthetic.delete_notes", "DENY", "true"],
  ]);
  // The proof boundary is stated on screen.
  assert.match(out, /does not by itself prove that the\s+downstream server executed/);
});

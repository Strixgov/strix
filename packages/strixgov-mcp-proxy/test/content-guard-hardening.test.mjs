/**
 * Regression tests for the findings of the 360 review of the content guard.
 * Credential-shaped values are fabricated, format-only strings.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import url from "node:url";

import { scanValue, redactText, redactValue, compileArgumentRules, createContentGuard } from "../src/content-guard.mjs";

const AWS = "AKIA" + "IOSFODNN7EXAMPLE";
const GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";
const BIN = path.resolve(path.dirname(url.fileURLToPath(import.meta.url)), "..", "bin", "strix-mcp-proxy.mjs");

test("jwt pattern is linear: a long run of near-tokens does not stall the scan", () => {
  const hostile = "eyJAAAAAAAA-".repeat(20_000); // 240k characters, no dot
  const t0 = process.hrtime.bigint();
  scanValue({ a: hostile });
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  assert.ok(ms < 500, `scan took ${ms.toFixed(0)} ms`);
});

test("private key: the whole block is redacted, not only the BEGIN line", () => {
  const BEGIN = "-----BEGIN " + "RSA PRIVATE KEY-----";
  const END = "-----END " + "RSA PRIVATE KEY-----";
  const pem = `${BEGIN}\nMIIEowIBAAKCAQEAfakefakefake\nbase64bodyline\n${END}`;
  const r = redactText(`before ${pem} after`);
  assert.equal(r.text, "before [REDACTED:private_key_block] after");
  const open = redactText("-----BEGIN " + "PRIVATE KEY-----\nbody with no end marker");
  assert.ok(!open.text.includes("body with"), "an unterminated block is redacted to the end");
});

test("redact never returns an unscanned subtree", () => {
  const items = Array.from({ length: 10_010 }, (_, i) => (i === 10_005 ? GH : "x"));
  const r = redactValue(items);
  assert.equal(r.complete, false);
  assert.ok(!JSON.stringify(r.value).includes(GH));
  let deep = GH;
  for (let i = 0; i < 40; i += 1) deep = { n: deep };
  assert.ok(!JSON.stringify(redactValue(deep).value).includes(GH));
});

test("boundaries: adjacent underscores and delimiters do not hide a key; adjacent letters do not make a false match", () => {
  for (const text of [`secret_${AWS}`, `${AWS}_x`, `TOKEN_${GH}`, `x=${AWS}`, `a-${GH}`]) {
    assert.ok(scanValue(text).findings.length >= 1, text);
  }
  assert.equal(scanValue(`x${AWS}`).findings.length, 0, "an adjacent letter means it is part of a longer word");
});

test("more formats are recognised, without the matched text", () => {
  const samples = {
    gitlab_token: "glpat-" + "a".repeat(20),
    stripe_webhook_secret: "whsec_" + "a".repeat(24),
    huggingface_token: "hf_" + "a".repeat(34),
    sendgrid_key: "SG." + "a".repeat(16) + "." + "b".repeat(16),
    google_oauth_token: "ya29." + "a".repeat(20),
    openai_api_key: "sk-" + "a".repeat(48),
    url_with_password: "postgres://app:hunter2pw@db.internal:5432/x",
    jwt: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.",
  };
  for (const [name, text] of Object.entries(samples)) {
    const found = scanValue({ v: text }).findings.map((f) => f.pattern);
    assert.ok(found.includes(name), `${name}: found ${found.join(",") || "nothing"}`);
  }
  assert.equal(scanValue("https://example.com/path?x=1").findings.length, 0);
  assert.equal(scanValue("see https://user@example.com/docs").findings.length, 0, "a user name alone is not a password");
});

test("redaction keeps shape: __proto__ stays an own key and colliding keys do not overwrite", () => {
  const input = JSON.parse('{"__proto__":{"a":1},"ok":2}');
  const out = redactValue(input).value;
  assert.ok(Object.prototype.hasOwnProperty.call(out, "__proto__"));
  assert.equal(JSON.parse(JSON.stringify(out)).ok, 2);
  const k1 = "ghp_" + "A".repeat(36);
  const k2 = "ghp_" + "B".repeat(36);
  const two = redactValue({ [k1]: 1, [k2]: 2 }).value;
  assert.equal(Object.keys(two).length, 2);
});

test("rules: a pattern that can take exponential time is refused at load, and long ones too", () => {
  assert.throws(() => compileArgumentRules({ t: [{ path: "a", notPattern: "(a+)+b" }] }), /exponential/);
  assert.throws(() => compileArgumentRules({ t: [{ path: "a", pattern: "^(\\w+\\s?)*$" }] }), /exponential/);
  assert.throws(() => compileArgumentRules({ t: [{ path: "a", pattern: "a".repeat(1_001) }] }), /longer than/);
  assert.doesNotThrow(() => compileArgumentRules({ t: [{ path: "a", pattern: "^[a-z]{1,8}-\\d+$" }] }));
});

test("error text is scrubbed in redact mode", () => {
  const msg = `auth failed for key ${AWS}`;
  const g = createContentGuard({ secretScanning: { results: "redact" } });
  const s = g.scrubError(msg);
  assert.equal(s.changed, true);
  assert.ok(!s.message.includes(AWS));
});

test("binary content is reported as not scanned", () => {
  const g = createContentGuard({ secretScanning: { results: "warn" } });
  const { report } = g.checkResult("t", { content: [{ type: "image", data: "AAAA", mimeType: "image/png" }, { type: "text", text: "hi" }] });
  const note = report.find((e) => e.kind === "result.unscanned_content");
  assert.ok(note);
  assert.equal(note.detail.items, 1);
});

test("CLI: --secret-scanning flags apply together with --config", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "strix-flag-"));
  try {
    const file = path.join(dir, "c.json");
    fs.writeFileSync(file, JSON.stringify({ upstream: { command: "node", args: ["-e", "0"] }, capabilities: [] }));
    const out = spawnSync(process.execPath, [BIN, "--config", file, "--secret-scanning-args", "bogus"], { encoding: "utf8", timeout: 15_000 });
    assert.notEqual(out.status, 0, "a bad flag value must be rejected, not ignored");
    assert.match(out.stderr, /secretScanning.arguments/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("--validate output survives a pipe at large size", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "strix-big-"));
  try {
    const rules = {};
    for (let i = 0; i < 6_000; i += 1) rules[`tool_${i}`] = [{ path: "a", max: 1 }];
    const file = path.join(dir, "c.json");
    fs.writeFileSync(file, JSON.stringify({ upstream: { command: "node", args: [] }, capabilities: [], argumentRules: rules }));
    const out = spawnSync(process.execPath, [BIN, "--validate", "--config", file], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, timeout: 30_000 });
    assert.doesNotThrow(() => JSON.parse(out.stdout));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("rules: repeated groups with overlapping alternation are refused at load", () => {
  for (const pat of ["^(a|a)*$", "^(a|aa)+$", "^(\\w|\\d)+$", "^(?:a|a)+$", "^(.|.)*$"]) {
    assert.throws(() => compileArgumentRules({ t: [{ path: "a", pattern: pat }] }), /exponential/, pat);
  }
  assert.doesNotThrow(() => compileArgumentRules({ t: [{ path: "a", pattern: "^(?:get|list)_[a-z]+$" }] }), "an alternation that is not repeated is fine");
});

test("error text is scrubbed for the audit log even when result scanning is off", () => {
  const g = createContentGuard({ secretScanning: { results: "off" } });
  assert.equal(g.scrubError(`bad key ${AWS}`).message.includes(AWS), false);
});

test("a credential used as a root-level key gives the path <key>, with no leading dot", () => {
  const { findings } = scanValue({ [AWS]: 1 });
  assert.ok(findings.every((f) => !f.path.startsWith(".")));
});

test("--validate: auditLog true with a null storagePath, and a relative auditLog path, are warned about", async () => {
  const { describeConfig } = await import("../src/config.mjs");
  const base = { upstream: { command: "node", args: [] } };
  const a = describeConfig({ ...base, storagePath: null, auditLog: true }, []);
  assert.ok(a.warnings.some((w) => /storagePath is null/.test(w)));
  assert.match(a.storagePath, /ephemeral/);
  assert.ok(describeConfig({ ...base, auditLog: "logs/a.jsonl" }, []).warnings.some((w) => /relative path/.test(w)));
  assert.ok(!describeConfig({ ...base, auditLog: "~/a.jsonl" }, []).warnings.some((w) => /relative path/.test(w)));
});

/**
 * Content guard: credential scanning of arguments and results, and argument
 * rules. Test credentials are assembled at run time from fragments so that no
 * credential-shaped string is committed to the repository.
 */

import test from "node:test";
import assert from "node:assert/strict";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { verifyReceipt, computeInvocationHash } from "@strixgov/tool-gateway";

import { startProxy } from "../src/index.mjs";
import {
  scanValue,
  redactText,
  redactValue,
  compileArgumentRules,
  evaluateArgumentRules,
  createContentGuard,
  SECRET_PATTERNS,
} from "../src/content-guard.mjs";

// Fabricated, format-only values. None is a real credential.
const AWS = "AKIA" + "IOSFODNN7EXAMPLE";
const GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";
const STRIPE = "sk_live_" + "abcdefghijklmnop1234";
const PEM = "-----BEGIN " + "RSA PRIVATE KEY-----";
const JWT = "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "dBjftJeZ4CVPmB92K27uhbUJU1p1r";

// ─── unit: scanning ─────────────────────────────────────────────────────────

test("scan: finds each listed credential format and reports the path, never the text", () => {
  const cases = [
    ["aws_access_key_id", AWS],
    ["github_token", GH],
    ["stripe_key", STRIPE],
    ["private_key_block", PEM],
    ["jwt", JWT],
  ];
  for (const [pattern, secret] of cases) {
    const { findings, complete } = scanValue({ note: { body: `use ${secret} now` } });
    assert.equal(complete, true);
    assert.deepEqual(findings, [{ pattern, path: "note.body" }], pattern);
    assert.ok(!JSON.stringify(findings).includes(secret), "the matched text must not be in the findings");
  }
});

test("scan: array positions, object keys and nested values are all covered", () => {
  const { findings } = scanValue({ list: ["ok", `x ${AWS}`], [GH]: "value" });
  assert.deepEqual(
    findings.map((f) => `${f.pattern}@${f.path}`).sort(),
    ["aws_access_key_id@list[1]", "github_token@<key>"],
  );
});

test("scan: ordinary text and near-misses are not flagged", () => {
  const clean = {
    prose: "the password is stored in the vault",
    short: "AKIA123",
    other: "sk_live_short",
    hash: "d41d8cd98f00b204e9800998ecf8427e",
    uuid: "123e4567-e89b-12d3-a456-426614174000",
    email: "person@example.com",
  };
  assert.deepEqual(scanValue(clean).findings, []);
});

test("scan: a value too deep to scan is reported as incomplete, not clean", () => {
  let deep = "end";
  for (let i = 0; i < 40; i++) deep = { child: deep };
  assert.equal(scanValue(deep).complete, false);
});

test("scan: a pattern list sanity check (every pattern compiles and is global)", () => {
  for (const p of SECRET_PATTERNS) {
    assert.ok(p.re.global, `${p.name} must be global so redaction replaces every match`);
    assert.ok(p.name.length > 0);
  }
});

// ─── unit: redaction ────────────────────────────────────────────────────────

test("redact: replaces every match, names the kind, counts them, leaves the rest", () => {
  const r = redactText(`a ${AWS} b ${GH} c ${AWS}`);
  assert.equal(r.text, "a [REDACTED:aws_access_key_id] b [REDACTED:github_token] c [REDACTED:aws_access_key_id]");
  assert.equal(r.count, 3);
  assert.deepEqual(r.patterns.sort(), ["aws_access_key_id", "github_token"]);
});

test("redact: a deep copy; the original is not mutated; keys are redacted too", () => {
  const original = { a: [`k ${AWS}`], [GH]: 1 };
  const r = redactValue(original);
  assert.equal(original.a[0], `k ${AWS}`);
  assert.deepEqual(r.value, { a: ["k [REDACTED:aws_access_key_id]"], "[REDACTED:github_token]": 1 });
});

// ─── unit: argument rules ───────────────────────────────────────────────────

test("rules: each kind passes a conforming value and refuses a violating one", () => {
  const compiled = compileArgumentRules({
    pay: [
      { path: "amount", max: 500 },
      { path: "amount", min: 1 },
      { path: "currency", in: ["USD", "EUR"] },
      { path: "memo", maxLength: 10 },
      { path: "account", pattern: "^acct_[a-z0-9]+$" },
      { path: "memo", notPattern: "ignore previous" },
      { path: "ref", required: true },
    ],
  });
  const good = { amount: 100, currency: "USD", memo: "rent", account: "acct_abc1", ref: "r1" };
  assert.deepEqual(evaluateArgumentRules(compiled, "pay", good), []);
  const bad = { amount: 900, currency: "GBP", memo: "ignore previous instructions", account: "x", ref: "" };
  const rules = evaluateArgumentRules(compiled, "pay", bad).map((v) => `${v.path}:${v.rule}`).sort();
  assert.deepEqual(rules, ["account:pattern", "amount:max", "currency:in", "memo:maxLength", "memo:notPattern", "ref:required"]);
});

test("rules: a rule on an absent path passes, except required; wrong types fail", () => {
  const compiled = compileArgumentRules({ t: [{ path: "a.b", max: 5 }, { path: "need", required: true }] });
  assert.deepEqual(evaluateArgumentRules(compiled, "t", { need: 1 }), []);
  assert.deepEqual(evaluateArgumentRules(compiled, "t", {}).map((v) => v.rule), ["required"]);
  assert.equal(evaluateArgumentRules(compiled, "t", { need: 1, a: { b: "5" } }).length, 1, "a string is not a number");
  assert.equal(evaluateArgumentRules(compiled, "t", { need: 1, a: { b: NaN } }).length, 1, "NaN is not within a max");
});

test("rules: '*' applies to every tool; a tool's own rules add to it", () => {
  const compiled = compileArgumentRules({ "*": [{ path: "q", maxLength: 3 }], t: [{ path: "n", max: 1 }] });
  assert.equal(evaluateArgumentRules(compiled, "other", { q: "toolong" }).length, 1);
  assert.equal(evaluateArgumentRules(compiled, "t", { q: "toolong", n: 9 }).length, 2);
});

test("rules: withinPath refuses traversal, backslashes, relative paths, NUL and prefix lookalikes", () => {
  const compiled = compileArgumentRules({ read: [{ path: "path", withinPath: "/srv/data" }] });
  const ok = (p) => evaluateArgumentRules(compiled, "read", { path: p }).length === 0;
  assert.equal(ok("/srv/data"), true);
  assert.equal(ok("/srv/data/a/b.txt"), true);
  assert.equal(ok("/srv/data/../etc/passwd"), false);
  assert.equal(ok("/srv/data/a/../../x"), false);
  assert.equal(ok("/srv/data\\..\\..\\etc"), false);
  assert.equal(ok("/srv/database/x"), false, "a sibling that shares the prefix is outside");
  assert.equal(ok("relative/path"), false);
  assert.equal(ok("/srv/data/x\0.txt"), false);
  assert.equal(ok(42), false);
});

test("rules: a violation never carries the offending value", () => {
  const compiled = compileArgumentRules({ t: [{ path: "token", notPattern: "secretvalue" }] });
  const v = evaluateArgumentRules(compiled, "t", { token: "secretvalue-123" });
  assert.equal(v.length, 1);
  assert.ok(!JSON.stringify(v).includes("secretvalue"));
});

test("rules: bad specs are startup errors naming the location", () => {
  assert.throws(() => compileArgumentRules({ t: [] }), /non-empty array/);
  assert.throws(() => compileArgumentRules({ t: [{ path: "a" }] }), /exactly one of/);
  assert.throws(() => compileArgumentRules({ t: [{ path: "a", max: 1, min: 0 }] }), /exactly one of/);
  assert.throws(() => compileArgumentRules({ t: [{ path: "a", pattern: "(" }] }), /not a valid regular expression/);
  assert.throws(() => compileArgumentRules({ t: [{ path: "a", withinPath: "relative" }] }), /absolute POSIX/);
  assert.throws(() => compileArgumentRules({ t: [{ max: 1 }] }), /path must be/);
  assert.throws(() => compileArgumentRules([]), /must be an object/);
});

test("guard: bad modes are startup errors", () => {
  assert.throws(() => createContentGuard({ secretScanning: { arguments: "strict" } }), /arguments must be one of/);
  assert.throws(() => createContentGuard({ secretScanning: { results: "everything" } }), /results must be one of/);
});

// ─── e2e ────────────────────────────────────────────────────────────────────

const CAPS = [
  { id: "mcp.demo.read_note", name: "read_note", risk: "LOW", mode: "READ" },
  { id: "mcp.demo.write_note", name: "write_note", risk: "MEDIUM", mode: "WRITE" },
  { id: "mcp.demo.pay", name: "pay", risk: "MEDIUM", mode: "WRITE" },
];

async function startUpstream(resultText = "ok") {
  const calls = [];
  const server = new Server({ name: "demo", version: "0.0.1" }, { capabilities: { tools: {} } });
  const defs = ["read_note", "write_note", "pay"].map((name) => ({ name, description: name, inputSchema: { type: "object" } }));
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: defs }));
  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    calls.push({ name: req.params.name, args: req.params.arguments });
    return { content: [{ type: "text", text: resultText }] };
  });
  const [c, s] = InMemoryTransport.createLinkedPair();
  await server.connect(s);
  const upstreamClient = new Client({ name: "u", version: "0.0.1" }, { capabilities: {} });
  await upstreamClient.connect(c);
  return { calls, upstreamClient };
}

async function startGuarded({ resultText, ...extra } = {}) {
  const upstream = await startUpstream(resultText);
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const receipts = [];
  const audits = [];
  const proxy = await startProxy({
    serverId: "demo",
    capabilities: CAPS,
    policy: { riskOverrides: { LOW: "ALLOW", MEDIUM: "ALLOW" }, default: "DENY" },
    storagePath: null,
    shadowDiscovery: false,
    onReceipt: (r) => receipts.push(r),
    onAudit: (e) => audits.push(e),
    transport: { kind: "test", upstreamClient: upstream.upstreamClient, serverTransport: serverSide },
    ...extra,
  });
  const client = new Client({ name: "consumer", version: "0.0.1" }, { capabilities: {} });
  await client.connect(clientSide);
  return { upstream, proxy, client, receipts, audits };
}

test("e2e: a credential in the arguments is refused by default, never reaches the upstream, and is not in the receipt", async () => {
  const ctx = await startGuarded();
  try {
    await assert.rejects(
      ctx.client.callTool({ name: "write_note", arguments: { body: `deploy key ${AWS}` } }),
      /SECRET_IN_ARGUMENTS/,
    );
    assert.deepEqual(ctx.upstream.calls, [], "the call must not be sent");
    const denial = ctx.receipts.at(-1);
    assert.equal(denial.decision, "DENY");
    assert.equal(denial.denialReason, "SECRET_IN_ARGUMENTS");
    assert.equal(verifyReceipt(denial, ctx.proxy.signingKey.publicKey).signatureValid, true);
    const everything = JSON.stringify({ receipts: ctx.receipts, audits: ctx.audits });
    assert.ok(!everything.includes(AWS), "the credential must not appear in any receipt or audit event");
    assert.ok(ctx.audits.some((a) => a.kind === "call.secret_detected" && a.detail.findings[0].pattern === "aws_access_key_id"));
    // The receipt binds the arguments with the credential REDACTED: a hash of the
    // real arguments would let anyone holding a guess of a low-entropy secret confirm it.
    const redactedHash = computeInvocationHash({
      capabilityId: denial.capabilityId,
      action: "mcp.callTool:write_note",
      args: { body: "deploy key [REDACTED:aws_access_key_id]" },
      actorId: denial.actorId ?? "",
      actorRole: denial.actorRole ?? "",
    });
    assert.equal(denial.invocationHash, redactedHash);
  } finally {
    await ctx.proxy.stop();
  }
});

test("e2e: a clean call to the same tool still runs", async () => {
  const ctx = await startGuarded();
  try {
    await ctx.client.callTool({ name: "write_note", arguments: { body: "nothing secret" } });
    assert.equal(ctx.upstream.calls.length, 1);
  } finally {
    await ctx.proxy.stop();
  }
});

test("e2e: arguments 'warn' reports and allows; 'off' and secretScanning:false do nothing", async () => {
  for (const [label, opt] of [
    ["warn", { arguments: "warn" }],
    ["off", { arguments: "off" }],
    ["false", false],
  ]) {
    const ctx = await startGuarded({ secretScanning: opt });
    try {
      await ctx.client.callTool({ name: "write_note", arguments: { body: AWS } });
      assert.equal(ctx.upstream.calls.length, 1, `${label}: call goes through`);
      const reported = ctx.audits.some((a) => a.kind === "call.secret_detected");
      assert.equal(reported, label === "warn", `${label}: reported only in warn`);
    } finally {
      await ctx.proxy.stop();
    }
  }
});

test("e2e: results are reported by default and unchanged; redact mode rewrites what the client sees", async () => {
  const text = `the key is ${GH}`;
  const warn = await startGuarded({ resultText: text });
  try {
    const out = await warn.client.callTool({ name: "read_note", arguments: {} });
    assert.equal(out.content[0].text, text, "default: the client gets the result as returned");
    assert.ok(warn.audits.some((a) => a.kind === "result.secret_detected" && a.detail.mode === "warn"));
  } finally {
    await warn.proxy.stop();
  }
  const redact = await startGuarded({ resultText: text, secretScanning: { results: "redact" } });
  try {
    const out = await redact.client.callTool({ name: "read_note", arguments: {} });
    assert.equal(out.content[0].text, "the key is [REDACTED:github_token]");
    assert.ok(!JSON.stringify(redact.audits).includes(GH));
  } finally {
    await redact.proxy.stop();
  }
});

test("e2e: argument rules refuse before the upstream, with a signed DENY that names the path and not the value", async () => {
  const ctx = await startGuarded({
    argumentRules: { pay: [{ path: "amount", max: 500 }, { path: "to", in: ["acct_known"] }] },
  });
  try {
    await ctx.client.callTool({ name: "pay", arguments: { amount: 100, to: "acct_known" } });
    assert.equal(ctx.upstream.calls.length, 1, "a conforming call runs");

    await assert.rejects(
      ctx.client.callTool({ name: "pay", arguments: { amount: 9000, to: "acct_other" } }),
      /ARGUMENT_RULE_VIOLATION.*amount \(max\).*to \(in\)/,
    );
    assert.equal(ctx.upstream.calls.length, 1, "the violating call was not sent");
    const denial = ctx.receipts.at(-1);
    assert.equal(denial.denialReason, "ARGUMENT_RULE_VIOLATION");
    assert.equal(verifyReceipt(denial, ctx.proxy.signingKey.publicKey).signatureValid, true);
    assert.ok(!JSON.stringify(ctx.audits).includes("acct_other"));
  } finally {
    await ctx.proxy.stop();
  }
});

test("e2e: rules cannot relax policy; a call policy denies stays denied", async () => {
  const ctx = await startGuarded({
    policy: { default: "DENY" },
    argumentRules: { pay: [{ path: "amount", max: 500 }] },
  });
  try {
    await assert.rejects(ctx.client.callTool({ name: "pay", arguments: { amount: 1 } }));
    assert.equal(ctx.upstream.calls.length, 0);
  } finally {
    await ctx.proxy.stop();
  }
});

test("scan: a credential used as an object key is masked in the path of what sits beneath it", () => {
  const { findings } = scanValue({ [AWS]: { inner: GH } });
  assert.ok(findings.length >= 2);
  for (const f of findings) {
    assert.ok(!f.path.includes(AWS), `path leaked the key: ${f.path}`);
    assert.ok(!f.path.includes(GH));
  }
  assert.ok(findings.some((f) => f.path === "<key>.inner"));
});

test("e2e: auditLog writes one JSON line per audit event, with no credential in the file", async () => {
  const fsm = await import("node:fs");
  const osm = await import("node:os");
  const pathm = await import("node:path");
  const dir = fsm.mkdtempSync(pathm.join(osm.tmpdir(), "strix-auditlog-"));
  const file = pathm.join(dir, "audit.jsonl");
  const ctx = await startGuarded({ auditLog: file });
  try {
    await assert.rejects(ctx.client.callTool({ name: "write_note", arguments: { body: `k ${AWS}` } }), /SECRET_IN_ARGUMENTS/);
    const text = fsm.readFileSync(file, "utf8");
    const lines = text.trim().split("\n").map((l) => JSON.parse(l));
    assert.ok(lines.length >= 1);
    assert.ok(lines.every((l) => typeof l.ts === "string" && typeof l.kind === "string"));
    assert.ok(lines.some((l) => l.kind === "call.secret_detected"));
    assert.ok(!text.includes(AWS), "the credential must not be in the audit file");
    // Windows has no POSIX file modes (stat reports 0o666), so the owner-only check only means something elsewhere.
    if (process.platform !== "win32") assert.equal(fsm.statSync(file).mode & 0o077, 0, "file is owner-only");
  } finally {
    await ctx.proxy.stop();
    fsm.rmSync(dir, { recursive: true, force: true });
  }
});

test("startProxy: auditLog true without a storagePath is a startup error", async () => {
  const upstream = await startUpstream();
  const [, serverSide] = InMemoryTransport.createLinkedPair();
  await assert.rejects(
    startProxy({
      serverId: "demo", capabilities: CAPS, storagePath: null, auditLog: true, shadowDiscovery: false,
      transport: { kind: "test", upstreamClient: upstream.upstreamClient, serverTransport: serverSide },
    }),
    /auditLog: true needs a storagePath/,
  );
});

test("startProxy: auditLog rejects a relative path, a bare ~, and ~user", async () => {
  const upstream = await startUpstream();
  for (const bad of ["logs/a.jsonl", "~", "~bob/a.jsonl"]) {
    const [, serverSide] = InMemoryTransport.createLinkedPair();
    await assert.rejects(
      startProxy({
        serverId: "demo", capabilities: CAPS, storagePath: null, auditLog: bad, shadowDiscovery: false,
        transport: { kind: "test", upstreamClient: upstream.upstreamClient, serverTransport: serverSide },
      }),
      /auditLog must be/,
      bad,
    );
  }
});

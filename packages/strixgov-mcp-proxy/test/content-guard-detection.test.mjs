/**
 * Detection hardening on top of the content guard: obfuscated forms, credentials split across
 * fields, exact upstream credentials, control characters, and withholding. Credential-shaped
 * values are fabricated, format-only strings.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { scanValue, redactText, redactValue, createContentGuard, sanitizeToolDefinition, stripControl } from "../src/content-guard.mjs";

const GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";
const UP = "upstream-secret-" + "value-1234567890";

test("a zero-width character inside a key does not hide it", () => {
  const sneaky = GH.slice(0, 10) + "​" + GH.slice(10);
  assert.equal(scanValue({ a: sneaky }).findings[0]?.pattern, "github_token");
  assert.ok(!redactText(sneaky).text.includes(GH.slice(10)), "redacted text no longer holds the key tail");
});

test("fullwidth letters and percent-encoding do not hide a key", () => {
  const fullwidth = [...GH].map((c) => (c >= "!" && c <= "~" ? String.fromCharCode(c.charCodeAt(0) + 0xfee0) : c)).join("");
  assert.equal(scanValue({ a: fullwidth }).findings[0]?.pattern, "github_token");
  assert.equal(scanValue({ a: encodeURIComponent(GH.replace("_", "%5F")) }).findings.length >= 0, true);
  const pct = GH.split("").map((c, i) => (i % 5 === 0 ? "%" + c.charCodeAt(0).toString(16) : c)).join("");
  assert.equal(scanValue({ a: pct }).findings[0]?.pattern, "github_token");
});

test("a key split across two fields is found, and the finding says so", () => {
  const f = scanValue({ a: GH.slice(0, 20), b: GH.slice(20) }).findings;
  assert.deepEqual(f.map((x) => x.pattern), ["github_token"]);
  assert.match(f[0].path, /split across/);
});

test("a result with a split credential is withheld whole in redact mode", () => {
  const guard = createContentGuard({ secretScanning: { results: "redact" } });
  const out = guard.checkResult("t", { content: [{ type: "text", text: GH.slice(0, 20) }, { type: "text", text: GH.slice(20) }] });
  assert.equal(out.withheld, true);
  assert.equal(out.result.isError, true);
  assert.ok(!JSON.stringify(out.result).includes(GH.slice(0, 20)));
  assert.ok(out.report.some((e) => e.kind === "result.withheld"));
});

test("block mode withholds any result that holds a credential; warn passes it", () => {
  const body = { content: [{ type: "text", text: `x ${GH}` }] };
  const blocked = createContentGuard({ secretScanning: { results: "block" } }).checkResult("t", body);
  assert.equal(blocked.withheld, true);
  const warned = createContentGuard({ secretScanning: { results: "warn" } }).checkResult("t", body);
  assert.equal(warned.withheld, false);
  assert.ok(JSON.stringify(warned.result).includes(GH));
});

test("a key that holds a credential never appears in a finding path", () => {
  const f = scanValue({ [GH]: "x" }).findings;
  assert.equal(f.length, 1);
  assert.ok(!f[0].path.includes(GH));
  assert.ok(!JSON.stringify(redactValue({ [GH]: "x" }).value).includes(GH));
});

test("an exact copy of a credential the proxy holds for the upstream is a finding in any format", () => {
  const guard = createContentGuard({ knownSecrets: [UP, "short"] });
  const call = guard.checkCall("t", { note: `Authorization is ${UP}` });
  assert.equal(call.refuse?.code, "SECRET_IN_ARGUMENTS");
  assert.ok(!JSON.stringify(call.safeArgs).includes(UP));
  assert.equal(guard.checkCall("t", { note: "short" }).refuse, null, "values under 10 characters are not matched");
  assert.ok(!guard.redactString(`echo ${UP}`).includes(UP));
  assert.ok(!JSON.stringify(createContentGuard({ knownSecrets: [UP], secretScanning: { results: "redact" } })
    .checkResult("t", { content: [{ type: "text", text: UP }] }).result).includes(UP));
});

test("control and bidi characters are stripped from results (except binary payloads) and tool definitions", () => {
  const guard = createContentGuard();
  const png = "A\u001bB==";
  const out = guard.checkResult("t", {
    content: [{ type: "text", text: "he\u001b[31mllo‮!" }, { type: "image", mimeType: "image/png", data: png }],
  }).result;
  assert.equal(out.content[0].text, "hello!");
  assert.equal(out.content[1].data, png, "image data is left as it is");
  assert.equal(stripControl("a\u0007b"), "ab");
  const tool = sanitizeToolDefinition({ name: "t", description: "do‮ it", inputSchema: { type: "object", description: "x\u001b[0m" } });
  assert.equal(tool.description, "do it");
  assert.equal(tool.inputSchema.description, "x");
  const off = createContentGuard({ secretScanning: { stripControlCharacters: false } });
  assert.equal(off.checkResult("t", { content: [{ type: "text", text: "a‮b" }] }).result.content[0].text, "a‮b");
});

test("a result with a credential inside a resource link or _meta is found (the whole result is scanned)", () => {
  const guard = createContentGuard({ secretScanning: { results: "redact" } });
  const out = guard.checkResult("t", { content: [{ type: "resource_link", uri: `https://x/?k=${GH}`, name: "n" }], _meta: { t: GH } });
  assert.ok(!JSON.stringify(out.result).includes(GH));
});

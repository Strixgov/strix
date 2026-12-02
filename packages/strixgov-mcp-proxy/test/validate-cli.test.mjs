/**
 * `strix-mcp-proxy --validate` and the config checks behind it.
 * The validator reads a config and prints what it would do; it connects to
 * nothing and never prints a credential.
 */

import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import url from "node:url";

import { describeConfig, unknownConfigKeys, loadConfig } from "../src/config.mjs";

const BIN = path.resolve(path.dirname(url.fileURLToPath(import.meta.url)), "..", "bin", "strix-mcp-proxy.mjs");

function withConfig(cfg, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "strix-validate-"));
  const file = path.join(dir, "proxy.json");
  fs.writeFileSync(file, typeof cfg === "string" ? cfg : JSON.stringify(cfg));
  const cleanup = () => fs.rmSync(dir, { recursive: true, force: true });
  let result;
  try {
    result = fn(file);
  } catch (err) {
    cleanup();
    throw err;
  }
  // An async callback must finish before the directory goes: removing it in a
  // plain `finally` deleted the file under a pending read (a CI-only flake,
  // "loadConfig: could not read ... ENOENT").
  if (result && typeof result.then === "function") return result.finally(cleanup);
  cleanup();
  return result;
}

const run = (args) => spawnSync(process.execPath, [BIN, ...args], { encoding: "utf8", timeout: 15_000 });

const GOOD = {
  serverId: "demo",
  upstream: { command: "node", args: ["server.mjs", "--token", "do-not-print-this"] },
  capabilities: [{ id: "mcp.demo.read", name: "read", risk: "LOW", mode: "READ" }],
  policy: { default: "DENY" },
};

test("validate: a good config exits 0 and prints a report with no upstream arguments", () => {
  withConfig(GOOD, (file) => {
    const out = run(["--validate", "--config", file]);
    assert.equal(out.status, 0, out.stderr);
    const report = JSON.parse(out.stdout);
    assert.equal(report.valid, true);
    assert.equal(report.serverId, "demo");
    assert.equal(report.capabilityCount, 1);
    assert.equal(report.upstream.transport, "stdio");
    assert.equal(report.upstream.argCount, 3);
    assert.ok(!out.stdout.includes("do-not-print-this"), "upstream arguments can carry a secret and are never printed");
    assert.deepEqual(report.secretScanning, { arguments: "block", results: "warn" });
  });
});

test("validate: an HTTP upstream prints the origin and header NAMES, never the environment variable or value", () => {
  withConfig(
    {
      upstream: { url: "https://mcp.example.com/mcp?x=1", headers: { Authorization: { fromEnv: "SUPER_SECRET_VAR", prefix: "Bearer " } } },
      capabilities: [],
    },
    (file) => {
      const out = run(["--validate", "--config", file]);
      assert.equal(out.status, 0, out.stdout + out.stderr);
      const report = JSON.parse(out.stdout);
      assert.deepEqual(report.upstream, { transport: "http", origin: "https://mcp.example.com", headerNames: ["Authorization"], allowPrivateNetwork: false });
      assert.ok(!out.stdout.includes("SUPER_SECRET_VAR"));
      assert.ok(!out.stdout.includes("x=1"), "the query string can carry a token and is not printed");
    },
  );
});

test("validate: an invalid config exits 1 with the reason", () => {
  withConfig({ upstream: {} }, (file) => {
    const out = run(["--validate", "--config", file]);
    assert.equal(out.status, 1);
    const report = JSON.parse(out.stdout);
    assert.equal(report.valid, false);
    assert.match(report.error, /exactly one of 'upstream.command'/);
  });
  withConfig("{not json", (file) => {
    const out = run(["--validate", "--config", file]);
    assert.equal(out.status, 1);
    assert.match(JSON.parse(out.stdout).error, /not valid JSON/);
  });
});

test("validate: needs --config, and a missing file is invalid", () => {
  assert.equal(run(["--validate"]).status, 1);
  assert.equal(run(["--validate", "--config", "/nonexistent/proxy.json"]).status, 1);
});

test("validate: bad secretScanning and argumentRules are caught at load", () => {
  const bad = [
    [{ ...GOOD, secretScanning: { arguments: "strict" } }, /secretScanning.arguments/],
    [{ ...GOOD, secretScanning: { results: "everything" } }, /secretScanning.results/],
    [{ ...GOOD, secretScanning: { argument: "block" } }, /not a known setting/],
    [{ ...GOOD, secretScanning: "yes" }, /false or an object/],
    [{ ...GOOD, argumentRules: { t: [{ path: "a" }] } }, /exactly one of/],
    [{ ...GOOD, argumentRules: { t: [{ path: "a", pattern: "(" }] } }, /not a valid regular expression/],
  ];
  for (const [cfg, message] of bad) {
    withConfig(cfg, (file) => {
      const out = run(["--validate", "--config", file]);
      assert.equal(out.status, 1, JSON.stringify(cfg));
      assert.match(JSON.parse(out.stdout).error, message);
    });
  }
});

test("validate: warnings for risky settings", () => {
  withConfig(
    {
      ...GOOD,
      policy: { default: "ALLOW" },
      toolPinning: "off",
      secretScanning: { arguments: "off" },
      approval: { enabled: true, type: "auto" },
    },
    (file) => {
      const out = run(["--validate", "--config", file]);
      assert.equal(out.status, 0);
      const { warnings } = JSON.parse(out.stdout);
      const text = warnings.join("\n");
      assert.match(text, /policy.default is ALLOW/);
      assert.match(text, /approval is auto/);
      assert.match(text, /toolPinning is off/);
      assert.match(text, /secretScanning.arguments is off/);
    },
  );
});

test("validate: a misspelt key is refused, not ignored (a protection the operator believes is on would be off)", () => {
  withConfig({ ...GOOD, toolpinning: "block" /* the real key is toolPinning */ }, (file) => {
    const out = run(["--validate", "--config", file]);
    assert.equal(out.status, 1);
    assert.match(JSON.parse(out.stdout).error, /unknown key\(s\): 'toolpinning'/);
  });
});

test("describeConfig and unknownConfigKeys are pure and agree on a clean config", () => {
  assert.deepEqual(unknownConfigKeys(GOOD), []);
  const report = describeConfig(GOOD, GOOD.capabilities);
  assert.deepEqual(report.warnings, []);
  assert.equal(report.approval, "disabled (every approval-required call is denied)");
});

test("loadConfig accepts secretScanning:false and a valid argumentRules block", async () => {
  await withConfig({ ...GOOD, secretScanning: false, argumentRules: { read: [{ path: "id", max: 10 }] } }, async (file) => {
    const cfg = await loadConfig(file);
    assert.equal(cfg.secretScanning, false);
  });
});

test("validate: a top-level key starting with _ is a comment, other unknown keys still warn", () => {
  assert.deepEqual(unknownConfigKeys({ _comment: "x", _note: "y", toolPining: "off" }), ["toolPining"]);
});

test("validate: warns, without naming it, when a header's environment variable is not set", () => {
  const cfg = {
    serverId: "x",
    upstream: { url: "https://example.com/mcp", headers: { Authorization: { fromEnv: "STRIX_TEST_UNSET_VAR_42", prefix: "Bearer " } } },
  };
  const env = { ...process.env };
  delete env.STRIX_TEST_UNSET_VAR_42;
  const prev = process.env.STRIX_TEST_UNSET_VAR_42;
  delete process.env.STRIX_TEST_UNSET_VAR_42;
  try {
    const out = describeConfig(cfg, []);
    const w = out.warnings.find((x) => /read from the environment and not set/.test(x));
    assert.ok(w, "expected an unset-environment warning");
    assert.ok(!w.includes("STRIX_TEST_UNSET_VAR_42"), "the variable name must not be printed");
    process.env.STRIX_TEST_UNSET_VAR_42 = "present";
    assert.ok(!describeConfig(cfg, []).warnings.some((x) => /not set in this shell/.test(x)));
  } finally {
    if (prev === undefined) delete process.env.STRIX_TEST_UNSET_VAR_42;
    else process.env.STRIX_TEST_UNSET_VAR_42 = prev;
  }
});

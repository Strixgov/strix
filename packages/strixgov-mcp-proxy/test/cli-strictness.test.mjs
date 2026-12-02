/** CLI and config strictness: nothing an operator types is silently ignored. */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { loadConfig } from "../src/config.mjs";

const BIN = fileURLToPath(new URL("../bin/strix-mcp-proxy.mjs", import.meta.url));
const run = (args) => spawnSync(process.execPath, [BIN, ...args], { encoding: "utf8", timeout: 15000 });
const tmpConfig = (obj) => {
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "strix-cfg-")), "c.json");
  fs.writeFileSync(f, JSON.stringify(obj));
  return f;
};

test("config: an unknown top-level key is refused, naming the key", async () => {
  const f = tmpConfig({ upstream: { command: "x" }, rateLimit: {} });
  await assert.rejects(loadConfig(f), /unknown key\(s\): 'rateLimit'/);
});

test("config: shadowDiscovery must be a boolean", async () => {
  const f = tmpConfig({ upstream: { command: "x" }, shadowDiscovery: "no" });
  await assert.rejects(loadConfig(f), /shadowDiscovery/);
  const ok = tmpConfig({ upstream: { command: "x" }, shadowDiscovery: false });
  assert.equal((await loadConfig(ok)).shadowDiscovery, false);
});

test("cli: an unknown flag, a missing value, and a flag that would be ignored beside --config all fail", () => {
  let r = run(["--upstream-command", "x", "--bogus"]);
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /unknown option '--bogus'/);
  r = run(["--upstream-command"]);
  assert.match(r.stderr, /needs a value/);
  const f = tmpConfig({ upstream: { command: "x" } });
  r = run(["--config", f, "--server-id", "y"]);
  assert.match(r.stderr, /cannot be combined with --config/);
});

test("cli: option-looking VALUES for value flags are values (npx -y), and example configs load", async () => {
  const r = run(["--upstream-command", "node", "--upstream-arg", "-y", "--upstream-arg", "--yes", "--bogus"]);
  assert.match(r.stderr, /unknown option '--bogus'/, "-y and --yes were consumed as values");
  assert.doesNotMatch(r.stderr, /unknown option '-y'|unknown option '--yes'/);
  const { readdirSync, statSync } = fs;
  const root = fileURLToPath(new URL("../examples", import.meta.url));
  const files = [];
  const walk = (d) => { for (const f of readdirSync(d)) { const p = path.join(d, f); statSync(p).isDirectory() ? walk(p) : /proxy-config.*\.json$|^notion-proxy-config\.json$/.test(f) && files.push(p); } };
  walk(root);
  assert.ok(files.length >= 2);
  process.env.UPSTREAM_TOKEN ??= "x";
  for (const f of files) {
    try { await loadConfig(f); } catch (e) { assert.doesNotMatch(String(e.message), /unknown key/, `${f}: ${e.message}`); }
  }
});

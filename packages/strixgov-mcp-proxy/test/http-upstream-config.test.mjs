/**
 * Config-file and CLI handling of an HTTP upstream. A bad HTTP config must
 * fail at load time, before anything connects.
 */

import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import url from "node:url";
import { spawnSync } from "node:child_process";

import { loadConfig } from "../src/config.mjs";

const __dirname = path.dirname(url.fileURLToPath(import.meta.url));
const BIN = path.resolve(__dirname, "..", "bin", "strix-mcp-proxy.mjs");

async function withTempConfig(contents, fn) {
  const dir = mkdtempSync(path.join(tmpdir(), "strix-proxy-http-config-"));
  const file = path.join(dir, "proxy.json");
  writeFileSync(file, JSON.stringify(contents));
  try { return await fn(file); } finally { rmSync(dir, { recursive: true, force: true }); }
}

test("loadConfig: accepts an https upstream.url with an env-sourced credential header", async () => {
  await withTempConfig(
    { upstream: { url: "https://mcp.example.com/mcp", headers: { Authorization: { fromEnv: "TOK", prefix: "Bearer " } } } },
    async (file) => {
      const cfg = await loadConfig(file);
      assert.equal(cfg.upstream.url, "https://mcp.example.com/mcp");
    },
  );
});

test("loadConfig: refuses both command and url", async () => {
  await withTempConfig({ upstream: { command: "npx", url: "https://mcp.example.com/mcp" } }, async (file) => {
    await assert.rejects(loadConfig(file), /exactly one of 'upstream\.command'.*'upstream\.url'/);
  });
});

test("loadConfig: refuses an http URL to a remote host", async () => {
  await withTempConfig({ upstream: { url: "http://mcp.example.com/mcp" } }, async (file) => {
    await assert.rejects(loadConfig(file), /must be https/);
  });
});

test("loadConfig: refuses a literal credential in a header", async () => {
  await withTempConfig(
    { upstream: { url: "https://mcp.example.com/mcp", headers: { Authorization: "Bearer abc123" } } },
    async (file) => {
      await assert.rejects(loadConfig(file), /looks like a credential/);
    },
  );
});

test("loadConfig: refuses args/env on a url upstream", async () => {
  await withTempConfig({ upstream: { url: "https://mcp.example.com/mcp", args: ["x"] } }, async (file) => {
    await assert.rejects(loadConfig(file), /apply only to a 'command' upstream/);
  });
});

test("CLI: --upstream-command and --upstream-url together are refused", () => {
  const out = spawnSync("node", [BIN, "--upstream-command", "npx", "--upstream-url", "https://mcp.example.com/mcp"], {
    encoding: "utf8",
    timeout: 10_000,
    input: "",
  });
  assert.notEqual(out.status, 0);
  assert.match(out.stderr, /mutually exclusive/);
});

test("CLI: --upstream-header-env must be NAME=VAR", () => {
  const out = spawnSync("node", [BIN, "--upstream-url", "https://mcp.example.com/mcp", "--upstream-header-env", "Authorization"], {
    encoding: "utf8",
    timeout: 10_000,
    input: "",
  });
  assert.notEqual(out.status, 0);
  assert.match(out.stderr, /expects NAME=ENV_VAR/);
});

test("CLI: --help documents the HTTP upstream flags", () => {
  const out = spawnSync("node", [BIN, "--help"], { encoding: "utf8", timeout: 10_000 });
  assert.equal(out.status, 0);
  assert.match(out.stdout, /--upstream-url/);
  assert.match(out.stdout, /--upstream-header-env/);
});

test("loadConfig: toolPinning, hideDeniedTools and rateLimits are validated", async () => {
  const base = { upstream: { command: "node" } };
  await withTempConfig({ ...base, toolPinning: "loose" }, async (file) => {
    await assert.rejects(loadConfig(file), /'toolPinning' must be/);
  });
  await withTempConfig({ ...base, hideDeniedTools: "yes" }, async (file) => {
    await assert.rejects(loadConfig(file), /'hideDeniedTools' must be a boolean/);
  });
  await withTempConfig({ ...base, rateLimits: { "mcp.x.*": { windowMs: 0, max: 1 } } }, async (file) => {
    await assert.rejects(loadConfig(file), /positive integer windowMs and max/);
  });
  await withTempConfig(
    { ...base, toolPinning: "warn", hideDeniedTools: true, rateLimits: { "mcp.x.*": { windowMs: 1000, max: 5 } } },
    async (file) => {
      const cfg = await loadConfig(file);
      assert.equal(cfg.toolPinning, "warn");
    },
  );
});

test("CLI: --help documents pinning, repin and hiding", () => {
  const out = spawnSync("node", [BIN, "--help"], { encoding: "utf8", timeout: 10_000 });
  assert.match(out.stdout, /--tool-pinning/);
  assert.match(out.stdout, /--repin-tools/);
  assert.match(out.stdout, /--hide-denied-tools/);
});

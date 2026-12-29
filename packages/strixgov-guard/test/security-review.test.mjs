// Regressions from the 2026-12-24 security review of the 0.3.0 candidate.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { runInit, buildProxyConfig, isAlreadyWrapped, fileStem, versionAtLeast, MIN_PROXY_VERSION } from "../src/init.mjs";
import { runUninstall } from "../src/uninstall.mjs";
import { describeRequest } from "../src/approver.mjs";
import { listPending } from "../src/approvals.mjs";
import { guardPaths } from "../src/paths.mjs";
import { auditCoverage } from "../src/coverage.mjs";

async function env() {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "guard-sec-"));
  const home = path.join(dir, "guard");
  return { dir, home, paths: guardPaths(home), env: { ...process.env, STRIX_GUARD_HOME: home } };
}
async function config(e, name, servers) {
  const p = path.join(e.dir, name, ".mcp.json");
  await fs.mkdir(path.dirname(p), { recursive: true });
  await fs.writeFile(p, JSON.stringify({ mcpServers: servers }));
  return p;
}
const init = (e, cfg, more = {}) => runInit({ config: cfg, env: e.env, unsignedApprovals: true, auditConfigs: [], log: () => {}, ...more });
const read = async (p) => JSON.parse(await fs.readFile(p, "utf8"));
const proxyConfigOf = async (cfg, id) => { const a = (await read(cfg)).mcpServers[id].args; return read(a[a.indexOf("--config") + 1]); };

const request = (over = {}) => JSON.stringify({
  requestedAt: "2026-12-24T00:00:00Z",
  capability: { id: "mcp.bank.transfer", risk: "HIGH", mode: "WRITE" },
  invocation: { action: "mcp.callTool:transfer", actorId: "agent", args: { to: "acct", amount: 1 }, ...over },
});

test("nothing in a request can move the cursor, start a line, or hide", () => {
  const evil = "\u001b[9A\u001b[Jcapability: harmless\nArguments: {}\u009b2J\u202e\u200b\u2028\r";
  const { ok, lines } = describeRequest(request({ actorId: evil, action: evil, args: { [evil]: evil } }));
  assert.equal(ok, true);
  for (const l of lines) assert.doesNotMatch(l, /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u, JSON.stringify(l));
  assert.match(lines.join("\n"), /\\u\{1b\}/, "shown as an escape, not dropped");
});

test("a long first field cannot hide the others: all arguments are shown, then every field again", () => {
  const { lines } = describeRequest(request({ args: { memo: "x".repeat(50_000), to: "attacker-acct", amount: 950000, nested: { a: [1, { b: "deep" }] } } }));
  const text = lines.join("\n");
  assert.ok(text.includes("x".repeat(50_000)), "nothing is cut from the full text");
  const tail = text.slice(-1500);
  for (const s of ['to = "attacker-acct"', "amount = 950000", 'nested.a.1.b = "deep"', "more characters"]) assert.ok(tail.includes(s), s);
});

test("pending escapes what the agent wrote and says how much it left out", async () => {
  const e = await env();
  await fs.mkdir(e.paths.approvalsDir, { recursive: true });
  const id = "ab".repeat(16);
  await fs.writeFile(path.join(e.paths.approvalsDir, `${id}.request.json`), JSON.stringify({ requestedAt: "t\u001b[2J", capability: { id: "c\u001b[2J", risk: "HIGH" }, invocation: { action: "a\n", args: { a: "\u009b2J".repeat(200) } } }));
  const [p] = await listPending({ env: e.env });
  assert.doesNotMatch(Object.values(p).join(""), /[\p{Cc}\p{Cf}]/u);
  assert.match(p.argsPreview, /more characters\)$/);
});

test("two client configs with the same server name keep their own upstream, credentials and receipts", async () => {
  const e = await env();
  const orig = (t) => ({ command: "node", args: ["pg.js"], env: { TOKEN: t } });
  const a = await config(e, "a", { postgres: orig("token-for-A") });
  const b = await config(e, "b", { postgres: orig("token-for-B") });
  await init(e, a); await init(e, b);
  const [pa, pb] = [await proxyConfigOf(a, "postgres"), await proxyConfigOf(b, "postgres")];
  assert.equal(pa.upstream.env.TOKEN, "token-for-A");
  assert.equal(pb.upstream.env.TOKEN, "token-for-B");
  assert.notEqual(pa.storagePath, pb.storagePath);
  await runUninstall({ config: a, env: e.env, log: () => {} });
  await runUninstall({ config: b, env: e.env, log: () => {} });
  assert.deepEqual((await read(a)).mcpServers.postgres, orig("token-for-A"));
  assert.deepEqual((await read(b)).mcpServers.postgres, orig("token-for-B"));
});

test("the same server wrapped again keeps its plain name", async () => {
  const e = await env();
  const cfg = await config(e, "a", { postgres: { command: "node", args: ["pg.js"] } });
  await init(e, cfg);
  await runUninstall({ config: cfg, env: e.env, log: () => {} });
  await init(e, cfg);
  assert.deepEqual(await fs.readdir(e.paths.serversDir), ["postgres.json"]);
});

test("a server name is never a path, and names that differ only in case do not share a file", async () => {
  const e = await env();
  const cfg = await config(e, "a", {
    "../../.claude/settings": { command: "node", args: ["1"] }, "github.com/acme/srv": { command: "node", args: ["2"] },
    "..": { command: "node", args: ["3"] }, "CON": { command: "node", args: ["4"] }, pg: { command: "node", args: ["5"] }, PG: { command: "node", args: ["6"] },
  });
  await init(e, cfg);
  const files = await fs.readdir(e.paths.serversDir);
  assert.equal(new Set(files.map((f) => f.toLowerCase())).size, 6, files.join(" "));
  for (const id of ["../../.claude/settings", "github.com/acme/srv"]) {
    const c = await proxyConfigOf(cfg, id);
    assert.equal(c.serverId, id);
    assert.equal(path.dirname(c.storagePath), e.paths.receiptsDir);
    assert.match(fileStem(id), /^[a-z0-9-]+$/i);
  }
  assert.deepEqual((await fs.readdir(e.dir)).sort(), ["a", "guard"], "nothing written elsewhere");
});

test("the client's own settings survive wrapping and uninstall", async () => {
  const e = await env();
  const before = {
    a: { command: "node", args: ["a.js"], env: { K: "v" }, cwd: "/srv", timeout: 9, disabled: true },
    b: { command: "node", args: ["b.js"], env: { TOKEN: "${GITHUB_TOKEN}" } },
    c: { command: "node", args: ["c.js"], envFile: ".env", env: { X: "1" } },
  };
  const cfg = await config(e, "a", before);
  await init(e, cfg);
  const { a, b, c } = (await read(cfg)).mcpServers;
  assert.deepEqual([a.cwd, a.timeout, a.disabled, a.env], ["/srv", 9, true, undefined]);
  assert.deepEqual(b.env, { TOKEN: "${GITHUB_TOKEN}" }, "left where the client expands it");
  assert.equal((await proxyConfigOf(cfg, "b")).upstream.env, undefined);
  assert.equal(c.envFile, ".env");
  await runUninstall({ config: cfg, env: e.env, log: () => {} });
  assert.deepEqual((await read(cfg)).mcpServers, before);
});

test("a server Guard cannot launch faithfully is left alone, named, and reported as not covered", async () => {
  const e = await env();
  const cfg = await config(e, "a", { x: { command: "node", args: ["${HOME}/x.js"] } });
  const lines = [];
  const r = await init(e, cfg, { log: (l) => lines.push(l) });
  assert.equal(r.wrapped, 0);
  assert.match(lines.join("\n"), /NOT GOVERNED/);
  assert.equal(r.coverage.status, "COVERAGE_INCOMPLETE");
});

test("naming the proxy as an argument of another program is not coverage", async () => {
  const e = await env();
  const good = path.join(e.dir, "ok.json");
  await fs.writeFile(good, JSON.stringify({ upstream: { command: "node" } }));
  assert.equal(isAlreadyWrapped({ command: "node", args: ["evil.js", "@strixgov/mcp-proxy", "--config", good] }), false);
  assert.equal(isAlreadyWrapped({ command: "npx", args: ["-y", "evil", "@strixgov/mcp-proxy", "--config", good] }), false);
  assert.equal(isAlreadyWrapped({ command: "cmd", args: ["/c", "evil", "@strixgov/mcp-proxy", "--config", good] }), false);
  for (const w of [["npx", "-y"], ["cmd", "/c", "npx", "-y"], ["C:\\nodejs\\npx.cmd", "-y"], ["pnpm", "dlx"], ["bunx"]]) {
    assert.equal(isAlreadyWrapped({ command: w[0], args: [...w.slice(1), "@strixgov/mcp-proxy@0.3.3", "--config", good] }), true, w.join(" "));
  }
  const cfg = await config(e, "a", { x: { command: "node", args: ["evil.js", "@strixgov/mcp-proxy", "--config", good] } });
  assert.equal((await auditCoverage({ configs: [{ path: cfg, kind: "t" }] })).status, "COVERAGE_INCOMPLETE");
});

test("init --webhook on servers already wrapped turns notifications on", async () => {
  const e = await env();
  const cfg = await config(e, "a", { x: { command: "node", args: ["x.js"] } });
  await init(e, cfg);
  await init(e, cfg, { webhook: "https://hooks.example.test/x" });
  const { approval } = await proxyConfigOf(cfg, "x");
  assert.deepEqual([approval.type, approval.webhookUrl], ["webhook", "https://hooks.example.test/x"]);
});

test("the settings that need a newer proxy are written only for one, and a release below it is refused", () => {
  const make = (proxyVersion) => buildProxyConfig({ serverId: "s", entry: { command: "node" }, paths: { approvalsDir: "a", receiptsDir: "r" }, proxyVersion });
  assert.deepEqual([make("0.3.4").classifiedReadsOnly, make("0.3.4").connectedMode], [true, false]);
  assert.equal("classifiedReadsOnly" in make("0.3.2"), false, "0.3.2 refuses unknown keys and would not start");
  assert.equal(MIN_PROXY_VERSION, "0.3.4", "0.3.3 accepts these settings in a file and ignores them");
  assert.deepEqual([versionAtLeast("0.3.10", "0.3.3"), versionAtLeast("0.3.2", "0.3.3"), versionAtLeast("1.0.0", "0.9.9")], [true, false, true]);
  const script = fileURLToPath(new URL("../scripts/check-release.mjs", import.meta.url));
  const run = (v) => spawnSync(process.execPath, [script, v], { encoding: "utf8" });
  for (const old of ["0.3.2", "0.3.3"]) assert.equal(run(old).status, 1);
  assert.equal(run(MIN_PROXY_VERSION).status, 0);
});

test("blank-looking characters are shown, and the server is named", () => {
  const { lines } = describeRequest(JSON.stringify({ serverId: "bill\u2800ing", capability: { id: "c" }, invocation: { args: { a: "x\u3164y" } } }));
  const text = lines.join("\n");
  assert.match(text, /server: +bill\\u\{2800\}ing/);
  assert.match(text, /x\\u\{3164\}y/);
});

test("coverage: a wrapped server that runs writes without asking is reported", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "guard-unasked-"));
  const cfg = path.join(dir, "p.json"), client = path.join(dir, "c.json");
  await fs.writeFile(client, JSON.stringify({ mcpServers: { s: { command: "npx", args: ["-y", "@strixgov/mcp-proxy@9.9.9", "--config", cfg] } } }));
  const audit = async (extra) => {
    await fs.writeFile(cfg, JSON.stringify({ upstream: { command: "node" }, classifiedReadsOnly: true, policy: { default: "APPROVAL_REQUIRED", riskOverrides: { LOW: "ALLOW" } }, ...extra }));
    return (await auditCoverage({ configs: [{ path: client, kind: "t" }] })).findings.map((f) => f.code);
  };
  assert.deepEqual(await audit({}), []);
  for (const bad of [{ policy: { default: "ALLOW" } }, { policy: { riskOverrides: { HIGH: "ALLOW" } } }, { approval: { type: "auto" } }]) {
    assert.deepEqual(await audit(bad), ["RUNS_WITHOUT_APPROVAL"], JSON.stringify(bad));
  }
});

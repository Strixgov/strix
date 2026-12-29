/**
 * Guard Coverage Audit — governed vs direct routes, synthetic configs only.
 * Nothing here executes an MCP server.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { auditCoverage } from "../src/coverage.mjs";
import { runInit } from "../src/init.mjs";
import { sameProjectKey } from "../src/paths.mjs";

async function setup() {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "strix-guard-cov-"));
  const fsServer = { command: "node", args: ["./fake-fs-server.js"] };
  const a = path.join(dir, "a.json");
  const b = path.join(dir, "b.json");
  await fs.writeFile(a, JSON.stringify({ mcpServers: { files: fsServer } }));
  await fs.writeFile(b, JSON.stringify({ mcpServers: { files: fsServer } }));
  return { dir, a, b, env: { STRIX_GUARD_HOME: path.join(dir, "home") } };
}
const cfgs = (...ps) => ps.map((p) => ({ path: p, kind: "explicit" }));

test("init wraps one config, leaves sibling direct entry unchanged, and warns", async () => {
  const { a, b, env } = await setup();
  const before = await fs.readFile(b, "utf8");
  const lines = [];
  const r = await runInit({ unsignedApprovals: true, config: a, env, log: (l) => lines.push(l), auditConfigs: cfgs(a, b) });
  assert.equal(await fs.readFile(b, "utf8"), before, "sibling config must not be modified");
  assert.equal(r.coverage.status, "COVERAGE_INCOMPLETE");
  const f = r.coverage.findings.find((x) => x.code === "DIRECT_ROUTE_PRESENT");
  assert.equal(f.configPath, b);
  assert.equal(f.alsoProxiedIn[0], a);
  assert.match(lines.join("\n"), /WARNING: coverage incomplete/);
  assert.match(lines.join("\n"), new RegExp(b.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  const saved = JSON.parse(await fs.readFile(path.join(env.STRIX_GUARD_HOME, "coverage.json"), "utf8"));
  assert.equal(saved.status, "COVERAGE_INCOMPLETE");
});

test("all routes proxied: established for known configs, never 'complete'", async () => {
  const { a, b, env } = await setup();
  await runInit({ unsignedApprovals: true, config: a, env, log: () => {}, auditConfigs: cfgs(a) });
  await runInit({ unsignedApprovals: true, config: b, env, log: () => {}, auditConfigs: cfgs(a, b) });
  const r = await auditCoverage({ configs: cfgs(a, b) });
  assert.equal(r.status, "COVERAGE_ESTABLISHED_FOR_KNOWN_CONFIGS");
  assert.match(r.limits, /cannot prove no other execution path/);
  assert.doesNotMatch(JSON.stringify(r), /COMPLETE(?!_)|fully protected/);
});

test("unreadable or malformed config is NOT_ESTABLISHED, never covered", async () => {
  const { dir, a } = await setup();
  const bad = path.join(dir, "bad.json");
  await fs.writeFile(bad, "{not json");
  const r = await auditCoverage({ configs: cfgs(a, bad) });
  assert.equal(r.status, "COVERAGE_INCOMPLETE");
  assert.ok(r.findings.some((f) => f.code === "CONFIG_NOT_ESTABLISHED" && f.configPath === bad));
});

test("an unwrapped remote server is a direct route; an entry with neither command nor url is not established", async () => {
  const { dir } = await setup();
  const p = path.join(dir, "remote.json");
  await fs.writeFile(p, JSON.stringify({ mcpServers: { r: { url: "https://x.invalid/mcp" }, odd: { note: 1 } } }));
  const r = await auditCoverage({ configs: cfgs(p) });
  assert.ok(r.findings.some((f) => f.code === "DIRECT_ROUTE_PRESENT" && f.serverId === "r"));
  assert.ok(r.findings.some((f) => f.code === "ROUTE_NOT_ESTABLISHED" && f.serverId === "odd"));
});

test("absent configs are skipped without error and audit is read-only", async () => {
  const { dir, a } = await setup();
  const before = await fs.readFile(a, "utf8");
  const r = await auditCoverage({ configs: cfgs(path.join(dir, "missing.json"), a) });
  assert.equal(r.configsChecked[0].status, "ABSENT");
  assert.equal(await fs.readFile(a, "utf8"), before);
});

// Regression: operator-supplied explicit configs outside the known locations
// (the independent sandbox layout — two explicit files in a temp dir).
test("explicit wrapped config + explicit sibling outside known locations: sibling is found only when named", async () => {
  const { a, b, env } = await setup();
  const lines = [];
  const r = await runInit({ unsignedApprovals: true, config: a, env, log: (l) => lines.push(l), auditExtra: [b], auditConfigs: [] });
  assert.equal(r.coverage.status, "COVERAGE_INCOMPLETE");
  const f = r.coverage.findings.find((x) => x.code === "DIRECT_ROUTE_PRESENT");
  assert.equal(f.configPath, b);
  assert.equal(f.alsoProxiedIn[0], a, "the wrapped config is audited as proxied");
  assert.match(lines.join("\n"), /WARNING: coverage incomplete/);
});

test("explicit config outside known locations and no sibling named: scope limited, never reassuring", async () => {
  const { a, env } = await setup();
  const lines = [];
  const r = await runInit({ unsignedApprovals: true, config: a, env, log: (l) => lines.push(l), auditConfigs: [] });
  assert.equal(r.coverage.status, "COVERAGE_SCOPE_LIMITED");
  assert.ok(r.coverage.findings.some((f) => f.code === "SIBLINGS_NOT_EXAMINED"));
  const out = lines.join("\n");
  assert.match(out, /NOT established/);
  assert.match(out, /--audit-config/);
  assert.doesNotMatch(out, /No direct routes found/);
});

test("wrapped config is audited even when it is the only config", async () => {
  const { a, env } = await setup();
  const r = await runInit({ unsignedApprovals: true, config: a, env, log: () => {}, auditExtra: [a], auditConfigs: [] });
  assert.equal(r.coverage.entries.filter((e) => e.configPath === a).length, 1, "deduplicated");
  assert.equal(r.coverage.entries[0].route, "PROXIED");
});

test("nothing readable is never 'established' (no vacuous clean)", async () => {
  const { dir } = await setup();
  const r = await auditCoverage({ configs: cfgs(path.join(dir, "nope.json")) });
  assert.equal(r.status, "COVERAGE_SCOPE_LIMITED");
});

test("a second client left on an old proxy is reported until init updates it", async () => {
  const { a, b, env } = await setup();
  for (const c of [a, b]) await runInit({ unsignedApprovals: true, config: c, env, log: () => {}, auditConfigs: cfgs(c) });
  for (const c of [a, b]) {
    await fs.writeFile(c, (await fs.readFile(c, "utf8")).replace(/mcp-proxy@[\d.]+/, "mcp-proxy@0.3.3"));
  }
  const lines = [];
  const first = await runInit({ unsignedApprovals: true, config: a, env, log: (l) => lines.push(l), auditConfigs: cfgs(a, b) });
  assert.equal(first.coverage.status, "COVERAGE_INCOMPLETE");
  assert.deepEqual(first.coverage.findings.filter((f) => f.code !== "SIBLINGS_NOT_EXAMINED").map((f) => [f.code, f.configPath]), [["PROXY_OUTDATED", b]]);
  assert.ok(lines.join("\n").includes(`init --config "${b}"`));
  const second = await runInit({ unsignedApprovals: true, config: b, env, log: () => {}, auditConfigs: cfgs(a, b) });
  assert.notEqual(second.coverage.status, "COVERAGE_INCOMPLETE");
});

test("an old proxy launched through cmd /c is reported; an unpinned one is shown as unchecked", async () => {
  const { a, env } = await setup();
  await runInit({ unsignedApprovals: true, config: a, env, platform: "win32", log: () => {}, auditConfigs: cfgs(a) });
  const text = await fs.readFile(a, "utf8");
  await fs.writeFile(a, text.replace(/mcp-proxy@[\d.]+/, "mcp-proxy@0.2.4"));
  assert.equal((await auditCoverage({ configs: cfgs(a) })).findings[0].code, "PROXY_OUTDATED");
  await fs.writeFile(a, text.replace(/mcp-proxy@[\d.]+/, "mcp-proxy"));
  const r = await auditCoverage({ configs: cfgs(a) });
  assert.equal(r.entries[0].proxyVersion, null);
  assert.equal(r.findings.length, 0);
});

// Claude Code: a local-scope server in ~/.claude.json replaces the .mcp.json server of the same name.
async function claudeProject(state, { dir = ".", platform = "linux" } = {}) {
  const { dir: root, env } = await setup();
  const home = path.join(root, "user");
  const project = path.join(root, "project");
  await fs.mkdir(path.join(project, dir), { recursive: true });
  await fs.mkdir(home, { recursive: true });
  const config = path.join(project, ".mcp.json");
  const server = { command: "node", args: ["./slack.js"] };
  await fs.writeFile(config, JSON.stringify({ mcpServers: { slack: server } }));
  await runInit({ unsignedApprovals: true, config, env, log: () => {}, auditConfigs: cfgs(config) });
  await fs.writeFile(path.join(home, ".claude.json"), typeof state === "string" ? state : JSON.stringify(state(project, server)));
  const audit = (cwd = project) => auditCoverage({ cwd, homeDir: home, platform, env: {} });
  return { project, home, audit };
}

test("Claude Code local scope: a direct copy of a wrapped server is found", async () => {
  const { home, audit } = await claudeProject((p, s) => ({ projects: { [p]: { mcpServers: { slack: s } } } }));
  const r = await audit();
  assert.equal(r.status, "COVERAGE_INCOMPLETE");
  const f = r.findings.find((x) => x.code === "DIRECT_ROUTE_PRESENT");
  assert.equal(f.configPath, path.join(home, ".claude.json"));
  assert.equal(f.scope, "local");
  assert.equal(f.alsoProxiedIn.length, 1);
  assert.match(f.message, /claude mcp remove "slack" -s local/);
});

test("Claude Code user scope: a direct server is found", async () => {
  const { audit } = await claudeProject((p, s) => ({ mcpServers: { other: s } }));
  const f = (await audit()).findings.find((x) => x.code === "DIRECT_ROUTE_PRESENT");
  assert.equal(f.serverId, "other");
  assert.match(f.message, /-s user/);
});

test("Claude Code state: other projects and a file with no servers stay quiet", async () => {
  const other = await claudeProject((p, s) => ({ projects: { [p + "-other"]: { mcpServers: { slack: s } } } }));
  assert.equal((await other.audit()).status, "COVERAGE_ESTABLISHED_FOR_KNOWN_CONFIGS");
  const none = await claudeProject(() => ({ numStartups: 3 }));
  assert.equal((await none.audit()).status, "COVERAGE_ESTABLISHED_FOR_KNOWN_CONFIGS");
});

test("Claude Code state that cannot be parsed is never covered", async () => {
  const { audit } = await claudeProject("{not json");
  assert.equal((await audit()).status, "COVERAGE_INCOMPLETE");
});

test("Claude Code local scope is found from a subfolder and from a git worktree", async () => {
  const { project, audit } = await claudeProject((p, s) => ({ projects: { [p]: { mcpServers: { slack: s } } } }), { dir: "sub" });
  const found = (r) => r.findings.some((f) => f.scope === "local");
  assert.ok(found(await audit(path.join(project, "sub"))));
  const wt = `${project}-worktree`;
  await fs.mkdir(wt);
  await fs.writeFile(path.join(wt, ".git"), `gitdir: ${path.join(project, ".git", "worktrees", "wt")}\n`);
  assert.ok(found(await audit(wt)));
});

test("Claude Code project folders match whatever slashes or, on Windows, case they were saved with", () => {
  const win = sameProjectKey("win32");
  assert.equal(win("C:\\Users\\Dev\\App"), win("c:/users/dev/app/"));
  assert.notEqual(sameProjectKey("linux")("/A"), sameProjectKey("linux")("/a"));
});

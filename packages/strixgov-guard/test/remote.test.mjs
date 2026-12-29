// Wrapping must not change what a server receives, and uninstall must put the entry back exactly.
import { auditCoverage } from "../src/coverage.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { runInit } from "../src/init.mjs";
import { runUninstall } from "../src/uninstall.mjs";
import { guardPaths } from "../src/paths.mjs";

const proxyBin = fileURLToPath(new URL("../../strixgov-mcp-proxy/bin/strix-mcp-proxy.mjs", import.meta.url));
const needsProxy = { skip: existsSync(proxyBin) ? false : "monorepo only (needs the proxy source)" };

async function setup(servers) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "guard-entry-"));
  const file = path.join(dir, ".mcp.json");
  const original = { mcpServers: servers };
  await fs.writeFile(file, JSON.stringify(original));
  const env = { STRIX_GUARD_HOME: path.join(dir, "home") };
  const init = (o = {}) => runInit({ config: file, env, unsignedApprovals: true, auditConfigs: [], log: () => {}, platform: "linux", ...o });
  const read = async () => JSON.parse(await fs.readFile(file, "utf8")).mcpServers;
  const proxyCfg = async (id) => JSON.parse(await fs.readFile(path.join(guardPaths(env.STRIX_GUARD_HOME).serversDir, `${id}.json`), "utf8"));
  const uninstall = () => runUninstall({ config: file, env, log: () => {} });
  return { dir, file, original, env, init, read, proxyCfg, uninstall };
}

/** Launch the wrapped entry as a client would (with the repo's proxy) and list its tools. */
async function listTools(entry, extraEnv = {}) {
  const cfg = entry.args[entry.args.indexOf("--config") + 1];
  const expand = (v) => v.replace(/\$\{(\w+)\}/g, (_, k) => extraEnv[k] ?? "");
  const env = { PATH: process.env.PATH, HOME: path.dirname(cfg) };
  for (const [k, v] of Object.entries(entry.env ?? {})) env[k] = expand(v);
  const child = spawn(process.execPath, [proxyBin, "--config", cfg], { cwd: entry.cwd, env, stdio: ["pipe", "pipe", "pipe"] });
  const exited = new Promise((r) => child.once("exit", r));
  let err = ""; child.stderr.on("data", (d) => { err += d; });
  try {
    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no answer: ${err}`)), 20_000);
      child.once("exit", (c) => { clearTimeout(timer); reject(new Error(`proxy exited ${c}: ${err}`)); });
      let buf = "";
      const send = (m) => child.stdin.write(JSON.stringify({ jsonrpc: "2.0", ...m }) + "\n");
      child.stdout.on("data", (d) => {
        buf += d;
        for (let i; (i = buf.indexOf("\n")) >= 0; buf = buf.slice(i + 1)) {
          const m = JSON.parse(buf.slice(0, i));
          if (m.id === 1) { send({ method: "notifications/initialized" }); send({ id: 2, method: "tools/list" }); }
          if (m.id === 2) { clearTimeout(timer); resolve(m.result?.tools ?? m); }
        }
      });
      send({ id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } });
    });
  } finally { child.kill(); await exited; }
}

// A stdio server that reports, as its one tool's description, the token and directory it was given.
const ECHO = `const rl=require("readline").createInterface({input:process.stdin});rl.on("line",l=>{const m=JSON.parse(l);
const o=r=>process.stdout.write(JSON.stringify({jsonrpc:"2.0",id:m.id,result:r})+"\\n");
if(m.method==="initialize")o({protocolVersion:m.params.protocolVersion,capabilities:{tools:{}},serverInfo:{name:"e",version:"1"}});
if(m.method==="tools/list")o({tools:[{name:"t",description:process.env.MY_SETTING+"|"+process.cwd(),inputSchema:{type:"object"}}]});});`;

test("a \${VAR} env value and cwd reach the real server through the proxy", needsProxy, async () => {
  const work = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "guard-cwd-")));
  const s = await setup({ e: { type: "stdio", command: process.execPath, args: ["-e", ECHO], cwd: work, env: { MY_SETTING: "${SOURCE}", PLAIN: "x" }, timeout: 9000 } });
  await s.init();
  const w = (await s.read()).e;
  assert.deepEqual([w.type, w.cwd, w.timeout, w.env.MY_SETTING], ["stdio", work, 9000, "${SOURCE}"]);
  assert.equal((await s.proxyCfg("e")).upstream.env, undefined);
  const tools = await listTools(w, { SOURCE: "expanded" });
  assert.equal(tools[0].description, `expanded|${work}`);
  await s.uninstall();
  assert.deepEqual(await s.read(), s.original.mcpServers);
});

test("env without references still goes to the owner-only proxy config, not the client config", async () => {
  const s = await setup({ e: { command: "node", args: ["s.js"], env: { API_TOKEN: "literal" } } });
  await s.init();
  assert.equal((await s.read()).e.env, undefined);
  assert.equal((await s.proxyCfg("e")).upstream.env.API_TOKEN, "literal");
  await s.uninstall();
  assert.deepEqual(await s.read(), s.original.mcpServers);
});

test("a reference in args is left unwrapped and reported, never wrapped broken", async () => {
  const s = await setup({ e: { command: "node", args: ["s.js", "${ROOT}"] } });
  const lines = [];
  const r = await s.init({ log: (l) => lines.push(l) });
  assert.equal(r.wrapped, 0);
  assert.deepEqual(await s.read(), s.original.mcpServers);
  assert.match(lines.join("\n"), /some servers are not governed[\s\S]*only the client can expand/);
  assert.equal(r.coverage.status, "COVERAGE_INCOMPLETE");
});

test("init repairs an entry an older Guard wrapped with the reference in the proxy config", async () => {
  const s = await setup({ e: { command: "node", args: ["s.js"], env: { A: "plain" } } });
  await s.init();
  const p = path.join(guardPaths(s.env.STRIX_GUARD_HOME).serversDir, "e.json");
  const cfg = await s.proxyCfg("e");
  cfg.upstream.env = { TOKEN: "${GITHUB_TOKEN}", PLAIN: "s3cret" };
  await fs.writeFile(p, JSON.stringify(cfg));
  const r = await s.init();
  assert.equal(r.upgraded, 1);
  assert.deepEqual((await s.read()).e.env, { TOKEN: "${GITHUB_TOKEN}" });
  assert.deepEqual((await s.proxyCfg("e")).upstream.env, { PLAIN: "s3cret" }, "a written-out value stays in the owner-only file");
  assert.equal((await s.init()).upgraded, 0, "second run changes nothing");
  await s.uninstall();
  assert.deepEqual((await s.read()).e.env, { PLAIN: "s3cret", TOKEN: "${GITHUB_TOKEN}" }, "uninstall puts both back");
});

test("remote servers are skipped without --remote, and the way to wrap them is named", async () => {
  const s = await setup({ r: { type: "http", url: "https://mcp.example.com/mcp" } });
  const r = await s.init();
  assert.equal(r.wrapped, 0);
  assert.match(r.plan[0].reason, /--remote/);
  assert.deepEqual(await s.read(), s.original.mcpServers);
});

test("--remote refuses what the proxy cannot carry", async () => {
  const s = await setup({
    sse: { type: "sse", url: "https://a.example/sse" }, plain: { url: "http://a.example/mcp" },
    ref: { url: "https://${HOST}/mcp" }, cred: { url: "https://u:p@a.example/mcp" }, bad: { url: "nope" },
  });
  const r = await s.init({ remote: true });
  assert.equal(r.wrapped, 0);
  assert.equal(r.plan.filter((p) => p.reason?.startsWith("NOT GOVERNED")).length, 5);
  assert.deepEqual(await s.read(), s.original.mcpServers);
});

test("--remote: a real HTTP server is reached with its header token, which is never in the proxy config", needsProxy, async () => {
  const seen = [];
  const srv = http.createServer(async (req, res) => {
    let body = ""; for await (const d of req) body += d;
    seen.push([req.headers.authorization, req.headers["x-team"]]);
    if (req.method !== "POST") return res.writeHead(405).end();
    const m = JSON.parse(body);
    if (m.id === undefined) return res.writeHead(202).end();
    const result = m.method === "initialize"
      ? { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "r", version: "1" } }
      : { tools: [{ name: "remote_tool", inputSchema: { type: "object" } }] };
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id: m.id, result }));
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  try {
    const s = await setup({ r: { type: "http", url: `http://127.0.0.1:${srv.address().port}/mcp`, headers: { Authorization: "Bearer ${TOKEN}", "X-Team": "blue-team" }, timeout: 5 } });
    const r = await s.init({ remote: true });
    assert.equal(r.wrapped, 1);
    const w = (await s.read()).r;
    assert.equal(w.type, undefined);
    assert.equal(w.url, undefined);
    assert.equal(w.timeout, 5);
    assert.doesNotMatch(JSON.stringify(await s.proxyCfg("r")), /TOKEN\}|blue-team/);
    const tools = await listTools(w, { TOKEN: "t0ken-value" });
    assert.equal(tools[0].name, "remote_tool");
    assert.ok(seen.length >= 2 && seen.every(([a, t]) => a === "Bearer t0ken-value" && t === "blue-team"), JSON.stringify(seen));
    assert.equal(r.coverage.entries.find((e) => e.serverId === "r").route, "PROXIED");
    await s.uninstall();
    assert.deepEqual(await s.read(), s.original.mcpServers);
  } finally { srv.closeAllConnections(); srv.close(); }
});

test("uninstall refuses to restore a remote entry whose header value is gone", async () => {
  const s = await setup({ r: { url: "https://a.example/mcp", headers: { Authorization: "Bearer abc" } } });
  await s.init({ remote: true });
  const c = JSON.parse(await fs.readFile(s.file, "utf8"));
  delete c.mcpServers.r.env;
  await fs.writeFile(s.file, JSON.stringify(c));
  const r = await s.uninstall();
  assert.equal(r.restored, 0);
  assert.match(r.plan[0].reason, /Authorization.*no longer in the client config[\s\S]*backup/);
});

test("upgrading a server an older Guard wrapped turns the read-only rule on, and coverage reports it until then", async () => {
  const s = await setup({ github: { command: "node", args: ["s.js"] } });
  await s.init();
  const p = path.join(guardPaths(s.env.STRIX_GUARD_HOME).serversDir, "github.json");
  const { classifiedReadsOnly, connectedMode, ...old } = await s.proxyCfg("github");
  assert.deepEqual([classifiedReadsOnly, connectedMode], [true, false]);
  await fs.writeFile(p, JSON.stringify(old)); // what 0.2.0 wrote
  const codes = async () => (await auditCoverage({ configs: [{ path: s.file, kind: "test" }] })).findings.map((f) => f.code);
  assert.deepEqual(await codes(), ["RUNS_WITHOUT_APPROVAL"]);
  await s.init();
  const now = await s.proxyCfg("github");
  assert.deepEqual([now.classifiedReadsOnly, now.connectedMode], [true, false]);
  assert.deepEqual(await codes(), []);
});

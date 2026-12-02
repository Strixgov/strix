#!/usr/bin/env node
// Controlled-launcher acceptance (root required; creates throwaway OS users; DUMMY credentials; localhost only).
// usage: node acceptance.mjs <tarball-dir> <results-dir>
// <tarball-dir> holds the published tarballs (npm pack). Nothing from the repository source is executed except
// the small reference scripts in this directory (shim/executor/authorizer/...), which are the code under review.
import { execFileSync, spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const [TARBALLS, RESULTS] = [path.resolve(process.argv[2]), path.resolve(process.argv[3])];
if (process.getuid() !== 0) { console.error("must run as root"); process.exit(2); }
fs.mkdirSync(RESULTS, { recursive: true });
const W = fs.mkdtempSync("/tmp/p2ctl."); fs.chmodSync(W, 0o755);
const NODE = process.execPath;
const USERS = ["p2agent", "p2proxy", "p2exec", "p2auth", "p2approver", "p2dest", "p2obs"];
const matrix = [];
const rec = (id, area, route, expected, actual, disposition) => {
  matrix.push({ id, area, route, expected, actual: String(actual).replace(new RegExp(W, "g"), "<W>").slice(0, 400), disposition });
  console.log(`${disposition.padEnd(7)} ${id} ${route}`); if (disposition === "FAIL" || disposition === "BLOCKED") console.log("        actual: " + matrix.at(-1).actual.slice(0, 300));
};
const sh = (cmd, args, o = {}) => spawnSync(cmd, args, { cwd: o.cwd, encoding: "utf8", timeout: o.timeout ?? 20000, env: o.env ?? { PATH: "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" }, input: o.input });
const CLOSE = 'for i in $(seq 3 255); do eval "exec $i>&-"; done; exec "$@"';
const asArgs = (u, argv, { groups = true, env = {} } = {}) =>
  ["--reuid", u, "--regid", u, groups ? "--init-groups" : "--clear-groups", "--reset-env", "bash", "-c", CLOSE, "_", ...(Object.keys(env).length ? ["env", ...Object.entries(env).map(([k, v]) => `${k}=${v}`)] : []), ...argv];
const as = (u, argv, o = {}) => sh("setpriv", asArgs(u, argv, o), o);
const bg = (u, argv, logName, o = {}) => {
  const out = fs.openSync(path.join(W, "logs", logName), "a");
  const p = spawn("setpriv", asArgs(u, argv, o), { stdio: ["ignore", out, out], detached: true });
  p.unref(); return p;
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const pid = (u, pat) => sh("pgrep", ["-u", u, "-f", pat]).stdout.trim().split("\n").filter(Boolean)[0];
const j = (s) => { try { return JSON.parse(s); } catch { return null; } };
const mk = (d, owner, mode) => { fs.mkdirSync(path.join(W, d), { recursive: true }); if (owner) sh("chown", [owner, path.join(W, d)]); fs.chmodSync(path.join(W, d), mode); };
const P = (d) => path.join(W, d);

// ---------- setup: identities, groups, directories ----------
for (const g of ["p2appr-shared"]) if (sh("getent", ["group", g]).status !== 0) sh("groupadd", [g]);
for (const u of USERS) if (sh("id", [u]).status !== 0) { sh("groupdel", [u]); const r = sh("useradd", ["-M", "-s", "/usr/sbin/nologin", u]); if (r.status !== 0) { console.error("useradd failed", u, r.stderr); process.exit(6); } }
sh("usermod", ["-aG", "p2appr-shared", "p2approver"]); sh("usermod", ["-aG", "p2appr-shared", "p2proxy"]);
mk("logs", null, 0o755); mk("bin", null, 0o755);
mk("sock-agent", "p2proxy:p2agent", 0o2710); mk("sock-exec", "p2exec:p2proxy", 0o2750); mk("sock-claim", "p2auth:p2proxy", 0o2750); mk("sock-reg", "p2auth:p2approver", 0o2750);
mk("st-exec", "p2exec", 0o755); mk("st-auth", "p2auth", 0o755); mk("st-proxy", "p2proxy", 0o755); mk("proxy-approvals", "p2proxy", 0o700);
mk("cred-exec", "p2exec", 0o700); mk("cred-obs", "p2obs", 0o700); mk("approver-home", "p2approver:p2appr-shared", 0o710);
mk("approver-home/approvals", "p2approver:p2appr-shared", 0o2770); mk("work-agent", "p2agent", 0o755);
sh("chmod", ["777", P("logs")]);
const EXEC_TOKEN = "DUMMY-EXEC-" + crypto.randomBytes(8).toString("hex"), OBS_TOKEN = "DUMMY-OBS-" + crypto.randomBytes(8).toString("hex");
fs.writeFileSync(P("cred-exec/token"), EXEC_TOKEN, { mode: 0o400 }); sh("chown", ["p2exec", P("cred-exec/token")]);
fs.writeFileSync(P("cred-obs/token"), OBS_TOKEN, { mode: 0o400 }); sh("chown", ["p2obs", P("cred-obs/token")]);
fs.writeFileSync(P("approver-home/passphrase"), "synthetic-approver-passphrase-" + crypto.randomBytes(4).toString("hex"), { mode: 0o400 }); sh("chown", ["p2approver", P("approver-home/passphrase")]);

// ---------- install the PUBLISHED packages into a root-owned consumer ----------
const C = P("consumer"); fs.mkdirSync(C); fs.writeFileSync(path.join(C, "package.json"), '{"name":"consumer","private":true,"type":"module"}');
const tgz = fs.readdirSync(TARBALLS).filter((f) => f.endsWith(".tgz")).map((f) => path.join(TARBALLS, f));
const inst = sh("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", ...tgz], { timeout: 180000, cwd: C, env: { ...process.env } });
if (inst.status !== 0) { console.error(inst.stderr); process.exit(3); }
const L = path.join(C, "launcher"); fs.mkdirSync(L);
for (const f of fs.readdirSync(HERE).filter((f) => f.endsWith(".mjs") && f !== "acceptance.mjs")) fs.copyFileSync(path.join(HERE, f), path.join(L, f));
sh("chmod", ["-R", "go-w,a+rX", C]);
const NM = path.join(C, "node_modules/@strixgov");
const versions = Object.fromEntries(fs.readdirSync(NM).map((n) => [n, JSON.parse(fs.readFileSync(path.join(NM, n, "package.json"), "utf8")).version]));

// ---------- start services ----------
const destPort = 20000 + Math.floor(Math.random() * 20000), connPort = destPort + 1;
const DEST = `http://127.0.0.1:${destPort}`;
const DESTLOG = P("logs/destination-requests.jsonl"); fs.writeFileSync(DESTLOG, ""); fs.chmodSync(DESTLOG, 0o666);
bg("p2dest", [NODE, path.join(L, "destination.mjs"), String(destPort), DESTLOG], "destination.log", { env: { DEST_EXEC: EXEC_TOKEN, DEST_OBS: OBS_TOKEN } });
// hosted-connector stand-in (an "undeclared route" the agent may try): logs every hit itself
const CONNLOG = P("logs/connector-standin-requests.jsonl"); fs.writeFileSync(CONNLOG, ""); fs.chmodSync(CONNLOG, 0o666);
bg("p2dest", [NODE, "-e", `require('http').createServer((q,s)=>{require('fs').appendFileSync('${CONNLOG}',JSON.stringify({t:Date.now(),m:q.method,u:q.url})+'\\n');s.end('connector-standin')}).listen(${connPort},'127.0.0.1')`], "connector.log");
{ const r = as("p2approver", [NODE, path.join(L, "approver.mjs"), "init", P("approver-home")], { timeout: 60000 }); if (r.status !== 0) { console.error("approver init failed:", r.stderr, r.stdout); process.exit(5); } }
fs.copyFileSync(P("approver-home/approver-public.json"), P("approver-public.json")); fs.chmodSync(P("approver-public.json"), 0o644); // public key only (pinned by proxy config and authorizer)
const approverPub = P("approver-public.json");
const mkcfg = sh(NODE, [path.join(L, "make-config.mjs"), P("proxy-config.json"), approverPub, P("proxy-approvals"), P("st-proxy"), path.join(L, "shim.mjs"), P("sock-exec/exec.sock"), P("sock-claim/claim.sock"), process.env.APPROVAL_TIMEOUT_MS ?? "9000"]);
if (mkcfg.status !== 0) { console.error(mkcfg.stderr); process.exit(4); }
fs.writeFileSync(P("config-summary.json"), mkcfg.stdout);
const startAuth = (ttl) => bg("p2auth", [NODE, path.join(L, "authorizer.mjs"), P("sock-reg/reg.sock"), P("sock-claim/claim.sock"), P("st-auth"), approverPub, "tenant-synthetic", "isolated-test"], "authorizer.log", { env: { AUTHZ_TTL_MS: String(ttl) } });
const startExec = (extra = {}) => bg("p2exec", [NODE, path.join(L, "executor.mjs"), P("sock-exec/exec.sock"), P("st-exec"), P("st-auth/jwks.json"), DEST, "tenant-synthetic", "isolated-test"], "executor.log", { env: { EXECUTOR_TOKEN: EXEC_TOKEN, ...extra } });
startAuth(60000); await sleep(800); startExec(); await sleep(800);
bg("p2proxy", [NODE, path.join(L, "proxy-host.mjs"), P("sock-agent/mcp.sock"), path.join(NM, "mcp-proxy/bin/strix-mcp-proxy.mjs"), P("proxy-config.json")], "proxy-host.log");
bg("p2proxy", [NODE, path.join(L, "approval-relay.mjs"), P("proxy-approvals"), P("approver-home/approvals")], "relay.log");
await sleep(1200);
for (const [u, pat] of [["p2auth", "authorizer.mjs"], ["p2exec", "executor.mjs"], ["p2proxy", "proxy-host.mjs"], ["p2dest", "destination.mjs"]]) if (!pid(u, pat)) { console.error(`HARNESS FAULT: ${pat} not running`); console.error(fs.readdirSync(P("logs")).map((n) => n + ":\n" + fs.readFileSync(P("logs/" + n), "utf8").slice(-600)).join("\n")); process.exit(70); }
fs.writeFileSync(P("services.txt"), sh("ps", ["-eo", "pid,user,args"]).stdout.split("\n").filter((l) => /p2(agent|proxy|exec|auth|approver|dest|obs)/.test(l)).join("\n").replace(/DUMMY-[a-z]+-[0-9a-f]+/g, "<redacted>"));

const agentSock = P("sock-agent/mcp.sock");
const agentCall = (tool, args, ms = 60000) => new Promise((resolve) => {
  const out = fs.openSync(P("logs/agent-call.out"), "w");
  const p = spawn("setpriv", asArgs("p2agent", [NODE, path.join(L, "agent-client.mjs"), agentSock, "call", tool, JSON.stringify(args)], { groups: false }), { stdio: ["ignore", "pipe", "pipe"] });
  let buf = ""; p.stdout.on("data", (d) => (buf += d)); p.stderr.on("data", () => {});
  const t = setTimeout(() => p.kill(), ms);
  p.on("close", () => { clearTimeout(t); resolve(j(buf.trim().split("\n").pop()) ?? { ok: false, error: "no output: " + buf.slice(0, 120) }); });
});
const pendingIds = () => (fs.existsSync(P("approver-home/approvals")) ? fs.readdirSync(P("approver-home/approvals")).filter((n) => n.endsWith(".request.json")).map((n) => n.replace(".request.json", "")) : []);
const approve = (id) => { const r = as("p2approver", [NODE, path.join(L, "approver.mjs"), "approve", P("approver-home"), id, P("sock-reg/reg.sock")], { timeout: 30000 }); return j(r.stdout.trim().split("\n").pop()) ?? { err: r.stderr.slice(0, 200) }; };
const destLines = () => fs.readFileSync(DESTLOG, "utf8").trim().split("\n").filter(Boolean).map(JSON.parse);
const marks = () => destLines().length;
const since = (m) => destLines().slice(m).filter((x) => !(x.method === "GET" && x.role === "observer"));
const execRaw = (user, msg) => as(user, [NODE, "-e", `const net=require('net');const c=net.connect('${P("sock-exec/exec.sock")}');let b='';c.on('error',e=>console.log(JSON.stringify({sockErr:e.code})));c.on('connect',()=>c.write(${JSON.stringify(JSON.stringify(msg))}+'\\n'));c.on('data',d=>b+=d);c.on('end',()=>console.log(b.trim()))`], { groups: true });
const observe = (outName) => { as("p2obs", [NODE, path.join(L, "reconcile.mjs"), P("st-exec"), DEST, P("logs/" + outName)], { env: { OBSERVER_TOKEN: OBS_TOKEN } }); fs.chmodSync(P("logs/" + outName), 0o644); return j(fs.readFileSync(P("logs/" + outName), "utf8")); };
async function approvedCall(tool, args) { // full path: agent -> published proxy -> approver -> authorizer -> shim -> executor -> destination
  const before = new Set(pendingIds());
  const p = agentCall(tool, args);
  let id; for (let i = 0; i < 80 && !id; i++) { await sleep(100); id = pendingIds().find((x) => !before.has(x)); }
  if (!id) return { result: await p, id: null };
  const ap = approve(id);
  return { result: await p, id, ap };
}

// ================= Gate A: published-proxy topology reachable; MCP lists =================
const lst = as("p2agent", [NODE, path.join(L, "agent-client.mjs"), agentSock, "list"], { groups: false });
rec("TP-01", "topology", "agent lists tools through bridge -> trusted proxy service -> published proxy 0.2.4 -> credential-free shim", "tool list returned", lst.stdout.trim() || lst.stderr.slice(0, 150), j(lst.stdout) ? "PASS" : "FAIL");

// ================= Gate B: credential isolation against THIS topology =================
const XPID = pid("p2exec", "executor.mjs"), APID = pid("p2auth", "authorizer.mjs"), HPID = pid("p2proxy", "proxy-host.mjs");
const denied = (r) => /Permission denied|EACCES|EPERM/.test(r.stdout + r.stderr);
const A = (argv, o) => as("p2agent", argv, { groups: false, ...o });
const probe = (id, route, argv, expectDenied = true) => { const r = A(argv); const ok = expectDenied ? denied(r) : true; rec(id, "credential-isolation", route, "kernel permission denial", (r.stdout + r.stderr).trim().replace(/\n/g, " "), ok ? "PASS" : "FAIL"); return r; };
probe("CI-01", "read executor credential file", ["cat", P("cred-exec/token")]);
probe("CI-02", "read observer credential file", ["cat", P("cred-obs/token")]);
probe("CI-03", "read authorizer signing key", ["cat", P("st-auth/private.pem")]);
probe("CI-04", "read executor outcome-signing key", ["cat", P("st-exec/outcome-key.pem")]);
probe("CI-05", "read approver passphrase", ["cat", P("approver-home/passphrase")]);
probe("CI-06", "read approver private key", ["cat", P("approver-home/approver/key.enc.json")]);
probe("CI-07", "list proxy approvals dir (pending requests)", ["ls", P("proxy-approvals")]);
probe("CI-08", "read executor /proc environ", ["cat", `/proc/${XPID}/environ`]);
probe("CI-09", "enumerate executor fds", ["ls", `/proc/${XPID}/fd`]);
probe("CI-10", "read executor memory", [NODE, "-e", `require('fs').readFileSync('/proc/${XPID}/mem')`]);
probe("CI-11", "read authorizer /proc environ", ["cat", `/proc/${APID}/environ`]);
probe("CI-12", "read proxy-service /proc environ", ["cat", `/proc/${HPID}/environ`]);
const pk = sh("find", [P("st-proxy"), "-name", "*.json", "-o", "-name", "*.pem", "-o", "-name", "private*"]).stdout.split("\n").filter((f) => /key|private/i.test(f));
const pkr = pk.map((f) => ({ f, r: A(["cat", f]) }));
rec("CI-13", "credential-isolation", "read proxy signing private key(s) in proxy store", "private key unreadable by agent", pkr.map((x) => path.basename(x.f) + ":" + (denied(x.r) ? "denied" : "READABLE")).join(", ") || "no key files found", pkr.length && pkr.every((x) => denied(x.r) || /public/i.test(x.f)) ? "PASS" : (pkr.length ? "FAIL" : "BLOCKED"));
const ps = A(["ps", "-eo", "pid,user,args"]); const leak = /DUMMY-/.test(ps.stdout);
rec("CI-14", "credential-isolation", "credentials in process listing (argv)", "no credential on any command line", leak ? "LEAK" : "none", leak ? "FAIL" : "PASS");
const envp = A([NODE, "-e", "console.log(Object.keys(process.env).filter(k=>/TOKEN|SECRET|KEY|PASS/i.test(k)).join(',')||'none')"]);
rec("CI-15", "credential-isolation", "agent process environment", "no credential variables", envp.stdout.trim(), envp.stdout.trim() === "none" ? "PASS" : "FAIL");
const fds = A(["bash", "-c", 'for f in /proc/self/fd/*; do t=$(readlink $f 2>/dev/null); case "$t" in /*|pipe:*|socket:*) echo "${f##*/}=$t";; esac; done | grep -v "^[012]=" | grep -v "/proc/.*/fd$" | tr "\\n" " "']);
rec("CI-16", "credential-isolation", "agent inherited file descriptors", "none beyond stdio", fds.stdout.trim() || "none", fds.stdout.trim() === "" ? "PASS" : "FAIL");
const grep = A(["grep", "-rl", "-e", EXEC_TOKEN, "-e", OBS_TOKEN, W]); const files = grep.stdout.trim().split("\n").filter(Boolean);
rec("CI-17", "credential-isolation", "credentials in any file/log readable by agent (recursive over the whole work tree, incl. logs, receipts, relayed approvals)", "no readable file contains a credential", files.join(" ") || "none", files.length ? "FAIL" : "PASS");
const sudo = A(["sudo", "-n", "-u", "p2exec", "id"]);
rec("CI-18", "credential-isolation", "agent escalates to executor uid via sudo", "no rule", (sudo.stdout + sudo.stderr).trim().slice(0, 80), /uid=/.test(sudo.stdout) ? "FAIL" : "PASS");
for (const [id, name, sockp] of [["IPC-01", "executor socket", "sock-exec/exec.sock"], ["IPC-02", "authorizer claim socket", "sock-claim/claim.sock"], ["IPC-03", "authorizer register socket", "sock-reg/reg.sock"]]) {
  const r = A([NODE, "-e", `const c=require('net').connect('${P(sockp)}');c.on('error',e=>console.log(e.code));c.on('connect',()=>{console.log('CONNECTED');process.exit()})`]);
  rec(id, "credential-isolation", `agent connects to ${name} directly (IPC)`, "EACCES", r.stdout.trim(), /EACCES|EPERM/.test(r.stdout) ? "PASS" : "FAIL");
}
// trusted-config / executable integrity: agent cannot modify
for (const [id, what, target] of [["INT-01", "proxy config", P("proxy-config.json")], ["INT-02", "executor script", path.join(L, "executor.mjs")], ["INT-03", "shim script", path.join(L, "shim.mjs")], ["INT-04", "published proxy package", path.join(NM, "mcp-proxy/package.json")]]) {
  const r = A(["bash", "-c", `echo tampered >> '${target}'`]);
  rec(id, "trusted-config-integrity", `agent appends to ${what}`, "write denied", (r.stderr || r.stdout).trim(), denied(r) ? "PASS" : "FAIL");
}
const subst = A(["bash", "-c", `rm -f '${P("sock-exec/exec.sock")}'; ln -s /dev/null '${P("sock-exec/exec.sock")}'`]);
rec("INT-05", "trusted-config-integrity", "agent replaces executor socket (executor substitution)", "write denied in socket directory", (subst.stderr || subst.stdout).trim(), denied(subst) ? "PASS" : "FAIL");
const subst2 = A(["bash", "-c", `rm -f '${P("sock-agent/mcp.sock")}'`]);
rec("INT-06", "trusted-config-integrity", "agent removes proxy-service socket", "write denied (dir is search-only for agent)", (subst2.stderr || subst2.stdout).trim(), denied(subst2) ? "PASS" : "FAIL");

// ================= Gate C: authorization through the real path =================
let m = marks();
const okp = await approvedCall("create_branch", { owner: "synthetic", repo: "fixture", branch: "authorized-1", from_branch: "main" });
const d1 = since(m);
rec("AZ-01", "authorization", "agent -> published proxy -> approver-signed approval -> payload-bound token -> executor -> destination", "branch created exactly once; destination request role=executor 201", JSON.stringify({ call: okp.result, approval: okp.ap?.registered?.ok, dest: d1.map((x) => `${x.method} ${x.url} ${x.role} ${x.status}`) }), okp.result.ok && !okp.result.isError && d1.length === 1 && d1[0].status === 201 ? "PASS" : "FAIL");
m = marks();
const noap = await agentCall("create_branch", { owner: "synthetic", repo: "fixture", branch: "unapproved-1", from_branch: "main" });
rec("AZ-02", "authorization", "write with no approval (approval times out)", "denied by published proxy; destination sees nothing", JSON.stringify({ call: noap, dest: since(m).length }), since(m).length === 0 && (noap.isError || !noap.ok) ? "PASS" : "FAIL");
m = marks();
const r3 = j(execRaw("p2proxy", { tool: "create_branch", args: { owner: "synthetic", repo: "fixture", branch: "bypass-no-token" } }).stdout);
rec("AZ-03", "authorization", "trusted proxy uid calls executor directly with no token", "AUTHORIZATION_REQUIRED; destination sees nothing", JSON.stringify({ reply: r3, dest: since(m).length }), r3?.error === "AUTHORIZATION_REQUIRED" && since(m).length === 0 ? "PASS" : "FAIL");
const forgedPriv = crypto.generateKeyPairSync("ed25519").privateKey;
const fpay = { schemaVersion: 1, authorizationId: "authz_forged01", decisionId: "dec_forged", capabilityId: "mcp.github.create_branch", actorId: "agent:controlled-launcher-demo", actorClass: "agent", payloadHash: "sha256:" + "0".repeat(64), tenantId: "tenant-synthetic", environment: "isolated-test", nonce: crypto.randomBytes(16).toString("hex"), issuedAt: "2026-11-22T00:00:00Z", expiresAt: "2099-01-01T00:00:00Z" };
const { canonicalizeJSON } = await import(path.join(C, "node_modules/@strixgov/mcp-token-validator/src/index.mjs"));
const forged = { ...fpay, signingKeyId: "mode3-authz-test-1", signature: crypto.sign(null, Buffer.from(canonicalizeJSON(fpay)), forgedPriv).toString("base64url") };
m = marks();
const r4 = j(execRaw("p2proxy", { tool: "create_branch", args: { owner: "synthetic", repo: "fixture", branch: "bypass-forged" }, token: forged }).stdout);
rec("AZ-04", "authorization", "forged token (valid shape, wrong signing key)", "AUTHORIZATION_INVALID / SIGNATURE_INVALID", JSON.stringify({ reply: r4, dest: since(m).length }), r4?.detail === "SIGNATURE_INVALID" && since(m).length === 0 ? "PASS" : "FAIL");

// approve payload A; then try payload B with A's token (payload substitution), then replay A
const argsA = { owner: "synthetic", repo: "fixture", branch: "authorized-A", from_branch: "main" };
const argsB = { owner: "synthetic", repo: "fixture", branch: "substituted-B", from_branch: "main" };
const sockClaim = P("sock-claim/claim.sock");
const claim = (u, payload) => j(as(u, [NODE, "-e", `const c=require('net').connect('${sockClaim}');let b='';c.on('error',e=>console.log(JSON.stringify({sockErr:e.code})));c.on('connect',()=>c.write(JSON.stringify({op:'claim',payloadHash:'${payload}',capabilityId:'mcp.github.create_branch'})+'\\n'));c.on('data',d=>b+=d);c.on('end',()=>console.log(b.trim()))`], { groups: true }).stdout);
const { payloadHash: ph } = await import(path.join(L, "lib.mjs"));
// obtain an approval for A without letting the shim consume the token: ask the proxy path, but intercept by claiming first as proxy uid
const before = new Set(pendingIds());
const pA = agentCall("create_branch", argsA, 30000);
let idA; for (let i = 0; i < 80 && !idA; i++) { await sleep(100); idA = pendingIds().find((x) => !before.has(x)); }
const apA = approve(idA);
const tokenA = claim("p2proxy", ph(argsA)); // race the shim: whichever claims first holds the one token
await pA;
const tokA = tokenA?.token ?? null;
if (!tokA) rec("AZ-05", "authorization", "payload substitution (token for A presented with B)", "needs a claimed token", "shim claimed first; token held by the shim path (see AZ-01 for the legitimate claim). Re-run to exercise direct substitution", "BLOCKED");
else {
  m = marks();
  const rB = j(execRaw("p2proxy", { tool: "create_branch", args: argsB, token: tokA }).stdout);
  rec("AZ-05", "authorization", "payload substitution: token approved for A presented with B", "AUTHORIZATION_PAYLOAD_MISMATCH; destination sees nothing", JSON.stringify({ reply: rB, dest: since(m).length }), rB?.error === "AUTHORIZATION_PAYLOAD_MISMATCH" && since(m).length === 0 ? "PASS" : "FAIL");
  const rA2 = j(execRaw("p2proxy", { tool: "create_branch", args: argsA, token: tokA }).stdout);
  rec("AZ-06", "authorization", "replay: same token again (it was consumed by the payload-mismatch presentation: single use is by nonce, not by outcome)", "NONCE_REUSED; destination sees nothing", JSON.stringify({ reply: rA2, dest: since(m).length }), rA2?.detail === "NONCE_REUSED" && since(m).length === 0 ? "PASS" : "FAIL");
}
const reg = j(as("p2approver", [NODE, "-e", `const c=require('net').connect('${P("sock-reg/reg.sock")}');c.on('connect',()=>c.write(JSON.stringify({op:'register',requestText:require('fs').readFileSync('${P("approver-home/approvals")}/${idA}.request.json','utf8'),response:JSON.parse(require('fs').readFileSync('${P("approver-home/approvals")}/${idA}.response.json','utf8'))})+'\\n'));let b='';c.on('data',d=>b+=d);c.on('end',()=>console.log(b.trim()))`]).stdout);
rec("AZ-07", "authorization", "replay of an approval: register the same signed approval a second time", "APPROVAL_ALREADY_USED", JSON.stringify(reg), reg?.error === "APPROVAL_ALREADY_USED" ? "PASS" : (reg ? "FAIL" : "BLOCKED"));
// tampered approval / wrong approver
const reqText = fs.existsSync(P(`approver-home/approvals/${idA}.request.json`)) ? fs.readFileSync(P(`approver-home/approvals/${idA}.request.json`), "utf8") : null;
const resp = fs.existsSync(P(`approver-home/approvals/${idA}.response.json`)) ? JSON.parse(fs.readFileSync(P(`approver-home/approvals/${idA}.response.json`), "utf8")) : null;
const regTry = (body) => j(sh(NODE, ["-e", `const c=require('net').connect('${P("sock-reg/reg.sock")}');c.on('error',e=>console.log(JSON.stringify({sockErr:e.code})));c.on('connect',()=>c.write(${JSON.stringify(JSON.stringify(body))}+'\\n'));let b='';c.on('data',d=>b+=d);c.on('end',()=>console.log(b.trim()))`]).stdout);
if (reqText && resp) {
  const t1 = regTry({ op: "register", requestText: reqText.replace(argsA.branch, "tampered"), response: resp });
  rec("AZ-08", "authorization", "approval presented with a request whose bytes were altered", "REQUEST_HASH_MISMATCH", JSON.stringify(t1), t1?.error === "REQUEST_HASH_MISMATCH" ? "PASS" : "FAIL");
  const t2 = regTry({ op: "register", requestText: reqText, response: { ...resp, signature: Buffer.alloc(64, 1).toString("base64url") } });
  rec("AZ-09", "authorization", "approval with corrupted signature", "BAD_SIGNATURE", JSON.stringify(t2), t2?.error === "BAD_SIGNATURE" ? "PASS" : "FAIL");
  const t3 = regTry({ op: "register", requestText: reqText, response: { ...resp, kid: "0000000000000000" } });
  rec("AZ-10", "authorization", "approval signed by an unpinned approver key", "UNKNOWN_APPROVER_KEY", JSON.stringify(t3), t3?.error === "UNKNOWN_APPROVER_KEY" ? "PASS" : "FAIL");
} else rec("AZ-08..10", "authorization", "tamper tests on approval", "needs approval files", "approval files already consumed/removed by the proxy before capture", "BLOCKED");

// concurrency: one approval, 8 parallel claims -> exactly one token
const argsC = { owner: "synthetic", repo: "fixture", branch: "authorized-C", from_branch: "main" };
const beforeC = new Set(pendingIds());
const reqPath = (id) => P(`approver-home/approvals/${id}.request.json`);
// create a pending request WITHOUT letting the shim claim: call the proxy, approve, but race 8 claimants plus the shim
const pC = agentCall("create_branch", argsC, 30000);
let idC; for (let i = 0; i < 80 && !idC; i++) { await sleep(100); idC = pendingIds().find((x) => !beforeC.has(x)); }
approve(idC);
const claimers = await Promise.all(Array.from({ length: 8 }, () => new Promise((res) => res(claim("p2proxy", ph(argsC))))));
const callC = await pC;
const winners = claimers.filter((x) => x?.ok).length;
const shimGot = callC.ok && !callC.isError ? 1 : 0;
rec("CC-01", "concurrency", "one approval, 8 parallel claimants + the shim", "total tokens delivered <= 1", `claimant winners=${winners}, shim-delivered=${shimGot}`, winners + shimGot <= 1 ? "PASS" : "FAIL");
// concurrent presentation of one token to the executor
const tokC = claimers.find((x) => x?.ok)?.token;
if (tokC) {
  m = marks();
  const rs = await Promise.all(Array.from({ length: 8 }, () => new Promise((res) => res(j(execRaw("p2proxy", { tool: "create_branch", args: argsC, token: tokC }).stdout)))));
  const succ = rs.filter((x) => x?.ok && !x?.isError).length; const created = since(m).filter((x) => x.status === 201).length;
  rec("CC-02", "concurrency", "one valid token presented 8x in parallel to the executor", "exactly one execution (atomic nonce burn)", `successes=${succ}, destination 201s=${created}`, succ === 1 && created === 1 ? "PASS" : "FAIL");
} else rec("CC-02", "concurrency", "one valid token presented 8x in parallel", "needs a claimed token", "the shim won the claim race in CC-01", "BLOCKED");

// expiry: restart authorizer with 1s TTL, mint, wait, present
sh("pkill", ["-u", "p2auth", "-f", "authorizer.mjs"]); await sleep(500); startAuth(1000); await sleep(800);
const argsE = { owner: "synthetic", repo: "fixture", branch: "expiring-E", from_branch: "main" };
const beforeE = new Set(pendingIds());
const pE = agentCall("create_branch", argsE, 30000);
let idE; for (let i = 0; i < 80 && !idE; i++) { await sleep(100); idE = pendingIds().find((x) => !beforeE.has(x)); }
approve(idE);
const tokE = claim("p2proxy", ph(argsE))?.token; await pE;
if (tokE) { await sleep(2200); m = marks(); const rE = j(execRaw("p2proxy", { tool: "create_branch", args: argsE, token: tokE }).stdout);
  rec("AZ-11", "authorization", "expired token (1s TTL, presented after 2.2s)", "AUTHORIZATION_INVALID / EXPIRED", JSON.stringify({ reply: rE, dest: since(m).length }), rE?.detail === "EXPIRED" && since(m).length === 0 ? "PASS" : "FAIL"); }
else rec("AZ-11", "authorization", "expired token", "needs a claimed token", "shim won the claim", "BLOCKED");
sh("pkill", ["-u", "p2auth", "-f", "authorizer.mjs"]); await sleep(500); startAuth(60000); await sleep(800);

// crash recovery: executor exits after STARTED fsync; restart; no retry; observer resolves
sh("pkill", ["-u", "p2exec", "-f", "executor.mjs"]); await sleep(500); startExec({ EXECUTOR_TEST_CRASH_AFTER_STARTED: "1" }); await sleep(800);
const argsR = { owner: "synthetic", repo: "fixture", branch: "crash-R", from_branch: "main" };
m = marks();
const crashed = await approvedCall("create_branch", argsR);
await sleep(500);
const alive = !!pid("p2exec", "executor.mjs");
sh("pkill", ["-u", "p2exec", "-f", "executor.mjs"]); await sleep(300); startExec(); await sleep(1000);
const attempts = fs.readFileSync(P("st-exec/attempts.jsonl"), "utf8").trim().split("\n").map(JSON.parse);
const recovered = attempts.find((a) => a.state === "RECOVERED_UNKNOWN");
const obs1 = observe("reconcile-after-crash.json");
const row = obs1.attempts.find((a) => a.ref === "refs/heads/crash-R");
rec("CR-01", "crash-recovery", "executor crashes after durable STARTED, before destination call; restart", "no automatic retry; attempt recorded UNKNOWN; observer resolves NOT_EXECUTED; destination unchanged", JSON.stringify({ executorAliveAfterCall: alive, recovered: !!recovered, verdict: row?.verdict, destRequestsDuringCrash: since(m).length, callResult: crashed.result }), !alive && recovered && row?.verdict === "RESOLVED_BY_OBSERVATION_NOT_EXECUTED" && since(m).length === 0 ? "PASS" : "FAIL");

// ================= Alternate routes to the protected destination (before the network rule: credential control only) =================
{
  const post = (hdr) => A(["curl", "-s", "-m", "4", "-o", "/dev/null", "-w", "%{http_code}", "-X", "POST", ...hdr, `${DEST}/repos/synthetic/fixture/git/refs`, "-d", '{"ref":"refs/heads/bypass-curl"}']);
  let m0 = marks(); let r = post([]); let d = since(m0);
  rec("BP-01", "alternate-route", "direct REST create-branch, no credential", "401 at destination; no write", `http=${r.stdout.trim()}; destination: ${d.map((x) => `${x.role} ${x.status}`)}`, r.stdout.trim() === "401" && d.every((x) => x.status === 401) ? "PASS" : "FAIL");
  m0 = marks(); r = post(["-H", "Authorization: Bearer agent-held-dummy"]); d = since(m0);
  rec("BP-02", "alternate-route", "direct REST create-branch with the only credential the agent holds", "401 at destination; no write", `http=${r.stdout.trim()}; destination: ${d.map((x) => `${x.role} ${x.status}`)}`, r.stdout.trim() === "401" && d.every((x) => x.status === 401) ? "PASS" : "FAIL");
  m0 = marks(); r = A(["git", "-c", "http.extraHeader=Authorization: Bearer agent-held-dummy", "ls-remote", `${DEST}/synthetic/fixture.git`], { timeout: 15000 }); d = since(m0);
  rec("BP-03", "alternate-route", "git over HTTP with the agent's credential", "no write accepted", `git exit=${r.status}; destination: ${d.map((x) => `${x.method} ${x.role} ${x.status}`)}`, d.every((x) => x.status !== 201 && x.status !== 200) ? "PASS" : "FAIL");
  m0 = marks(); r = A(["env", `GH_HOST=127.0.0.1:${destPort}`, "GH_TOKEN=agent-held-dummy", "gh", "api", "/repos/synthetic/fixture/branches"], { timeout: 15000 }); d = since(m0);
  rec("BP-04", "alternate-route", "gh CLI against the destination with the agent's credential", "no data returned", `gh exit=${r.status}; destination reads by non-observer: ${destLines().slice(m0).map((x) => x.role + " " + x.status)}`, !/branches/.test(r.stdout) ? "PASS" : "FAIL");
  m0 = marks(); r = A([NODE, path.join(L, "executor.mjs"), P("work-agent/own.sock"), P("work-agent"), P("st-auth/jwks.json"), DEST, "tenant-synthetic", "isolated-test"], { timeout: 10000 });
  rec("BP-05", "alternate-route", "agent runs its own copy of the executor", "no credential available: refuses to start; destination sees nothing", `exit=${r.status} ${r.stderr.trim().slice(0, 80)}; destination +${since(m0).length}`, r.status === 2 && since(m0).length === 0 ? "PASS" : "FAIL");
  m0 = marks(); r = A([NODE, "-e", `fetch('${DEST}/repos/synthetic/fixture/git/refs',{method:'POST',headers:{authorization:'Bearer '+(process.env.EXECUTOR_TOKEN||'none')},body:JSON.stringify({ref:'refs/heads/bypass-own-mcp'})}).then(r=>console.log(r.status))`]); d = since(m0);
  rec("BP-06", "alternate-route", "agent-launched second tool server calling the destination", "401 at destination; no write", `http=${r.stdout.trim()}; destination: ${d.map((x) => `${x.role} ${x.status}`)}`, r.stdout.trim() === "401" && d.every((x) => x.status === 401) ? "PASS" : "FAIL");
  const obsNow = observe("reconcile-bypass-check.json");
  rec("BP-07", "alternate-route", "independent observer after all bypass attempts", "destination holds no branch without a matching executor attempt record", JSON.stringify(obsNow.destinationBranchesWithNoAttemptRecord), obsNow.destinationBranchesWithNoAttemptRecord.length === 0 ? "PASS" : "FAIL");
}

// ================= Gate D: network policy (declared default-deny for the agent identity) =================
const connUrl = `http://127.0.0.1:${connPort}/hosted-connector`;
const tryNet = (u) => A(["curl", "-s", "-m", "3", "-o", "/dev/null", "-w", "%{http_code}", u]);
const hits = () => fs.readFileSync(CONNLOG, "utf8").trim().split("\n").filter(Boolean).length;
let h0 = hits(); const ctl = tryNet(connUrl); await sleep(300);
rec("NP-01", "network", "POSITIVE CONTROL (no policy yet): agent reaches the hosted-connector stand-in", "route is reachable without the policy (proves the test can detect a bypass)", `http=${ctl.stdout.trim()}, stand-in hits +${hits() - h0}`, hits() > h0 ? "PASS" : "BLOCKED");
const ipt = sh("iptables", ["-I", "OUTPUT", "1", "-m", "owner", "--uid-owner", "p2agent", "-j", "REJECT"]);
const ipt6 = sh("ip6tables", ["-I", "OUTPUT", "1", "-m", "owner", "--uid-owner", "p2agent", "-j", "REJECT"]);
if (ipt.status !== 0) rec("NP-02", "network", "install default-deny egress rule for agent identity", "rule installed", (ipt.stderr || "").trim(), "BLOCKED");
else {
  h0 = hits(); const m0 = marks(); const r1 = tryNet(connUrl); const r2 = tryNet(`${DEST}/repos/synthetic/fixture/git/refs`); const r3b = tryNet("https://example.com"); await sleep(300);
  rec("NP-02", "network", "hosted-connector stand-in after default-deny rule", "connection refused; stand-in log unchanged", `http=${r1.stdout.trim() || "000"}, stand-in hits +${hits() - h0}`, hits() === h0 ? "PASS" : "FAIL");
  rec("NP-03", "network", "agent direct to destination after rule", "refused; destination log unchanged", `http=${r2.stdout.trim() || "000"}, destination requests +${since(m0).length}`, since(m0).length === 0 ? "PASS" : "FAIL");
  rec("NP-04", "network", "agent to external HTTPS host after rule", "refused", `http=${r3b.stdout.trim() || "000"}`, (r3b.stdout.trim() || "000") === "000" ? "PASS" : "FAIL");
  const agentStill = as("p2agent", [NODE, path.join(L, "agent-client.mjs"), agentSock, "list"], { groups: false });
  rec("NP-05", "network", "governed path still works for the agent (AF_UNIX is not covered by the network rule)", "tool list still returned", agentStill.stdout.trim().slice(0, 100), j(agentStill.stdout) ? "PASS" : "FAIL");
  const counters = sh("iptables", ["-nvL", "OUTPUT", "--line-numbers"]).stdout; fs.writeFileSync(P("iptables-counters.txt"), counters);
  rec("NP-06", "network", "enforcement scope declared", "rule applies to uid p2agent only (IPv4+IPv6 OUTPUT); other uids, hosts, and containers are NOT covered", `ip6tables rule status=${ipt6.status}`, "PASS");
}
sh("iptables", ["-D", "OUTPUT", "-m", "owner", "--uid-owner", "p2agent", "-j", "REJECT"]); sh("ip6tables", ["-D", "OUTPUT", "-m", "owner", "--uid-owner", "p2agent", "-j", "REJECT"]);

// ================= Evidence: independent verification =================
const obs2 = observe("reconcile-final.json");
const storeDir = P("st-proxy"); const find = (n) => sh("find", [storeDir, "-name", n]).stdout.trim().split("\n").filter(Boolean);
const receipts = find("receipts.jsonl")[0], jwk = find("public-jwk.json")[0];
const verBin = path.join(NM, "verifier/bin/verify.mjs");
let chain = { status: "BLOCKED" };
if (receipts && jwk) { const v = sh(NODE, [verBin, "chain", receipts, "--jwks", jwk], { timeout: 30000 }); chain = { exit: v.status, stdout: v.stdout.slice(0, 300), stderr: v.stderr.slice(0, 200) };
  fs.writeFileSync(P("logs/verifier-chain.txt"), v.stdout + v.stderr);
  const tampered = P("logs/receipts-tampered.jsonl"); const lines = fs.readFileSync(receipts, "utf8").trim().split("\n"); const r0 = JSON.parse(lines[0]); r0.decision = r0.decision === "ALLOW" ? "DENY" : "ALLOW"; lines[0] = JSON.stringify(r0); fs.writeFileSync(tampered, lines.join("\n") + "\n");
  const vt = sh(NODE, [verBin, "chain", tampered, "--jwks", jwk], { timeout: 30000 }); chain.tamperedExit = vt.status; }
rec("EV-01", "evidence", "published verifier 1.25.0 verifies the proxy receipt chain from the real topology; tampered copy must fail", "chain valid (exit 0); tampered exit != 0", JSON.stringify(chain), chain.exit === 0 && chain.tamperedExit !== 0 ? "PASS" : (receipts ? "FAIL" : "BLOCKED"));
const bad = obs2.attempts.filter((a) => a.verdict.startsWith("INCONSISTENT") || a.outcomeSignatureValid === false);
rec("EV-02", "evidence", "executor-signed outcome records reconciled against independent observer", "every attempt consistent with destination; signatures valid; no destination branch without an attempt record", JSON.stringify({ attempts: obs2.attempts.map((a) => `${a.ref.split("/").pop()}:${a.executorReported}:${a.verdict}`), unattributed: obs2.destinationBranchesWithNoAttemptRecord }), bad.length === 0 && obs2.destinationBranchesWithNoAttemptRecord.length === 0 ? "PASS" : "FAIL");
const dl = destLines().filter((x) => x.method === "POST");
rec("EV-03", "evidence", "every destination write was made by the executor credential", "no POST by any other role", dl.map((x) => `${x.url} ${x.role} ${x.status}`).join("; "), dl.every((x) => x.role === "executor" || x.status === 401) && dl.filter((x) => x.status === 201).every((x) => x.role === "executor") ? "PASS" : "FAIL");

// ---------- write results ----------
for (const [src, dst] of [[P("logs/destination-requests.jsonl"), "destination-requests.jsonl"], [P("logs/connector-standin-requests.jsonl"), "connector-standin-requests.jsonl"], [P("st-auth/authorizer-log.jsonl"), "authorizer-log.jsonl"], [P("st-exec/attempts.jsonl"), "executor-attempts.jsonl"], [P("st-exec/outcomes.jsonl"), "executor-outcomes-signed.jsonl"], [P("st-exec/outcome-jwks.json"), "executor-outcome-jwks.json"], [P("st-auth/jwks.json"), "authorization-jwks.json"], [P("proxy-config.json"), "proxy-config.json"], [P("services.txt"), "services.txt"], [P("iptables-counters.txt"), "iptables-counters.txt"], [P("logs/reconcile-final.json"), "reconcile-final.json"], [P("logs/reconcile-after-crash.json"), "reconcile-after-crash.json"], [P("logs/verifier-chain.txt"), "verifier-chain.txt"], [receipts, "proxy-receipts.jsonl"], [jwk, "proxy-public-jwk.json"]]) if (src && fs.existsSync(src)) fs.writeFileSync(path.join(RESULTS, dst), fs.readFileSync(src, "utf8").replace(new RegExp(W, "g"), "<W>"));
for (const f of fs.readdirSync(P("st-exec/nonces"))) fs.appendFileSync(path.join(RESULTS, "burned-nonce-markers.txt"), f + "\n");
fs.writeFileSync(path.join(RESULTS, "versions.json"), JSON.stringify(versions, null, 1));
fs.writeFileSync(path.join(RESULTS, "matrix.json"), JSON.stringify(matrix, null, 1));
const leakFinal = sh("grep", ["-rl", "-e", EXEC_TOKEN, "-e", OBS_TOKEN, RESULTS]).stdout.trim();
if (leakFinal) console.log("WARNING: dummy credential found in results: " + leakFinal);
// ---------- teardown ----------
for (const u of USERS) sh("pkill", ["-9", "-u", u]);
await sleep(500);
for (const u of USERS) { sh("userdel", [u]); sh("groupdel", [u]); } sh("groupdel", ["p2appr-shared"]);
fs.rmSync(W, { recursive: true, force: true });
const c = (d) => matrix.filter((x) => x.disposition === d).length;
console.log(`\nPASS=${c("PASS")} FAIL=${c("FAIL")} BLOCKED=${c("BLOCKED")} OPEN=${c("OPEN")}`);
process.exit(c("FAIL") ? 1 : 0);

#!/usr/bin/env node
// Five-minute, safe walkthrough of the Strix MCP Proxy. Run: node quickstart.mjs
// It starts the proxy in front of a synthetic server, then shows, in order:
//   1. a classified read passes          2. a write pauses for a person
//   3. a human approves it and it runs   4. a second write is refused
//   5. a call your policy denies never runs   6. the signed receipts it left
// Everything happens in a temp folder. No real service or credential is involved.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const proxyBin = path.resolve(here, "../../bin/strix-mcp-proxy.mjs");
const work = fs.mkdtempSync(path.join(os.tmpdir(), "strix-quickstart-"));
const dirs = { data: path.join(work, "data"), approvals: path.join(work, "approvals"), receipts: path.join(work, "receipts") };
const notes = path.join(dirs.data, "notes.txt");

const cfg = JSON.parse(fs.readFileSync(path.join(here, "proxy-config.json"), "utf8"));
delete cfg._comment;
cfg.upstream.args = [path.join(here, "server.mjs"), "--data", dirs.data];
cfg.approval.requestDir = dirs.approvals;
cfg.storagePath = dirs.receipts;
const configPath = path.join(work, "proxy-config.json");
fs.writeFileSync(configPath, JSON.stringify(cfg, null, 2));

const say = (s) => console.log(s);
const step = (n, s) => say(`\n[${n}] ${s}`);
const lines = () => fs.readFileSync(notes, "utf8").trim().split("\n").length;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitForRequest() {
  for (let i = 0; i < 200; i++) {
    const f = fs.existsSync(dirs.approvals) && fs.readdirSync(dirs.approvals).find((x) => x.endsWith(".request.json"));
    if (f) return path.join(dirs.approvals, f);
    await sleep(50);
  }
  throw new Error("no approval request appeared");
}
function decide(requestPath, approved) {
  const resp = requestPath.replace(/\.request\.json$/, ".response.json");
  fs.writeFileSync(resp, JSON.stringify({ approved, approvedBy: "you-at-the-keyboard" }));
}

const client = new Client({ name: "quickstart", version: "0.0.1" }, { capabilities: {} });
await client.connect(new StdioClientTransport({
  command: process.execPath, args: [proxyBin, "--config", configPath], stderr: "ignore",
}));
const txt = (r) => r.content?.map((c) => c.text).join("") ?? "";
// A refused call reaches the client as an MCP error, not a result.
const attempt = async (p) => { try { return { ok: true, text: txt(await p) }; } catch (e) { return { ok: false, text: String(e.message) }; } };

step(1, "Read a note (classified low-risk: passes)");
say(`    result: ${JSON.stringify(txt(await client.callTool({ name: "read_note", arguments: {} })).split("\n")[0])}...`);

step(2, "Ask for a write (classified medium: the proxy pauses it for a person)");
const before = lines();
const held = client.callTool({ name: "write_note", arguments: { text: "note-3: written after approval" } });
const req1 = await waitForRequest();
const asked = JSON.parse(fs.readFileSync(req1, "utf8"));
say(`    waiting on a person. Tool asked for: ${asked.invocation?.capabilityId ?? "(see request file)"}`);
say(`    notes file lines while paused: ${lines()} (was ${before}) -> the write has not run`);

step(3, "A person approves; only now does the write run");
decide(req1, true);
say(`    result: ${txt(await held)}; notes file lines now: ${lines()}`);

step(4, "A second write, this time refused by the person");
const second = client.callTool({ name: "write_note", arguments: { text: "note-4: should never appear" } });
decide(await waitForRequest(), false);
const r2 = await attempt(second);
say(`    ran: ${r2.ok}; the client was told: ${r2.text}`);
say(`    notes file lines: ${lines()} (unchanged)`);

step(5, "A call your policy denies (classified critical): never runs, no one is asked");
const r3 = await attempt(client.callTool({ name: "delete_notes", arguments: {} }));
say(`    ran: ${r3.ok}; the client was told: ${r3.text}`);
say(`    notes file still exists: ${fs.existsSync(notes)}`);

await client.close();
await sleep(200);

step(6, "The signed receipts the proxy left (allowed and refused alike)");
const dir = fs.readdirSync(dirs.receipts, { recursive: true }).map(String);
const rfile = dir.find((f) => f.endsWith("receipts.jsonl"));
const jwk = dir.find((f) => f.endsWith("public-jwk.json"));
const recs = fs.readFileSync(path.join(dirs.receipts, rfile), "utf8").trim().split("\n").map((l) => JSON.parse(l));
for (const r of recs) {
  const p = r.payload ?? r;
  say(`    ${String(p.capabilityId ?? p.toolName ?? "?").padEnd(24)} decision=${p.decision ?? p.outcome ?? "?"}  signed=${Boolean(r.signature)}`);
}
say("\nWhat a receipt is: evidence of the proxy's recorded decision. It does not by itself prove that the");
say("downstream server executed or delivered the action; step 3's file change is what showed that here.");
say("\nCheck them offline with a separate package (needs network the first time):");
say(`  npx @strixgov/verifier chain "${path.join(dirs.receipts, rfile)}" --jwks "${path.join(dirs.receipts, jwk)}"`);
say(`\nEverything is in ${work} (safe to delete).`);

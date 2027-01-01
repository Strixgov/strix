/**
 * Setup gets the proxy ready before it changes the client config, and repairs a
 * download that was cut short. A stand-in npx/npm acts like npm 11: it refuses to
 * start from a folder without a package.json.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import { downloadProxy, npxFolderName } from "../src/download.mjs";
import { runInit, PROXY_VERSION } from "../src/init.mjs";
import { ttyIo } from "../src/tty.mjs";

const SPEC = `@strixgov/mcp-proxy@${PROXY_VERSION}`;

/** A PATH whose npx and npm are ours, over a real folder tree. */
async function fakeNpm({ offline = false } = {}) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "guard-download-"));
  const cache = path.join(dir, "cache");
  const folder = path.join(cache, "_npx", npxFolderName(SPEC));
  const calls = path.join(dir, "calls.txt");
  await fs.writeFile(path.join(dir, "fake.mjs"), `
    import fs from "node:fs";
    const [folder, cache, calls, offline, program, ...args] = process.argv.slice(2);
    fs.appendFileSync(calls, [program, ...args].join(" ") + "\\n");
    if (program === "npm") { console.log(cache); process.exit(0); }
    if (fs.existsSync(folder) && !fs.existsSync(folder + "/package.json")) { console.error("npm error enoent Could not read package.json"); process.exit(254); }
    if (offline === "true") { console.error("npm error network ENOTFOUND"); process.exit(1); }
    fs.mkdirSync(folder, { recursive: true }); fs.writeFileSync(folder + "/package.json", "{}");
    console.log("strix-mcp-proxy");
  `);
  for (const program of ["npx", "npm"]) {
    const argv = [process.execPath, path.join(dir, "fake.mjs"), folder, cache, calls, String(offline), program].map((a) => `"${a}"`).join(" ");
    if (process.platform === "win32") await fs.writeFile(path.join(dir, `${program}.cmd`), `@${argv} %*\r\n`);
    else await fs.writeFile(path.join(dir, program), `#!/bin/sh\nexec ${argv} "$@"\n`, { mode: 0o755 });
  }
  const env = { ...process.env, PATH: `${dir}${path.delimiter}${process.env.PATH}` };
  return { folder, cache, env, calls: async () => (await fs.readFile(calls, "utf8")).trim().split("\n") };
}

test("the npx folder name is npm's own", () => {
  // Seen on a real Windows machine and with npm 11 on Linux.
  assert.equal(npxFolderName("@strixgov/mcp-proxy@0.3.6"), "523465dc8dfd60fd");
});

test("downloads once with the same command the client uses", async () => {
  const f = await fakeNpm();
  await downloadProxy(SPEC, { env: f.env, log: () => {} });
  assert.deepEqual(await f.calls(), [`npx -y ${SPEC} --version`]);
});

test("a download that was cut short is removed and done again; other folders stay", async () => {
  const f = await fakeNpm();
  const other = path.join(f.cache, "_npx", "0123456789abcdef");
  for (const d of [f.folder, other]) await fs.mkdir(path.join(d, "node_modules"), { recursive: true });
  const lines = [];
  await downloadProxy(SPEC, { env: f.env, log: (l) => lines.push(l) });
  await fs.access(path.join(f.folder, "package.json"));
  await fs.access(path.join(other, "node_modules"));
  assert.ok(lines.some((l) => l.includes(f.folder)), "says what it removed");
});

test("a complete folder is never removed, whatever the failure", async () => {
  const f = await fakeNpm({ offline: true });
  await fs.mkdir(f.folder, { recursive: true });
  await fs.writeFile(path.join(f.folder, "package.json"), "{}");
  await assert.rejects(downloadProxy(SPEC, { env: f.env, log: () => {} }), /ENOTFOUND/);
  await fs.access(path.join(f.folder, "package.json"));
});

async function client(servers) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "guard-download-init-"));
  const config = path.join(dir, "mcp.json");
  await fs.writeFile(config, JSON.stringify({ mcpServers: servers }));
  return { config, opts: { config, unsignedApprovals: true, env: { STRIX_GUARD_HOME: path.join(dir, "home") }, auditConfigs: [], cwd: dir, homeDir: dir, log: () => {} } };
}

test("init leaves the client config alone when the proxy cannot be downloaded", async () => {
  const c = await client({ mystery: { command: "node", args: ["./x.js"] } });
  const before = await fs.readFile(c.config, "utf8");
  await assert.rejects(runInit({ ...c.opts, downloadProxy: async () => { throw new Error("no network"); } }), /no network/);
  assert.equal(await fs.readFile(c.config, "utf8"), before);
});

test("init repairs a set-up client, and a dry run downloads nothing", async () => {
  const c = await client({ mystery: { command: "node", args: ["./x.js"] } });
  const asked = [];
  const opts = { ...c.opts, downloadProxy: async (spec) => { asked.push(spec); } };
  await runInit({ ...opts, dryRun: true });
  assert.deepEqual(asked, []);
  await runInit(opts);
  await runInit(opts); // everything already wrapped
  assert.deepEqual(asked, [SPEC, SPEC]);
});

/** What a person sees after typing `keys` at a prompt. */
async function typed(kind, keys) {
  const stdin = Object.assign(new EventEmitter(), { isTTY: true, isRaw: false, setRawMode() {}, resume() {}, pause() {}, setEncoding() {} });
  let written = "";
  const answer = ttyIo(stdin, { isTTY: true, write: (s) => { written += s; } })[kind]("? ");
  stdin.emit("data", keys);
  const screen = [];
  for (const ch of written) ch === "\b" ? screen.length-- : screen.push(ch);
  // A terminal's backspace only moves left, so "\b \b" is what clears a character.
  return { answer: await answer, written, screen: screen.join("") };
}

test("backspace at the yes prompt clears the character on screen", async () => {
  const r = await typed("confirm", "d=\u007f\u007fyes\r");
  assert.equal(r.answer, true);
  assert.equal(r.written, "? d=\b \b\b \byes\n");
  assert.equal(r.screen, "? yes\n");
});

test("backspace with nothing typed does not eat the prompt, and the passphrase stays silent", async () => {
  assert.equal((await typed("confirm", "\u007f\u007fno\r")).written, "? no\n");
  const s = await typed("secret", "ab\u007fc\u{1F511}\u007f\r");
  assert.deepEqual([s.answer, s.written], ["ac", "? \n"]);
});

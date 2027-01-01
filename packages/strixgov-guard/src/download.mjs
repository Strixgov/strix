/**
 * Download the pinned proxy during `init`, not on the client's first start.
 *
 * A wrapped entry starts the proxy with `npx`. If the client gives up during that
 * first download, npm 11 can be left with a folder that has no package.json, and
 * every later start then fails ("Connection closed" in the client) until the folder
 * is removed. So init runs the same `npx` command once, with `--version`, while a
 * person is there to see the result, and removes that one folder if it is broken.
 */
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

const TIMEOUT_MS = 5 * 60_000;

/** The folder name npm uses for one `npx <spec>` install. */
export function npxFolderName(spec) {
  return createHash("sha512").update(spec).digest("hex").slice(0, 16);
}

/** Run a command to its end. Resolves with the exit code (null if it could not run or ran out of time) and its output. */
function run(command, args, { env, timeoutMs }) {
  return new Promise((resolve) => {
    let output = "";
    // Not in the project folder: npx would then prefer a package installed there.
    const child = spawn(command, args, { env, cwd: os.homedir(), stdio: ["ignore", "pipe", "pipe"], timeout: timeoutMs, windowsHide: true });
    for (const s of [child.stdout, child.stderr]) s.setEncoding("utf8").on("data", (d) => { output += d; });
    child.on("error", (err) => resolve({ code: null, output: err.message }));
    child.on("close", (code) => resolve({ code, output }));
  });
}

/**
 * Remove npm's folder for exactly this proxy version, but only when it is the broken
 * kind: present, without a package.json. Returns its path if it was removed.
 */
async function removeBrokenFolder(call, spec) {
  const said = await call(["config", "get", "cache"], "npm");
  const cache = said.output.trim().split(/\r?\n/).pop();
  if (said.code !== 0 || !cache || !path.isAbsolute(cache)) return null;
  const folder = path.join(cache, "_npx", npxFolderName(spec));
  const has = (p) => fs.access(p).then(() => true, () => false);
  if (!(await has(folder)) || (await has(path.join(folder, "package.json")))) return null;
  await fs.rm(folder, { recursive: true, force: true, maxRetries: 3 });
  return folder;
}

/**
 * Make sure `npx` can start this proxy version. Throws, naming what npm said, if it cannot.
 *
 * @param {string} spec  exact package spec, e.g. "@strixgov/mcp-proxy@0.3.6"
 */
export async function downloadProxy(spec, { log = console.error, env = process.env, platform = process.platform, timeoutMs = TIMEOUT_MS } = {}) {
  // Set when Guard itself was started by `npx --package/--call`; the client will not have them.
  const { npm_config_package: _p, npm_config_call: _c, ...clean } = env;
  const call = (args, program = "npx") =>
    platform === "win32"
      ? run("cmd", ["/c", program, ...args], { env: clean, timeoutMs })
      : run(program, args, { env: clean, timeoutMs });
  const start = () => call(["-y", spec, "--version"]);

  log(`[strix-guard] getting ${spec} ready (the first time, this downloads it)`);
  let result = await start();
  if (result.code !== 0) {
    const removed = await removeBrokenFolder(call, spec).catch(() => null);
    if (removed) {
      log(`[strix-guard] an earlier download was cut short and could not start. Removed ${removed}; downloading again`);
      result = await start();
    }
  }
  if (result.code !== 0) {
    const said = result.output.trim().split(/\r?\n/).slice(0, 5).join("\n"); // npm gives the cause first
    throw new Error(
      `strix-guard init: ${spec} could not be downloaded or started, so your MCP client could not start it either. ` +
      `Your client config was not changed. Check your connection and run init again.${said ? `\n${said}` : ""}`,
    );
  }
}

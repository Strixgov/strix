/**
 * `strix-guard pending | approve | deny` — the human side of the loop.
 *
 * The decision channel is the tool-gateway file-approver contract:
 * a blocked call writes `<requestId>.request.json` into the guard's
 * approvals dir and polls for `<requestId>.response.json`. These
 * commands list the pending requests and write the response file —
 * `{ approved, approvedBy, reason }` — which the waiting proxy picks up
 * and (on approve) lets the original call proceed, minting its signed
 * receipt.
 *
 * A request that already timed out (proxy gave up and denied) is
 * cleaned up by the approver itself; responding to a vanished request
 * is a no-op error, never a retroactive approval.
 */
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { guardHome, guardPaths } from "./paths.mjs";
import { preview, visible } from "./display.mjs";

const REQUEST_FILE = /^([a-f0-9]{16,64})\.request\.json$/;
const GRACE_MS = 30_000;

/**
 * Remove requests nobody is waiting on. When Claude or the computer dies, the
 * proxy cannot delete its request file, and that file holds the call's contents.
 * Only a request past its own deadline is removed. Never throws.
 *
 * @returns {Promise<number>} how many were removed
 */
export async function removeExpiredRequests({ env = process.env, now = Date.now } = {}) {
  const dir = guardPaths(guardHome(env)).approvalsDir;
  let removed = 0;
  for (const name of await fs.readdir(dir).catch(() => [])) {
    const id = REQUEST_FILE.exec(name)?.[1];
    if (!id) continue;
    const file = path.join(dir, name);
    try {
      if (!(await fs.lstat(file)).isFile()) continue;
      const request = JSON.parse(await fs.readFile(file, "utf8"));
      const deadline = Date.parse(request?.requestedAt) + request?.timeoutMs;
      if (!(deadline + GRACE_MS <= now())) continue;
      await fs.unlink(file);
      removed += 1;
      await fs.unlink(path.join(dir, `${id}.response.json`)).catch(() => {});
    } catch {
      // Decided meanwhile, or unreadable: the proxy removes those.
    }
  }
  return removed;
}

/** List pending approval requests. Returns [{ requestId, requestedAt, capabilityId, action, argsPreview }]. */
export async function listPending(opts = {}) {
  const paths = guardPaths(guardHome(opts.env ?? process.env));
  await removeExpiredRequests({ env: opts.env });
  const entries = await fs.readdir(paths.approvalsDir).catch(() => []);
  const out = [];
  for (const name of entries) {
    if (!name.endsWith(".request.json")) continue;
    const requestId = name.slice(0, -".request.json".length);
    try {
      const req = JSON.parse(await fs.readFile(path.join(paths.approvalsDir, name), "utf8"));
      if (Date.parse(req.requestedAt) + req.timeoutMs <= Date.now()) continue; // timed out and refused
      let argsPreview = "";
      try {
        const s = JSON.stringify(req.invocation?.args);
        argsPreview = s === undefined ? "" : preview(s, 120);
      } catch {
        argsPreview = "<unserializable>";
      }
      out.push({
        requestId,
        ...(req.serverId ? { serverId: visible(req.serverId) } : {}),
        requestedAt: visible(req.requestedAt),
        capabilityId: visible(req.capability?.id ?? req.invocation?.capabilityId),
        risk: visible(req.capability?.risk),
        action: visible(req.invocation?.action),
        argsPreview,
      });
    } catch {
      out.push({ requestId, requestedAt: null, capabilityId: "<unreadable request file>" });
    }
  }
  out.sort((a, b) => String(a.requestedAt).localeCompare(String(b.requestedAt)));
  return out;
}

/** Write a response so the waiting proxy sees all of it or none of it. */
export async function writeResponse(responsePath, response) {
  const tmp = `${responsePath}.${randomBytes(6).toString("hex")}.tmp`;
  await fs.writeFile(tmp, JSON.stringify(response, null, 2), { mode: 0o600 });
  await fs.rename(tmp, responsePath);
}

/**
 * Write the response file for a pending request.
 *
 * @param {string} requestId
 * @param {{ approved: boolean, by?: string, reason?: string, env?: NodeJS.ProcessEnv, allowUnsignedApproval?: boolean }} opts
 */
export async function respond(requestId, opts) {
  if (!/^[a-f0-9]{16,64}$/i.test(requestId ?? "")) {
    throw new Error(`strix-guard: '${requestId}' does not look like a request id (hex)`);
  }
  // An unsigned approval is not an authenticated decision. Never emit one
  // without an explicit caller opt-in; denials remain possible without a key.
  if (opts.approved === true && opts.allowUnsignedApproval !== true) {
    throw new Error("strix-guard: unsigned approval refused by default; use a signed approver, or explicitly opt in to unsigned development approvals");
  }
  const paths = guardPaths(guardHome(opts.env ?? process.env));
  const requestPath = path.join(paths.approvalsDir, `${requestId}.request.json`);
  try {
    await fs.access(requestPath);
  } catch {
    throw new Error(
      `strix-guard: no pending request '${requestId}' (it may have timed out and been denied — run 'strix-guard pending')`,
    );
  }
  const approvedBy = opts.by ?? safeUsername();
  const response = {
    approved: opts.approved === true,
    approvedBy,
    reason: opts.reason ?? (opts.approved ? "USER_APPROVED" : "USER_DENIED"),
  };
  const responsePath = path.join(paths.approvalsDir, `${requestId}.response.json`);
  await writeResponse(responsePath, response);

  // Local-only activation state: record the first human approval moment.
  if (response.approved) {
    try {
      const state = JSON.parse(await fs.readFile(paths.statePath, "utf8").catch(() => "{}"));
      if (!state.firstApprovalAt) {
        state.firstApprovalAt = new Date().toISOString();
        await fs.writeFile(paths.statePath, JSON.stringify(state, null, 2) + "\n", { mode: 0o600 });
      }
    } catch {
      /* state is best-effort; the approval itself already succeeded */
    }
  }
  return { requestId, ...response, responsePath };
}

function safeUsername() {
  try {
    return os.userInfo().username || "strix-guard";
  } catch {
    return "strix-guard";
  }
}

/**
 * Call hooks: operator code that sees each call before it is sent and each
 * result before the client sees it, and can allow, deny or modify.
 *
 * This is where checks that depend on the arguments or the result live:
 * "refunds over 500 need a person", "no paths outside /srv/data", "run this
 * result through our injection classifier". Policy still decides on
 * capability and risk; a hook can only add refusals or rewrite content, it
 * cannot turn a policy DENY into an ALLOW (it runs after the pin check and
 * before governance, and governance still evaluates the call).
 *
 *   beforeCall(ctx) -> { action: "allow" }
 *                    | { action: "deny", reason?: string }
 *                    | { action: "modify", arguments: object }
 *   afterCall(ctx, result) -> { action: "allow" }
 *                           | { action: "deny", reason?: string }
 *                           | { action: "modify", result: object }
 *
 * A hook that throws, times out or returns something else is a hook failure.
 * failMode "closed" (default) refuses the call (before) or withholds the
 * result (after); "open" carries on and reports it. A before-hook denial or
 * failure produces a signed DENY receipt (HOOK_DENIED / HOOK_FAILED). A
 * modified argument set is what governance evaluates, signs and sends.
 *
 * After-hooks run after the upstream acted: denying a result withholds it
 * from the client, it does not undo anything.
 */

import path from "node:path";
import { pathToFileURL } from "node:url";

export const HOOK_DENIED = "HOOK_DENIED";
export const HOOK_FAILED = "HOOK_FAILED";
export const DEFAULT_HOOK_TIMEOUT_MS = 5000;
const FAIL_MODES = ["closed", "open"];

/**
 * @param {{ beforeCall?: Function, afterCall?: Function, failMode?: "closed"|"open",
 *           timeoutMs?: number }} [hooks]
 */
export function createCallHooks(hooks) {
  if (!hooks) return null;
  const failMode = hooks.failMode ?? "closed";
  if (!FAIL_MODES.includes(failMode)) throw new Error(`hooks.failMode must be "closed" or "open"; got '${failMode}'`);
  const timeoutMs = hooks.timeoutMs ?? DEFAULT_HOOK_TIMEOUT_MS;
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) throw new Error("hooks.timeoutMs must be a positive integer");
  for (const k of ["beforeCall", "afterCall"]) {
    if (hooks[k] !== undefined && typeof hooks[k] !== "function") throw new Error(`hooks.${k} must be a function`);
  }
  if (!hooks.beforeCall && !hooks.afterCall) return null;

  async function run(fn, args) {
    let timer;
    try {
      return await Promise.race([
        Promise.resolve().then(() => fn(...args)),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error(`hook timed out after ${timeoutMs} ms`)), timeoutMs);
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    failMode,
    /** @returns {Promise<{ outcome: "allow"|"deny"|"modify"|"failed", arguments?: object, reason?: string }>} */
    async before(ctx) {
      if (!hooks.beforeCall) return { outcome: "allow" };
      let verdict;
      try {
        verdict = await run(hooks.beforeCall, [structuredClone(ctx)]);
      } catch (err) {
        return { outcome: "failed", reason: String(err?.message ?? err) };
      }
      if (verdict?.action === "allow") return { outcome: "allow" };
      if (verdict?.action === "deny") return { outcome: "deny", reason: typeof verdict.reason === "string" ? verdict.reason : undefined };
      if (verdict?.action === "modify" && verdict.arguments && typeof verdict.arguments === "object" && !Array.isArray(verdict.arguments)) {
        return { outcome: "modify", arguments: verdict.arguments };
      }
      return { outcome: "failed", reason: "hook returned an unrecognised verdict" };
    },
    /** @returns {Promise<{ outcome: "allow"|"deny"|"modify"|"failed", result?: object, reason?: string }>} */
    async after(ctx, result) {
      if (!hooks.afterCall) return { outcome: "allow" };
      let verdict;
      try {
        verdict = await run(hooks.afterCall, [structuredClone(ctx), structuredClone(result)]);
      } catch (err) {
        return { outcome: "failed", reason: String(err?.message ?? err) };
      }
      if (verdict?.action === "allow") return { outcome: "allow" };
      if (verdict?.action === "deny") return { outcome: "deny", reason: typeof verdict.reason === "string" ? verdict.reason : undefined };
      if (verdict?.action === "modify" && verdict.result && typeof verdict.result === "object") {
        return { outcome: "modify", result: verdict.result };
      }
      return { outcome: "failed", reason: "hook returned an unrecognised verdict" };
    },
  };
}

/** The result a client receives when an after-hook withholds one. */
export function withheldResult(reason) {
  return {
    isError: true,
    content: [{
      type: "text",
      text: `Result withheld by the Strix proxy${reason ? `: ${reason}` : ""}. The upstream did run the tool.`,
    }],
  };
}

/** Load `{ beforeCall, afterCall }` from a module path given in config. */
export async function loadHooksModule(modulePath, baseDir = process.cwd()) {
  const abs = path.isAbsolute(modulePath) ? modulePath : path.resolve(baseDir, modulePath);
  const mod = await import(pathToFileURL(abs).href);
  const src = mod.default && typeof mod.default === "object" ? mod.default : mod;
  return { beforeCall: src.beforeCall, afterCall: src.afterCall };
}

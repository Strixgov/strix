/**
 * Withdraw a call that is waiting for a person when its client gives up
 * (timeout, cancel, disconnect) or the proxy stops.
 *
 * Without this, a person who approves late runs a call the agent was already
 * told had failed, and may have sent again.
 *
 * A call that already reached the upstream cannot be recalled; this covers
 * only the wait for approval.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import fs from "node:fs/promises";

export const CLIENT_CANCELLED = "CLIENT_CANCELLED";

export function createCancellation() {
  const current = new AsyncLocalStorage();
  const waiting = new Set();
  const cancelled = () => current.getStore()?.aborted === true;
  const denied = { approved: false, reason: CLIENT_CANCELLED };

  return {
    /** Run one client call with its cancellation signal in scope. */
    run: (signal, fn) => current.run(signal, fn),

    /** Wrap an approver: a cancelled call is denied whatever the answer was. */
    wrap: (prompt) => async (capability, invocation, callOpts) => {
      if (cancelled()) return denied;
      const answer = await prompt(capability, invocation, { ...callOpts, signal: current.getStore() });
      return cancelled() ? denied : answer;
    },

    /**
     * For the file approver. On cancel, remove the request so nobody is asked,
     * and answer it "no" so the approver stops waiting. `wx`: an answer that is
     * already there is left alone; wrap() refuses it anyway.
     */
    withdrawOnCancel(requestPath) {
      const signal = current.getStore();
      if (!signal) return;
      const withdraw = async () => {
        await fs.unlink(requestPath).catch(() => {});
        await fs.writeFile(
          requestPath.replace(/\.request\.json$/, ".response.json"),
          JSON.stringify({ approved: false, reason: CLIENT_CANCELLED }),
          { mode: 0o600, flag: "wx" },
        ).catch(() => {});
      };
      if (signal.aborted) void withdraw();
      else signal.addEventListener("abort", () => void withdraw(), { once: true });
    },

    /** Remember a call until it settles, so stop() can record its refusal. */
    track(promise) {
      const p = promise.then(() => {}, () => {}).finally(() => waiting.delete(p));
      waiting.add(p);
      return promise;
    },

    /** Wait for the tracked calls, but never hold up shutdown for long. */
    async settled(ms = 2000) {
      let timer;
      await Promise.race([
        Promise.all([...waiting]),
        new Promise((r) => { timer = setTimeout(r, ms); }),
      ]);
      clearTimeout(timer);
    },
  };
}

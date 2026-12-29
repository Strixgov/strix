/**
 * `strix-guard page`: approve or deny waiting calls in a browser on this computer.
 *
 * The page has no authority of its own. Approving needs the approver
 * passphrase every time, exactly as in the terminal, and the key is dropped
 * after each signature. So a process that can reach the page still cannot
 * approve its own request.
 *
 * What keeps the requests (which hold call arguments) private to the person who
 * started it: loopback only, a Host allow-list (DNS rebinding), and a random
 * code that travels in the URL fragment and then in a header, never in a
 * request line. There are no CORS headers, so no other site can read or post.
 */
import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { readApproverPublic, sha256Hex, writeSignedApproval } from "./approver.mjs";
import { removeExpiredRequests, respond } from "./approvals.mjs";
import { guardHome, guardPaths } from "./paths.mjs";

const REQUEST_ID = /^[a-f0-9]{16,64}$/;
const MAX_BODY = 4096;
/** Larger requests cannot be read in full on a page, so they cannot be approved there. */
const MAX_REQUEST = 256 * 1024;

class Refused extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

/** Waiting requests: exact text, its hash, and when the gateway stops waiting. Oldest first. */
async function readWaiting(dir, now) {
  const names = await fs.readdir(dir).catch((err) => { if (err.code === "ENOENT") return []; throw err; });
  const answered = new Set(names.filter((n) => n.endsWith(".response.json")).map((n) => n.slice(0, -".response.json".length)));
  const out = [];
  for (const name of names) {
    const requestId = name.slice(0, -".request.json".length);
    if (!name.endsWith(".request.json") || !REQUEST_ID.test(requestId) || answered.has(requestId)) continue;
    let text;
    try { text = await fs.readFile(path.join(dir, name), "utf8"); } catch { continue; } // decided meanwhile
    let request;
    try { request = JSON.parse(text); } catch { continue; } // still being written
    const deadline = Date.parse(request?.requestedAt) + request?.timeoutMs;
    if (!(deadline > now)) continue; // the gateway has stopped waiting
    out.push(text.length > MAX_REQUEST
      ? { requestId, sha256: sha256Hex(text), deadline, tooLarge: true }
      : { requestId, sha256: sha256Hex(text), deadline, text });
  }
  return out.sort((a, b) => a.deadline - b.deadline);
}

async function readJson(req) {
  if (!/^application\/json\b/.test(req.headers["content-type"] ?? "")) throw new Refused(415, "Expected JSON.");
  let size = 0;
  const chunks = [];
  for await (const c of req) {
    size += c.length;
    if (size > MAX_BODY) throw new Refused(413, "Too large.");
    chunks.push(c);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString("utf8")) ?? {}; } catch { throw new Refused(400, "Not valid JSON."); }
}

/**
 * @param {{ port?: number, env?: NodeJS.ProcessEnv, now?: () => number }} [opts]
 * @returns {Promise<{ url: string, close: () => Promise<void> }>}
 */
export async function startApprovalPage({ port = 0, env = process.env, now = Date.now } = {}) {
  const pub = await readApproverPublic(env);
  if (!pub) throw new Error("strix-guard: the approval page needs an approver key (run: strix-guard approver init, then strix-guard init)");
  const dir = guardPaths(guardHome(env)).approvalsDir;
  const html = await fs.readFile(new URL("./page.html", import.meta.url), "utf8");
  await removeExpiredRequests({ env, now });
  const code = crypto.randomBytes(32).toString("base64url");
  const codeHash = crypto.createHash("sha256").update(code).digest();
  let origins = [];
  let signing = Promise.resolve(); // one passphrase attempt at a time

  async function decide(body) {
    const { requestId, sha256, approved, passphrase } = body;
    if (typeof requestId !== "string" || !REQUEST_ID.test(requestId) || typeof approved !== "boolean") throw new Refused(400, "Bad request.");
    const item = (await readWaiting(dir, now())).find((r) => r.requestId === requestId);
    if (!item) throw new Refused(410, "This call is no longer waiting. It was already answered, or it timed out and was refused.");
    if (!approved) {
      await respond(requestId, { approved: false, by: pub.label, env });
      return;
    }
    // Sign only what this page displayed.
    if (item.tooLarge) throw new Refused(413, "This call is too large to show in full, so it cannot be approved here.");
    if (sha256 !== item.sha256) throw new Refused(409, "This call changed after it was shown. Nothing was approved.");
    if (typeof passphrase !== "string" || !passphrase) throw new Refused(400, "Enter your passphrase.");
    try {
      await writeSignedApproval({ requestId, text: item.text, pub, passphrase, env, now: () => new Date(now()) });
    } catch (err) {
      if (!/wrong passphrase/.test(err.message)) throw err;
      await new Promise((r) => setTimeout(r, 500));
      throw new Refused(403, "Wrong passphrase. Nothing was approved.");
    }
  }

  async function handle(req, res) {
    if (!origins.some((o) => o === `http://${req.headers.host}`)) throw new Refused(421, "Open this page at the address strix-guard printed.");
    const json = (body) => { res.setHeader("Content-Type", "application/json"); res.end(JSON.stringify(body)); };
    if (req.method === "GET" && req.url === "/") {
      const nonce = crypto.randomBytes(16).toString("base64");
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.setHeader("Content-Security-Policy", `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`);
      res.end(html.replaceAll("__NONCE__", nonce));
      return;
    }
    const given = crypto.createHash("sha256").update(String(req.headers["x-strix-page-code"] ?? "")).digest();
    if (!crypto.timingSafeEqual(given, codeHash)) throw new Refused(401, "This link has expired. Use the newest one strix-guard printed.");
    if (req.method === "GET" && req.url === "/waiting") {
      await removeExpiredRequests({ env, now });
      return json({ approver: { label: pub.label, kid: pub.kid }, now: now(), waiting: await readWaiting(dir, now()) });
    }
    if (req.method === "POST" && req.url === "/decide") {
      if (!origins.includes(req.headers.origin)) throw new Refused(403, "Not allowed from another site.");
      const body = await readJson(req);
      const turn = signing.then(() => decide(body));
      signing = turn.catch(() => {});
      await turn;
      return json({ ok: true });
    }
    throw new Refused(404, "Not found.");
  }

  const server = http.createServer((req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer");
    handle(req, res).catch((err) => {
      if (res.headersSent) return res.destroy();
      res.statusCode = err instanceof Refused ? err.status : 500;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ error: err instanceof Refused ? err.message : "Something went wrong. Nothing was approved. Try the terminal: strix-guard pending" }));
    });
  });
  await new Promise((resolve, reject) => { server.once("error", reject); server.listen(port, "127.0.0.1", resolve); });
  const bound = server.address().port;
  origins = [`http://127.0.0.1:${bound}`, `http://localhost:${bound}`];
  return {
    url: `${origins[0]}/#${code}`,
    close: () => new Promise((r) => { server.close(r); server.closeAllConnections(); }),
  };
}

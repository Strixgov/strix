// Shared helpers for the controlled-launcher reference. Reference code: small, dependency-light, reviewable.
import net from "node:net";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { canonicalizeJSON } from "@strixgov/mcp-token-validator";

export { canonicalizeJSON };
export const sha256hex = (s) => crypto.createHash("sha256").update(s, "utf8").digest("hex");
// payloadHash per mcp-mode-3-enforcement-v1 §4: "sha256:" + SHA-256(SCJ v1(args))
export const payloadHash = (args) => "sha256:" + sha256hex(canonicalizeJSON(args ?? {}));

/** One-request-per-connection JSON-line RPC over a unix socket. */
export function serve(sockPath, handler, mode = 0o660) {
  try { fs.unlinkSync(sockPath); } catch {}
  const srv = net.createServer((c) => {
    let buf = "";
    c.on("error", () => {});
    c.on("data", async (d) => {
      buf += d;
      if (!buf.includes("\n")) return;
      let out;
      try { out = await handler(JSON.parse(buf.split("\n")[0])); }
      catch (e) { out = { ok: false, error: "HANDLER_ERROR", detail: String(e?.message ?? e) }; }
      c.end(JSON.stringify(out) + "\n");
    });
  });
  srv.listen(sockPath, () => { try { fs.chmodSync(sockPath, mode); } catch {} });
  return srv;
}

export function call(sockPath, msg, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const c = net.connect(sockPath);
    let buf = "";
    const t = setTimeout(() => { c.destroy(); reject(new Error("TIMEOUT")); }, timeoutMs);
    c.on("error", (e) => { clearTimeout(t); reject(e); });
    c.on("connect", () => c.write(JSON.stringify(msg) + "\n"));
    c.on("data", (d) => { buf += d; });
    c.on("end", () => { clearTimeout(t); try { resolve(JSON.parse(buf.trim())); } catch { reject(new Error("BAD_REPLY")); } });
  });
}

/** Append a JSON line and fsync before returning (write-ahead accounting). */
export function appendDurable(file, obj) {
  const fd = fs.openSync(file, "a", 0o644);
  try { fs.writeSync(fd, JSON.stringify(obj) + "\n"); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

/** Atomic single-use marker: O_EXCL create + fsync file and directory. true = first use; false = already used. */
export function burnOnce(dir, name) {
  if (!/^[A-Za-z0-9._-]{8,128}$/.test(name)) throw new Error("bad marker name");
  let fd;
  try { fd = fs.openSync(path.join(dir, name), "wx", 0o644); }
  catch (e) { if (e.code === "EEXIST") return false; throw e; }
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  const dfd = fs.openSync(dir, "r"); try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); }
  return true;
}

export const signCanonical = (obj, privateKey) => crypto.sign(null, Buffer.from(canonicalizeJSON(obj), "utf8"), privateKey).toString("base64url");
export const jwkPublic = (publicKeyObj, kid) => ({ kid, ...publicKeyObj.export({ format: "jwk" }) });
export const pubFromX = (x) => crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x }, format: "jwk" });

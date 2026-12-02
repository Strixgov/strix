#!/usr/bin/env node
/**
 * DEVELOPMENT signing provider for Strix authority grants (Phase 4B-2).
 *
 * A separate process, run as its own OS user, that holds the authority private
 * key(s) in a 0700 keystore and exposes exactly two operations on a unix
 * socket:  public-keys  and  sign.  There is NO export, NO get-private-key, NO
 * generate-over-socket operation: key lifecycle (init / rotate / revoke) is an
 * operator CLI acting on the keystore directly, not something the kernel can
 * ask for.
 *
 * It is NOT a generic Ed25519 oracle. `sign` refuses unless the message is the
 * canonical JSON of a Strix authority artifact whose schemaVersion is on the
 * allow-list, whose issuer is this provider's configured issuer, and whose
 * signingKeyId equals the key being asked for. It refuses revoked keys and keys
 * outside their validity window.
 *
 * DEV ONLY: file-held keys, no HSM/KMS, no audit-grade logging. See the 4B-2
 * evidence note for the exact limitations.
 *
 *   signing-provider.mjs init    --dir D --issuer URL --kid K [--days N]
 *   signing-provider.mjs rotate  --dir D --kid K2 [--days N]   (old key -> retired)
 *   signing-provider.mjs revoke  --dir D --kid K
 *   signing-provider.mjs serve   --dir D --socket S [--group G] [--delay-ms N]
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

const ALLOWED_SCHEMAS = new Set([
  'strix-execution-authority-v1',
  'strix-rcm-authority-grant-v1',
  'strix-rcm-authority-grant-v2',
  'strix-authority-revocation-v1',
  'strix-authority-revocation-v2',
]);
const MAX_REQUEST_BYTES = 64 * 1024;

const args = (() => { const o = {}; const a = process.argv.slice(3); for (let i = 0; i < a.length; i += 2) o[a[i].replace(/^--/, '')] = a[i + 1]; return o; })();
const cmd = process.argv[2];

function keystore(dir) { return path.join(dir, 'keys'); }
function readKeys(dir) {
  const d = keystore(dir);
  if (!fs.existsSync(d)) return [];
  return fs.readdirSync(d).filter((f) => f.endsWith('.json')).map((f) => JSON.parse(fs.readFileSync(path.join(d, f), 'utf8')));
}
function writeKey(dir, rec) {
  fs.mkdirSync(keystore(dir), { recursive: true, mode: 0o700 });
  const f = path.join(keystore(dir), `${rec.kid}.json`);
  const tmp = `${f}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(rec), { mode: 0o600 });
  fs.renameSync(tmp, f);
}
function meta(dir) { return JSON.parse(fs.readFileSync(path.join(dir, 'meta.json'), 'utf8')); }
function publicX(rec) {
  const pub = crypto.createPublicKey(crypto.createPrivateKey({ key: Buffer.from(rec.pkcs8, 'base64'), format: 'der', type: 'pkcs8' }));
  return pub.export({ format: 'jwk' }).x;
}
function newKey(kid, days) {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const now = new Date();
  return {
    kid, status: 'active',
    pkcs8: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
    notBefore: new Date(now.getTime() - 60_000).toISOString(),
    notAfter: new Date(now.getTime() + Number(days ?? 30) * 86400_000).toISOString(),
  };
}

if (cmd === 'init') {
  fs.mkdirSync(args.dir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(args.dir, 'meta.json'), JSON.stringify({ issuer: args.issuer }), { mode: 0o600 });
  const rec = newKey(args.kid, args.days);
  writeKey(args.dir, rec);
  console.log(JSON.stringify({ kid: rec.kid, x: publicX(rec), notBefore: rec.notBefore, notAfter: rec.notAfter }));
} else if (cmd === 'rotate') {
  for (const k of readKeys(args.dir)) if (k.status === 'active') writeKey(args.dir, { ...k, status: 'retired' });
  const rec = newKey(args.kid, args.days);
  writeKey(args.dir, rec);
  console.log(JSON.stringify({ kid: rec.kid, x: publicX(rec), notBefore: rec.notBefore, notAfter: rec.notAfter }));
} else if (cmd === 'revoke') {
  const k = readKeys(args.dir).find((x) => x.kid === args.kid);
  if (!k) { console.error('unknown kid'); process.exit(1); }
  writeKey(args.dir, { ...k, status: 'revoked', revokedAt: new Date().toISOString() });
  console.log(JSON.stringify({ kid: k.kid, status: 'revoked' }));
} else if (cmd === 'serve') {
  const delay = Number(args['delay-ms'] ?? 0);
  try { fs.unlinkSync(args.socket); } catch { /* none */ }
  const server = net.createServer((sock) => {
    let buf = '';
    sock.setTimeout(5000, () => sock.destroy());
    sock.on('error', () => sock.destroy());
    sock.on('data', (d) => {
      buf += d.toString('utf8');
      if (buf.length > MAX_REQUEST_BYTES) { reply(sock, { ok: false, error: 'request too large' }); return; }
      const nl = buf.indexOf('\n');
      if (nl === -1) return;
      let req;
      try { req = JSON.parse(buf.slice(0, nl)); } catch { reply(sock, { ok: false, error: 'malformed request' }); return; }
      setTimeout(() => reply(sock, handle(req)), delay);
    });
  });
  server.listen(args.socket, () => {
    fs.chmodSync(args.socket, 0o660);
    if (args.group) { try { fs.chownSync(args.socket, process.getuid(), Number(args.group)); } catch { /* best effort */ } }
    console.log(JSON.stringify({ listening: args.socket }));
  });
  function handle(req) {
    if (!req || typeof req !== 'object') return { ok: false, error: 'malformed request' };
    const keys = readKeys(args.dir);
    if (req.op === 'public-keys') {
      return { ok: true, issuer: meta(args.dir).issuer, keys: keys.map((k) => ({ kid: k.kid, x: publicX(k), status: k.status, notBefore: k.notBefore, notAfter: k.notAfter })) };
    }
    if (req.op !== 'sign') return { ok: false, error: 'unknown operation' };
    const rec = keys.find((k) => k.kid === req.kid);
    if (!rec) return { ok: false, error: 'unknown key' };
    if (rec.status === 'revoked') return { ok: false, error: 'key revoked' };
    if (rec.status !== 'active') return { ok: false, error: 'key not active (retired keys never sign new artifacts)' };
    const now = Date.now();
    if (now < Date.parse(rec.notBefore) || now >= Date.parse(rec.notAfter)) return { ok: false, error: 'key outside validity window' };
    if (typeof req.message !== 'string') return { ok: false, error: 'no message' };
    const bytes = Buffer.from(req.message, 'base64');
    let doc;
    try { doc = JSON.parse(bytes.toString('utf8')); } catch { return { ok: false, error: 'message is not an authority artifact' }; }
    if (!doc || typeof doc !== 'object' || !ALLOWED_SCHEMAS.has(doc.schemaVersion)) return { ok: false, error: 'schemaVersion not permitted' };
    if (doc.issuer !== meta(args.dir).issuer) return { ok: false, error: 'issuer not permitted' };
    if (doc.signingKeyId !== rec.kid) return { ok: false, error: 'signingKeyId does not match requested key' };
    const key = crypto.createPrivateKey({ key: Buffer.from(rec.pkcs8, 'base64'), format: 'der', type: 'pkcs8' });
    return { ok: true, kid: rec.kid, signature: crypto.sign(null, bytes, key).toString('base64url') };
  }
  function reply(sock, obj) { sock.end(JSON.stringify(obj) + '\n'); }
} else {
  console.error('usage: signing-provider.mjs init|rotate|revoke|serve ...');
  process.exit(2);
}

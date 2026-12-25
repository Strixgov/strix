/**
 * The small part of node:crypto and Buffer the trace verifier uses, for a browser.
 * Hashes and Ed25519 come from @noble; nothing cryptographic is written here.
 * tests/traces/trace-viewer.test.ts holds this equal to Node on the same inputs.
 */
import * as ed from '@noble/ed25519';
import { sha256, sha512 } from '@noble/hashes/sha2.js';

ed.etc.sha512Sync = (...m) => sha512(ed.etc.concatBytes(...m));

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const HEX = '0123456789abcdef';

export class Buffer extends Uint8Array {
  static from(x, enc = 'utf8') {
    if (typeof x !== 'string') return new Buffer(x);
    if (enc === 'utf8' || enc === 'utf-8') return new Buffer(new TextEncoder().encode(x));
    const out = [];
    if (enc === 'hex') {
      // Like Node: stop at the first pair that is not hex.
      for (let i = 0; i + 1 < x.length; i += 2) {
        const hi = HEX.indexOf(x[i].toLowerCase());
        const lo = HEX.indexOf(x[i + 1].toLowerCase());
        if (hi < 0 || lo < 0) break;
        out.push(hi * 16 + lo);
      }
    } else if (enc === 'base64' || enc === 'base64url') {
      // Like Node: both alphabets, other characters skipped, stop at padding.
      let bits = 0;
      let n = 0;
      for (const c of x) {
        if (c === '=') break;
        const v = B64.indexOf(c === '-' ? '+' : c === '_' ? '/' : c);
        if (v < 0) continue;
        bits = ((bits << 6) | v) & 0xffffff;
        n += 6;
        if (n >= 8) out.push((bits >> (n -= 8)) & 255);
      }
    } else throw new Error(`unsupported encoding ${enc}`);
    return new Buffer(out);
  }
  static concat(list) {
    const out = new Buffer(list.reduce((n, b) => n + b.length, 0));
    let at = 0;
    for (const b of list) out.set(b, at), (at += b.length);
    return out;
  }
  toString(enc = 'utf8') {
    if (enc === 'hex') return Array.from(this, (b) => HEX[b >> 4] + HEX[b & 15]).join('');
    if (enc === 'utf8' || enc === 'utf-8') return new TextDecoder('utf-8', { ignoreBOM: true }).decode(this);
    throw new Error(`unsupported encoding ${enc}`);
  }
}

export function createHash(name) {
  if (name !== 'sha256') throw new Error(`unsupported hash ${name}`);
  const h = sha256.create();
  return {
    update(x, enc) {
      h.update(typeof x === 'string' ? Buffer.from(x, enc) : x);
      return this;
    },
    digest(enc) {
      const d = Buffer.from(h.digest());
      return enc ? d.toString(enc) : d;
    },
  };
}

const SPKI = '302a300506032b6570032100';
export function createPublicKey(o) {
  let raw;
  if (o?.format === 'jwk') {
    if (o.key?.kty !== 'OKP' || o.key?.crv !== 'Ed25519' || typeof o.key.x !== 'string') throw new Error('not an Ed25519 public key');
    raw = Buffer.from(o.key.x, 'base64url');
  } else if (o?.format === 'der' && o.type === 'spki') {
    const der = Buffer.from(o.key);
    if (der.subarray(0, 12).toString('hex') !== SPKI) throw new Error('not an Ed25519 public key');
    raw = der.slice(12);
  } else throw new Error('unsupported key format');
  if (raw.length !== 32) throw new Error('not an Ed25519 public key');
  return { asymmetricKeyType: 'ed25519', raw: Uint8Array.from(raw) };
}

export function verify(alg, data, key, sig) {
  if (alg !== null) throw new Error('unsupported algorithm');
  if (sig.length !== 64) return false;
  try {
    // zip215:false is the strict RFC 8032 check, which is what Node uses.
    return ed.verify(Uint8Array.from(sig), Uint8Array.from(data), key.raw, { zip215: false });
  } catch {
    return false;
  }
}

const no = (n) => () => {
  throw new Error(`${n} is not available in the offline page`);
};
export const createHmac = no('createHmac');
export const timingSafeEqual = no('timingSafeEqual');
/** Used only by verifier paths a trace never takes; it throws rather than guess. */
export const isDeepStrictEqual = no('isDeepStrictEqual');
export default { createHash, createPublicKey, verify, createHmac, timingSafeEqual };

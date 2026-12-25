/**
 * DSSE v1.0.2 envelopes around in-toto Statement v1. Pure, node:crypto only.
 * https://github.com/secure-systems-lab/dsse · https://github.com/in-toto/attestation
 */
import { createHash, sign as edSign, verify as edVerify } from 'node:crypto';

export const IN_TOTO_PAYLOAD_TYPE = 'application/vnd.in-toto+json';
export const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';

/** "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body, lengths in bytes. */
export function pae(type, body) {
  const b = Buffer.from(body);
  return Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(type)} ${type} ${b.length} `), b]);
}

/** The key's own fingerprint. A keyid is only a hint for finding a key; it is never trusted. */
export const keyFingerprint = (publicKey) => 'sha256:' + createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex');

export function signEnvelope(statement, privateKey, keyid) {
  const body = Buffer.from(JSON.stringify(statement));
  return {
    payload: body.toString('base64'),
    payloadType: IN_TOTO_PAYLOAD_TYPE,
    signatures: privateKey ? [{ keyid, sig: edSign(null, pae(IN_TOTO_PAYLOAD_TYPE, body), privateKey).toString('base64') }] : [],
  };
}

const B64 = /^[A-Za-z0-9+/_-]+={0,2}$/;
const decode = (s) => {
  if (typeof s !== 'string' || !B64.test(s)) throw new Error('not base64');
  return Buffer.from(s, 'base64'); // accepts both alphabets
};

/**
 * @returns {{ signature: 'VERIFIED'|'INVALID'|'UNVERIFIABLE'|'UNSIGNED', statement: object }}
 * The statement is parsed from the same bytes the signature covered.
 * With no public key a signature is UNVERIFIABLE: cannot check is not failed.
 */
export function openEnvelope(env, publicKey) {
  if (env?.payloadType !== IN_TOTO_PAYLOAD_TYPE) throw new Error('payloadType is not an in-toto statement');
  const body = decode(env.payload);
  const sigs = Array.isArray(env.signatures) ? env.signatures : [];
  let signature = 'UNSIGNED';
  if (sigs.length) {
    signature = 'UNVERIFIABLE';
    if (publicKey) {
      const ok = sigs.some((s) => {
        try {
          return edVerify(null, pae(env.payloadType, body), publicKey, decode(s?.sig));
        } catch {
          return false;
        }
      });
      signature = ok ? 'VERIFIED' : 'INVALID';
    }
  }
  const statement = JSON.parse(body.toString('utf8'));
  if (statement?._type !== STATEMENT_TYPE || !Array.isArray(statement.subject)) throw new Error('not an in-toto Statement v1');
  return { signature, statement };
}

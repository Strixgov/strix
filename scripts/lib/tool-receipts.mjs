/**
 * Guard / MCP Proxy receipt stores for verify-trace (contract §18).
 *
 * Runs the package verifier over a store the published gateway wrote, then maps its
 * statuses with its own rules. Shares no code with the product view
 * (apps/strix-console/src/lib/traces/tool-receipts.ts); tests hold the two equal.
 */
import { createPublicKey } from 'node:crypto';
import { resolveJwksByKid, verifyReceipt, verifyToolGatewayProof } from '../../packages/strixgov-verifier/src/index.mjs';
import { verifyExecutionOutcomeRecord } from '../../packages/strixgov-verifier/src/execution-outcome.mjs';

const str = (x) => (typeof x === 'string' ? x : '');
const rows = (x) => (Array.isArray(x) ? x.map((r) => (r && typeof r === 'object' && !Array.isArray(r) ? r : {})) : []);

/** Two machines can use the same key name for different keys. This many, and no more, are tried. */
const KEYS_PER_NAME = 64;
const RECEIPTS_TRIED = 3;

/**
 * For each key name, keep the one key that verifies one of its first receipts here;
 * with none, keep the first and let it fail. The limits keep a small pack from asking
 * for keys times receipts signature checks.
 */
async function keysFor(receipts, jwks) {
  const keys = [];
  const settled = new Set();
  const under = new Map();
  for (const r of receipts) {
    // The package verifier ignores case in a key name, so this does too.
    const kid = str(r.signingKeyId).toLowerCase();
    if (!under.has(kid)) under.set(kid, []);
    if (under.get(kid).length < RECEIPTS_TRIED) under.get(kid).push(r);
  }
  under.delete('');
  for (const [kid, first] of under) {
    const all = resolveJwksByKid(kid, jwks) ?? [];
    for (const k of all) settled.add(k);
    const usable = all.slice(0, KEYS_PER_NAME).filter((jwk) => {
      try {
        return jwk.crv === 'Ed25519' && !!createPublicKey({ key: { kty: jwk.kty, crv: jwk.crv, x: jwk.x }, format: 'jwk' });
      } catch {
        return false;
      }
    });
    let pick = usable[0];
    if (usable.length > 1)
      search: for (const r of first)
        for (const jwk of usable)
          if ((await verifyReceipt(r, { jwks: { keys: [jwk] } })).verificationStatus === 'VERIFIED') {
            pick = jwk;
            break search;
          }
    if (pick) keys.push(pick);
  }
  // Keys that signed no receipt here still matter: a rotation record can name one.
  // One under a name already settled does not: it would let another key answer to that name.
  return { keys: [...keys, ...(jwks?.keys ?? []).filter((k) => !settled.has(k))] };
}

export async function checkToolStore(store, jwks) {
  const receipts = rows(store?.receipts);
  const outcomes = rows(store?.outcomes);
  const snapshots = rows(store?.snapshots);
  const opts = { jwks: await keysFor(receipts, jwks ?? { keys: [] }) };
  const proof = await verifyToolGatewayProof({ receipts, snapshots }, opts);

  const wrong = new Set();
  const unknown = new Set();
  const missingKey = (e) => /key not found|not resolvable|no public key source/.test(e ?? '');
  if (!receipts.length) unknown.add('STORE_EMPTY');
  const verdicts = proof.receipts.receipts.map((r) => {
    if (r.verificationStatus === 'VERIFIED') return 'VERIFIED';
    if (r.verificationStatus === 'TAMPERED') {
      wrong.add('RECEIPT_SIGNATURE_INVALID');
      return 'INVALID';
    }
    unknown.add(r.verificationStatus === 'UNSIGNED' ? 'RECEIPT_UNSIGNED' : missingKey(r.error) ? 'KEY_NOT_FOUND' : 'RECEIPT_UNREADABLE');
    return 'UNVERIFIABLE';
  });
  if (!proof.chainValid) wrong.add('CHAIN_BROKEN');

  const index = new Map(receipts.map((r) => [str(r.receiptId), r]));
  const goodRotations = snapshots.filter((_, i) => proof.snapshots[i].verificationStatus === 'VERIFIED');
  /** The receipt's own key, or one its owner handed over to with a rotation record. */
  const mayAnswerFor = (kid, by) => {
    const reached = new Set([kid]);
    for (let grew = true; grew; ) {
      grew = false;
      for (const s of goodRotations) if (reached.has(s.previousKid) && !reached.has(s.newKid)) grew = !!reached.add(s.newKid);
    }
    return reached.has(by);
  };
  const seen = new Map();
  for (const o of outcomes) {
    const id = str(o.authorizationReceiptId);
    const receipt = index.get(id);
    const { verificationStatus: s } = verifyExecutionOutcomeRecord(o, { ...opts, ...(receipt ? { authorizationReceipt: receipt } : {}) });
    if (s === 'VERIFIED') {
      if (!receipt) wrong.add('OUTCOME_WITHOUT_RECEIPT');
      else if (!mayAnswerFor(receipt.signingKeyId, o.signingKeyId)) wrong.add('OUTCOME_SIGNED_BY_ANOTHER_KEY');
    } else if (s === 'KEY_NOT_FOUND') unknown.add('KEY_NOT_FOUND');
    else if (s === 'UNSIGNED') unknown.add('OUTCOME_UNSIGNED');
    else if (s === 'ERROR') unknown.add('OUTCOME_UNREADABLE');
    else wrong.add('OUTCOME_INVALID');
    if (seen.has(id)) wrong.add('OUTCOME_REPEATED');
    seen.set(id, seen.has(id) || s !== 'VERIFIED' || (receipt && !mayAnswerFor(receipt.signingKeyId, o.signingKeyId)) ? null : o);
  }
  proof.snapshots.forEach((s) => {
    if (s.verificationStatus === 'VERIFIED') {
      if (!s.lastReferenceValid) wrong.add('KEY_ROTATION_INVALID');
    } else if (s.verificationStatus === 'ERROR') unknown.add(missingKey(s.error) ? 'KEY_NOT_FOUND' : 'KEY_ROTATION_UNREADABLE');
    else wrong.add('KEY_ROTATION_INVALID');
  });
  let keyChangeExplained = true;
  // A damaged line names no key, so it says nothing about a key change.
  const named = receipts.filter((r) => str(r.signingKeyId));
  for (let i = 1; i < named.length; i++) {
    const [p, r] = [named[i - 1], named[i]];
    if (p.signingKeyId !== r.signingKeyId && !goodRotations.some((s) => s.previousKid === p.signingKeyId && s.newKid === r.signingKeyId && s.lastReceiptId === p.receiptId)) keyChangeExplained = false;
  }
  if (!keyChangeExplained) unknown.add('KEY_CHANGE_NOT_EXPLAINED');

  const counts = { calls: receipts.length, allowed: 0, refused: 0, unreadable: 0, succeeded: 0, failed: 0, unknown: 0, notRecorded: 0 };
  const TALLY = { SUCCEEDED: 'succeeded', FAILED: 'failed', UNKNOWN: 'unknown', NOT_RECORDED: 'notRecorded' };
  const WHAT = { ALLOW: ['allowed', 'NOT_RECORDED'], DENY: ['refused', 'NOT_RUN'] };
  const calls = receipts.map((r, i) => {
    const [tally, silent] = Object.hasOwn(WHAT, str(r.decision)) ? WHAT[r.decision] : ['unreadable', 'NOT_KNOWN'];
    const id = str(r.receiptId);
    const o = seen.get(id);
    const outcome = o ? o.executionStatus : seen.has(id) ? 'NOT_USABLE' : silent;
    counts[tally]++;
    if (TALLY[outcome]) counts[TALLY[outcome]]++;
    return { receiptId: id, at: str(r.timestamp), capability: str(r.capabilityId), action: str(r.action), decision: str(r.decision), risk: str(r.risk), outcome, errorCode: o?.errorCode ? str(o.errorCode) : null, verdict: verdicts[i] };
  });
  const common = (k) => {
    const v = new Set(receipts.map((r) => (r.schemaVersion === '2' ? r[k] : undefined)));
    return v.size === 1 && typeof [...v][0] === 'string' ? [...v][0] : null;
  };
  return {
    tenant: common('tenantId'),
    env: common('environment'),
    store: {
      memberId: str(receipts.at(-1)?.receiptId) || 'empty-store',
      server: str(store?.server),
      verdict: wrong.size ? 'INVALID' : unknown.size ? 'UNVERIFIABLE' : 'VERIFIED',
      reasons: [...wrong, ...unknown].sort(),
      keyIds: [...new Set(named.map((r) => r.signingKeyId))].sort(),
      keyChangeExplained,
      calls,
      counts,
    },
  };
}

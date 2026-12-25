/**
 * One signed execution record in the evidence form Strix Traces reads today (the
 * Academy form, contract §10). Used by outside issuers through
 * scripts/external-authorization.mjs and by the synthetic demonstration data.
 */
import { createHash, sign as edSign } from 'node:crypto';
import { buildCanonicalPayload } from '../../packages/strixgov-verifier/src/index.mjs';

const sha = (s) => createHash('sha256').update(s).digest('hex');

/** Returns the record as a proof response, and the chain hash the next record follows. */
export function signExecutionRecord({ id, prevChainHash, privateKey, kid, createdAt, action = 'execute', tenantId, environment, capabilityId, actorId, actorRole, source }) {
  if (/^strix-/i.test(kid)) throw new Error('a strix- key name belongs to Strix');
  const base = { capabilityId, actorId, actorRole, actorEmail: null, action, reason: action === 'execute' ? 'execution_completed' : null, source };
  const evidenceHash = sha(JSON.stringify({ ...base, timestamp: createdAt }));
  const proofChainHash = sha(prevChainHash + evidenceHash);
  const signed = {
    schemaVersion: 1, evidenceId: id, evidenceHash, proofChainHash, capabilityId, action, actorId, actorRole, createdAt, signingKeyId: kid, environment, tenantId,
    regulatoryContext: { euAiActArticle12: false, euAiActArticle14: false, euAiActArticle28: false, complianceMode: null },
  };
  const canonical = Buffer.from(buildCanonicalPayload({ ...signed, sourceApp: 'academy-platform' }));
  const signature = edSign(null, canonical, privateKey).toString('base64url');
  return { chainHash: proofChainHash, response: { proof: { ...base, evidenceId: id, evidenceHash, hashedAt: createdAt, tenantId, environment, signedPayload: canonical.toString('utf8'), signature } } };
}

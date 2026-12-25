/**
 * Regenerate demo/store: one invented support agent, signed by the gateway's own
 * code with a key that exists only while this runs. Not part of the build; the
 * committed files are what the demo and the tests use.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { issueReceipt } from '../../tool-gateway/src/receipts.mjs';
import { issueExecutionOutcome } from '../../tool-gateway/src/outcomes.mjs';
import { generateSigningKey } from '../../tool-gateway/src/keys.mjs';

const signingKey = generateSigningKey('demo-support-desk');
const CALLS = [
  ['crm.read_customer', 'LOW', 'READ', 'ALLOW', 'SUCCEEDED'],
  ['orders.read_order', 'LOW', 'READ', 'ALLOW', 'SUCCEEDED'],
  ['refunds.issue', 'HIGH', 'WRITE', 'ALLOW', 'SUCCEEDED'],
  ['email.send', 'MEDIUM', 'WRITE', 'ALLOW', 'UNKNOWN'],
  ['refunds.issue', 'HIGH', 'WRITE', 'DENY'],
  ['crm.delete_customer', 'CRITICAL', 'WRITE', 'DENY'],
  ['crm.read_customer', 'LOW', 'READ', 'ALLOW', 'FAILED'],
];
let previousChainHash = '0'.repeat(64);
const receipts = [];
const outcomes = [];
CALLS.forEach(([id, risk, mode, decision, status], i) => {
  const at = (s) => new Date(Date.UTC(2026, 0, 15, 9, i * 3, s)).toISOString();
  const receipt = issueReceipt({
    invocation: { capabilityId: id, action: `mcp.callTool:${id.split('.')[1]}`, args: { synthetic: i } },
    capability: { id, risk, mode },
    decision,
    previousChainHash,
    signingKey,
    timestamp: at(0),
    policyVersion: `sha256:${'d'.repeat(64)}`,
    tenantId: 'demo',
    environment: 'demo',
  });
  previousChainHash = receipt.proofChainHash;
  receipts.push(receipt);
  if (status) outcomes.push(issueExecutionOutcome({ authorizationReceipt: receipt, signingKey, executionStatus: status, result: { synthetic: i }, errorCode: 'TOOL_REPORTED_ERROR', completedAt: at(2) }));
});
const dir = new URL('../demo/store/', import.meta.url);
mkdirSync(new URL('keys/', dir), { recursive: true });
const lines = (rows) => rows.map((r) => `${JSON.stringify(r)}\n`).join('');
writeFileSync(new URL('receipts.jsonl', dir), lines(receipts));
writeFileSync(new URL('execution-outcomes.jsonl', dir), lines(outcomes));
writeFileSync(new URL('keys/public-jwk.json', dir), `${JSON.stringify({ ...signingKey.publicKeyJwk }, null, 2)}\n`);

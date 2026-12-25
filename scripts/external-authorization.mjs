#!/usr/bin/env node
/**
 * external-authorization — reference tool for a system that authorizes its own
 * actions and wants a Strix Trace to show that independently (class
 * EXTERNALLY_AUTHORIZED_VERIFIED).
 *
 *   keygen   --kid <kid> --dir <dir>
 *   record   --key <private.pem> --kid <kid> --id <number> --tenant <t> --environment <e> --capability <c>
 *            --actor <who acted> --role <their role> --source <your system> --at <rfc3339>
 *            [--after <previous-record.json>] --out <file>
 *   sign     --record <record.json> --jwks <jwks.json> --key <private.pem> --kid <kid>
 *            --issuer <id> --artifact-id <id> --tenant <t> --environment <e> --capability <c>
 *            --granted-at <rfc3339> [--not-after <rfc3339>] [--called-by <record.json>] [--denied] --out <file>
 *   checkpoint --head <latest-record.json> --jwks <jwks.json> --key <private.pem> --kid <kid>
 *            --issuer <id> --count <records so far> --at <rfc3339> --out <file>
 *   registry --issuer <id> --tenant <t> --execution-kid <kid> --authorization-kid <kid> --out <file>
 *   pack     --record <record.json> --authorization <artifact.json> --execution-jwk <jwk.json>
 *            --authorization-jwk <jwk.json> --label <text> --dir <new-dir>
 *            [--earlier <record.json,…>] [--caller <record.json>] [--checkpoint <file>]
 *
 * --jwks takes a key set or one .jwk.json file. `record` signs what you state: it
 * cannot check that the action happened. `pack` writes a folder to hand over and
 * refuses anything that would not verify; it never includes an issuer list, because
 * the reader decides whom to accept.
 *
 * Contract: docs/architecture/strix-traces-v1.md §11. Runbook:
 * docs/runbooks/external-kernel-onboarding.md.
 *
 * It refuses to sign unless the executed record itself verifies and names the
 * same tenant, environment and capability you state. It holds no Strix key and
 * refuses a `strix-` key name.
 *
 * LIMIT. The artifact names the executed record's hash, so it is written after
 * the action. `grantedAt` is the issuer's own statement of when it approved; the
 * signature proves who said so, not that it was said beforehand.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as edSign } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { signExecutionRecord } from './lib/execution-record.mjs';
import { TracePackError, verifyTrace } from './lib/verify-trace-core.mjs';

const [cmd, ...rest] = process.argv.slice(2);
const NEED = {
  keygen: ['kid', 'dir'],
  record: ['key', 'kid', 'id', 'tenant', 'environment', 'capability', 'actor', 'role', 'source', 'at', 'out'],
  sign: ['record', 'jwks', 'key', 'kid', 'issuer', 'artifact-id', 'tenant', 'environment', 'capability', 'granted-at', 'out'],
  checkpoint: ['head', 'jwks', 'key', 'kid', 'issuer', 'count', 'at', 'out'],
  registry: ['issuer', 'tenant', 'execution-kid', 'authorization-kid', 'out'],
  pack: ['record', 'authorization', 'execution-jwk', 'authorization-jwk', 'label', 'dir'],
};
const OPTIONAL = { sign: ['not-after', 'called-by'], record: ['after'], pack: ['earlier', 'caller', 'checkpoint'] };
const usage = (m, code = 2) => {
  if (m) console.error(`external-authorization: ${m}`);
  const all = cmd in NEED ? [cmd] : Object.keys(NEED);
  const line = console[code ? 'error' : 'log'];
  line(`Usage: ${globalThis.__strixCommand ?? 'external-authorization.mjs'} <command> <options>`);
  for (const c of all) line(`  ${c} ${NEED[c].map((k) => `--${k} <value>`).join(' ')}${(OPTIONAL[c] ?? []).map((k) => ` [--${k} <value>]`).join('')}${c === 'sign' ? ' [--denied]' : ''}`);
  process.exit(code);
};
const refuse = (m) => {
  console.error(`external-authorization refused: ${m}`);
  process.exit(1);
};
if (process.argv.includes('--help')) usage(null, 0);
if (!NEED[cmd]) usage();
const o = {};
for (let i = 0; i < rest.length; i++) {
  const k = rest[i].startsWith('--') ? rest[i].slice(2) : '';
  if (cmd === 'sign' && k === 'denied') o.denied = true;
  else if ((NEED[cmd].includes(k) || OPTIONAL[cmd]?.includes(k)) && rest[i + 1] && !rest[i + 1].startsWith('--')) o[k] = rest[++i];
  else usage(`unexpected ${rest[i]}`);
}
const missing = NEED[cmd].filter((k) => !o[k]);
if (missing.length) usage(`missing --${missing[0]}`);
const ownKid = (k) => {
  if (/^strix-/i.test(k)) refuse('a key name starting strix- belongs to Strix; use your own name');
};
const json = (f) => JSON.parse(readFileSync(f, 'utf8'));
const signedPart = (f) => {
  try {
    return JSON.parse(json(f).proof.signedPayload);
  } catch {
    return refuse(`${f} is not a record this tool can read`);
  }
};
const keySet = (f) => {
  const j = json(f);
  return Array.isArray(j.keys) ? j : { keys: [j] };
};
const privateEd25519 = (f) => {
  const key = createPrivateKey(readFileSync(f));
  if (key.asymmetricKeyType !== 'ed25519') refuse('the key must be Ed25519');
  return key;
};
const time = (s, n) => {
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z$/.test(s) || !Number.isFinite(Date.parse(s))) refuse(`--${n} must be a UTC time such as 2026-12-24T09:00:00Z`);
  return s;
};

try {
  if (cmd === 'keygen') {
    ownKid(o.kid);
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    mkdirSync(o.dir, { recursive: true });
    writeFileSync(join(o.dir, `${o.kid}.private.pem`), privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600, flag: 'wx' });
    writeFileSync(join(o.dir, `${o.kid}.jwk.json`), JSON.stringify({ ...publicKey.export({ format: 'jwk' }), kid: o.kid, alg: 'EdDSA', use: 'sig' }, null, 2) + '\n', { flag: 'wx' });
    console.log(`Key ${o.kid} written to ${o.dir}. Make a second, separate key for approvals: one key for both is refused.`);
  } else if (cmd === 'registry') {
    const registry = {
      issuers: [{ issuerId: o.issuer, tenantIds: [o.tenant], executionKids: [o['execution-kid']], executionKeyCustody: 'DEDICATED', authorizationKids: [o['authorization-kid']] }],
    };
    await verifyTrace({ pack: {}, bytes: {}, reader: { registry } }); // throws if the verifier would refuse it
    writeFileSync(o.out, JSON.stringify(registry, null, 2) + '\n');
    console.log(`Registry entry written to ${o.out}. It counts only when the trace's reader, not the issuer, decides to accept it.`);
  } else if (cmd === 'record') {
    ownKid(o.kid);
    if (!/^[1-9]\d{0,14}$/.test(o.id)) refuse('--id must be a whole number above zero, never reused');
    const key = privateEd25519(o.key);
    let prevChainHash = 'genesis';
    if (o.after) {
      const prev = signedPart(o.after);
      if (!prev.proofChainHash) refuse('--after has no chain hash');
      if (Number(prev.evidenceId) >= Number(o.id)) refuse('--id must be higher than the previous record’s');
      prevChainHash = prev.proofChainHash;
    }
    const { response } = signExecutionRecord({ id: Number(o.id), prevChainHash, privateKey: key, kid: o.kid, createdAt: time(o.at, 'at'), tenantId: o.tenant, environment: o.environment, capabilityId: o.capability, actorId: o.actor, actorRole: o.role, source: o.source });
    writeFileSync(o.out, JSON.stringify(response, null, 2) + '\n', { flag: 'wx' });
    console.log(`Execution record ${o.id} signed by ${o.kid}: ${o.out}. It states what you entered; this tool did not observe the action.`);
  } else if (cmd === 'checkpoint') {
    ownKid(o.kid);
    if (!/^[1-9]\d{0,14}$/.test(o.count)) refuse('--count must be a whole number above zero');
    const { members } = await verifyTrace({ pack: {}, bytes: { academyOutcome: json(o.head), jwks: keySet(o.jwks) } });
    const m = members[0];
    if (m.verdict !== 'VERIFIED') refuse(`the latest record is ${m.verdict}`);
    if (m.kid === o.kid) refuse('this key signs execution records; use the approvals key');
    if (Date.parse(time(o.at, 'at')) < Date.parse(m.createdAt)) refuse('--at is before the latest record');
    const canonicalPayload = JSON.stringify({ schemaVersion: 1, statement: 'chain_checkpoint', tenantId: m.tenant, headChainHash: m.chainHash, recordCount: Number(o.count), issuedAt: o.at });
    const signature = edSign(null, Buffer.from(canonicalPayload), privateEd25519(o.key)).toString('base64url');
    writeFileSync(o.out, JSON.stringify({ issuerId: o.issuer, canonicalPayload, signature, signingKeyId: o.kid }, null, 2) + '\n', { flag: 'wx' });
    console.log(`Checkpoint signed: ${o.count} records up to record ${m.id}. The count is your statement; count from your own store, not from what you plan to show.`);
  } else if (cmd === 'pack') {
    const jwks = { keys: [...keySet(o['execution-jwk']).keys, ...keySet(o['authorization-jwk']).keys] };
    for (const k of jwks.keys) if ('d' in k) refuse('that is a private key; give the public .jwk.json file');
    const contents = { academyOutcome: json(o.record), authorizationArtifact: json(o.authorization), jwks };
    const names = { academyOutcome: 'execution-record.json', authorizationArtifact: 'authorization.json', jwks: 'jwks.json' };
    const others = [...(o.earlier ? o.earlier.split(',') : []), ...(o.caller ? [o.caller] : [])];
    others.forEach((f, i) => {
      contents[`academyOutcome${i + 2}`] = json(f);
      names[`academyOutcome${i + 2}`] = `other-record-${i + 1}.json`;
    });
    if (o.checkpoint) {
      contents.chainCheckpoint = json(o.checkpoint);
      names.chainCheckpoint = 'checkpoint.json';
    }
    // Check it the way a reader who accepts this issuer would, before anyone else sees it.
    const kid = JSON.parse(contents.academyOutcome.proof?.signedPayload ?? '{}');
    const registry = {
      issuers: [{ issuerId: contents.authorizationArtifact.issuerId, tenantIds: [kid.tenantId], executionKids: [kid.signingKeyId], executionKeyCustody: 'DEDICATED', authorizationKids: [contents.authorizationArtifact.signingKeyId] }],
    };
    const { out } = await verifyTrace({ pack: {}, bytes: contents, reader: { jwks, registry } });
    const a = out.authorization.find((x) => x.memberId === String(kid.evidenceId));
    if (a?.class !== 'EXTERNALLY_AUTHORIZED_VERIFIED') refuse(`a reader who accepted you would still see ${a?.class ?? 'no execution record'} (${(a?.reasons ?? []).join(', ')})`);
    mkdirSync(o.dir, { recursive: false });
    const digests = {};
    const put = (f, v) => {
      const text = JSON.stringify(v, null, 2) + '\n';
      writeFileSync(join(o.dir, f), text, { flag: 'wx' });
      digests[f] = createHash('sha256').update(text).digest('hex');
    };
    for (const [n, f] of Object.entries(names)) put(f, contents[n]);
    put('trace-pack.json', {
      packVersion: 1,
      label: o.label,
      files: Object.fromEntries(Object.entries(names).map(([n, f]) => [n, { path: f, sha256: digests[f] }])),
      declaredLinks: [],
      provenance: 'Assembled by the issuer with scripts/external-authorization.mjs.',
    });
    writeFileSync(join(o.dir, 'SHA256SUMS'), Object.keys(digests).sort().map((f) => `${digests[f]}  ${f}\n`).join(''), { flag: 'wx' });
    console.log(`Pack written to ${o.dir}. A reader who accepts you, with their own copy of your public keys, will see EXTERNALLY_AUTHORIZED_VERIFIED. Publish the keys separately from the pack.`);
  } else {
    ownKid(o.kid);
    const record = json(o.record);
    const { members } = await verifyTrace({ pack: {}, bytes: { academyOutcome: record, jwks: keySet(o.jwks) } });
    const m = members[0];
    if (m.verdict !== 'VERIFIED') refuse(`the executed record is ${m.verdict}, so there is nothing trustworthy to bind to`);
    if (!m.terminal) refuse('the record is not an execution record');
    if (m.kid === o.kid) refuse('this key signed the execution record; approvals need a separate key');
    for (const [k, have] of [['tenant', m.tenant], ['environment', m.env], ['capability', m.cap]]) if (o[k] !== have) refuse(`--${k} ${o[k]} differs from the record's signed ${k} ${have}`);
    const granted = time(o['granted-at'], 'granted-at');
    const notAfter = o['not-after'] ? time(o['not-after'], 'not-after') : null;
    if (Date.parse(granted) > Date.parse(m.createdAt)) refuse('--granted-at is after the execution');
    if (notAfter && Date.parse(notAfter) < Date.parse(m.createdAt)) refuse('--not-after is before the execution');
    const key = privateEd25519(o.key);
    const calledBy = o['called-by'] ? signedPart(o['called-by']).evidenceHash : null;
    if (o['called-by'] && (!calledBy || calledBy === m.evidenceHash)) refuse('--called-by must be a different record');
    const canonicalPayload = JSON.stringify({
      schemaVersion: 1,
      resolution: o.denied ? 'denied' : 'approved',
      tenantId: m.tenant,
      environment: m.env,
      capabilityId: m.cap,
      grantedAt: granted,
      ...(notAfter ? { notAfter } : {}),
      boundEvidenceHash: m.evidenceHash,
      ...(calledBy ? { calledByEvidenceHash: calledBy } : {}),
    });
    const artifact = { artifactId: o['artifact-id'], issuerId: o.issuer, canonicalPayload, signature: edSign(null, Buffer.from(canonicalPayload), key).toString('base64url'), signingKeyId: o.kid };
    writeFileSync(o.out, JSON.stringify(artifact, null, 2) + '\n', { flag: 'wx' });
    console.log(`Authorization for record ${m.id} signed by ${o.kid} (public key x=${createPublicKey(key).export({ format: 'jwk' }).x}): ${o.out}`);
  }
} catch (e) {
  if (e instanceof TracePackError || e instanceof SyntaxError || e.code) refuse(e.message);
  throw e;
}

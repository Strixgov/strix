/**
 * verify-trace core — the independent verifier as a pure function.
 *
 * Contract: docs/architecture/strix-traces-v1.md §6.
 *
 * Shares ZERO code with apps/strix-console/src/lib/traces/ (the product view).
 * It runs each member through its own sanctioned verifier
 * (packages/strixgov-verifier) and evaluates the join rules with its own
 * implementation. It never reads a stored "verified" flag from the pack, and
 * it never produces a cryptographic verdict of its own.
 *
 * No filesystem, network, clock or environment access, so the same code runs in
 * the CLI, in the attestation tool and in the offline browser page.
 */
import { createHash, createPublicKey } from 'node:crypto';
import { buildCanonicalPayload, resolveJwksByKid, verifySignature, verifySwarm } from '../../packages/strixgov-verifier/src/index.mjs';
import { verifyDisclosureBundle } from '../../packages/strixgov-verifier/src/disclosure.mjs';
import { checkToolStore } from './tool-receipts.mjs';
import { readOtelContext } from './trace-otlp.mjs';
import { verifyAgentSessionBundle } from '../../packages/strixgov-verifier/src/agent-session.mjs';

export const sha = (buf) => createHash('sha256').update(buf).digest('hex');

/** The pack itself is unusable (bad hash, unreadable file, refused registry): exit 1, never a verdict. */
export class TracePackError extends Error {}

/** Text from a pack may hold terminal codes, line breaks or direction marks. Show them, never obey them. */
export const plain = (s) => String(s).replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

/** Hash of the 32-byte public key, in groups, so two people can compare it by phone. */
export const fingerprint = (k) => sha(Buffer.from(String(k?.x ?? ''), 'base64url')).slice(0, 32).replace(/(.{4})(?=.)/g, '$1 ');

/** A file the reader picked as their public keys: a key set, or the single public-jwk.json a gateway writes. */
export function readerKeys(text, name) {
  let v = null;
  try {
    v = JSON.parse(text);
  } catch {
    // refused below
  }
  const keys = Array.isArray(v?.keys) ? v.keys : [v];
  if (!keys.every((k) => k && typeof k === 'object' && typeof k.kid === 'string' && typeof k.x === 'string'))
    throw new TracePackError(`${plain(name)} is not a public key file. Give the public-jwk.json of the gateway, or a set of such keys.`);
  return v;
}

/** Every record this verifier reads. A name it does not know is refused, never skipped in silence. */
const RECORD_NAMES = /^(jwks|agentSessionJwks|swarmProof|disclosureBundle|agentSessionBundle|authorizationRegistry|(evidenceRecord|academyOutcome|strixCopy|authorizationArtifact|chainCheckpoint|otelSpans|toolReceipts)\w*)$/;

/**
 * Points of small order on the Ed25519 curve (sign bit cleared). A signature under one can be
 * made to fit any content, so no real signer has one and a pack that uses one is refused.
 */
const SMALL_ORDER = new Set([
  '00'.repeat(32),
  `01${'00'.repeat(31)}`,
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  `ec${'ff'.repeat(30)}7f`,
  `ed${'ff'.repeat(30)}7f`,
  `ee${'ff'.repeat(30)}7f`,
]);
function refuseUnsafeKeys(jwks) {
  for (const k of Array.isArray(jwks?.keys) ? jwks.keys : []) {
    const b = Buffer.from(String(k?.x ?? ''), 'base64url');
    if (b.length !== 32) continue;
    b[31] &= 0x7f;
    if (SMALL_ORDER.has([...b].map((n) => n.toString(16).padStart(2, '0')).join(''))) throw new TracePackError(`key ${plain(k.kid)} is not a safe public key: a signature under it proves nothing`);
  }
}

/**
 * Check every file the pack names against its recorded sha256 and parse it.
 * @param {string | Uint8Array} packBytes  trace-pack.json
 * @param {(path: string) => Uint8Array} read  returns a file's original bytes, throws if absent
 */
export function openPack(packBytes, read) {
  const text = (b) => (typeof b === 'string' ? b : new TextDecoder().decode(b));
  let pack;
  try {
    pack = JSON.parse(text(packBytes));
  } catch (e) {
    throw new TracePackError(`cannot read trace-pack.json: ${plain(e.message)}`);
  }
  const isMap = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
  if (!isMap(pack) || (pack.files !== undefined && !isMap(pack.files)) || ['label', 'provenance', 'collectedAt'].some((k) => pack[k] !== undefined && typeof pack[k] !== 'string'))
    throw new TracePackError('trace-pack.json does not have the expected form');
  const bytes = {};
  for (const [name, f] of Object.entries(pack.files ?? {})) {
    if (!RECORD_NAMES.test(name)) throw new TracePackError(`${plain(name)} is not a kind of record this checker knows. It may need a newer version.`);
    if (typeof f?.path !== 'string' || !/^[A-Za-z0-9_-][A-Za-z0-9._-]*$/.test(f.path)) throw new TracePackError(`${name}: ${plain(f?.path)} is not a plain file name inside the pack folder`);
    let buf;
    try {
      buf = read(f.path);
    } catch (e) {
      if (e instanceof TracePackError) throw e;
      throw new TracePackError(`${name}: cannot read ${f.path}`);
    }
    if (sha(buf) !== f.sha256) throw new TracePackError(`${name}: ${f.path} does not match the recorded sha256 (PACK_FILE_HASH_MISMATCH)`);
    try {
      bytes[name] = JSON.parse(text(buf));
    } catch (e) {
      throw new TracePackError(`${name}: ${f.path} is not JSON: ${plain(e.message)}`);
    }
  }
  return { pack, bytes };
}

/** 0 at least one member, every one VERIFIED, and no link CONTRADICTED. Else 3: checking nothing is not a pass. */
export const exitCodeFor = (out) =>
  !out.members.length || out.members.some((m) => m.verdict !== 'VERIFIED') || out.links.some((l) => l.state === 'CONTRADICTED') ? 3 : 0;

/**
 * `reader` holds what the person checking supplies themselves: their own copy of
 * the public keys and their own list of accepted issuers. The keys fall back to
 * the pack's, which its author chose. The issuer list never does: a pack's own
 * list is checked for shape and otherwise ignored, and an issuer counts only when
 * the reader supplied both the list and the keys (contract §15).
 */
export async function verifyTrace({ pack, bytes: packed, reader = {} }) {
  const bytes = { ...packed };
  if (reader.jwks) {
    // A single public key file (what a gateway writes) is accepted as a set of one.
    bytes.jwks = Array.isArray(reader.jwks.keys) ? reader.jwks : { keys: [reader.jwks] };
    delete bytes.agentSessionJwks;
  }
  const trust = { keys: reader.jwks ? 'READER' : 'PACK', issuers: reader.registry ? 'READER' : bytes.authorizationRegistry === undefined ? 'NONE' : 'PACK_NOT_USED' };
  refuseUnsafeKeys(bytes.jwks);
  refuseUnsafeKeys(bytes.agentSessionJwks);
  trust.fingerprints = [bytes.jwks, bytes.agentSessionJwks].flatMap((j) => (Array.isArray(j?.keys) ? j.keys : [])).filter((k) => typeof k?.x === 'string').map((k) => ({ kid: String(k.kid ?? ''), fingerprint: fingerprint(k) }));
  const notes = [];
  const members = [];
  const ORDER = ['SWARM_RUN', 'AGENT_SESSION', 'EVIDENCE_RECORD', 'DISCLOSURE_COMMITMENT', 'ACADEMY_OUTCOME', 'TOOL_RECEIPTS'];

  if (bytes.swarmProof) {
    const p = bytes.swarmProof;
    const r = await verifySwarm(p.swarmRunId, { proof: p, jwks: bytes.jwks });
    members.push({
      kind: 'SWARM_RUN',
      id: p.swarmRunId,
      verdict: r.verificationStatus === 'VERIFIED' ? 'VERIFIED' : r.verificationStatus === 'INVALID' ? 'INVALID' : 'UNVERIFIABLE',
      tenant: null,
      env: p.environment ?? p.run?.environment ?? null,
      rootDecisionId: p.run?.rootDecisionId ?? null,
      // No offline receipt re-verification is wired here: a stored BOUND claim is ignored.
      actionCount: (p.actions ?? []).length,
      receiptsPending: (p.actions ?? []).length,
    });
  }
  if (bytes.disclosureBundle) {
    const b = bytes.disclosureBundle;
    const r = verifyDisclosureBundle(b, { jwks: bytes.jwks });
    const per = new Map((r.perRecord ?? []).map((x) => [x.leafIndex, x.verdict]));
    members.push({
      kind: 'DISCLOSURE_COMMITMENT',
      verdict: ['VERIFIED', 'INVALID'].includes(r.verdict) ? r.verdict : 'UNVERIFIABLE',
      tenant: b.commitment.payload.tenantId,
      env: b.commitment.payload.environment,
      evidence: b.disclosed
        .filter((d) => typeof d.record?.evidenceId === 'string' && d.record.sourceApp !== 'academy-platform')
        .map((d) => ({ id: d.record.evidenceId, verdict: per.get(d.leafIndex) ?? 'UNVERIFIABLE' })),
    });
  }
  if (bytes.evidenceRecord) {
    // A single SE v1 record. The public proof response's `verification_status`
    // means "found, here are the canonical bytes" and is never read as a verdict:
    // the verdict comes from the record's own signature under the JWKS.
    // `fields` carries ONLY the 13 signed fields; the signature and sourceApp
    // (which selects the SE v1 form) live on the response envelope.
    const env = bytes.evidenceRecord;
    const rec = { ...(env.fields ?? env), signature: env.signature, sourceApp: env.sourceApp };
    let verdict = 'UNVERIFIABLE';
    try {
      const cands = bytes.jwks ? resolveJwksByKid(rec.signingKeyId, bytes.jwks) : [];
      const canonical = buildCanonicalPayload(rec);
      let any = false;
      for (const jwk of cands ?? []) {
        let key;
        try {
          key = createPublicKey({ key: jwk, format: 'jwk' });
        } catch {
          continue;
        }
        if (verifySignature(canonical, rec.signature, key)) any = true;
      }
      verdict = (cands ?? []).length === 0 ? 'UNVERIFIABLE' : any ? 'VERIFIED' : 'INVALID';
    } catch (e) {
      // Cannot-verify floor (never INVALID) — but say why instead of hiding it.
      notes.push(`evidenceRecord could not be checked: ${e.message}`);
      verdict = 'UNVERIFIABLE';
    }
    members.push({
      kind: 'EVIDENCE_RECORD',
      verdict,
      tenant: rec.tenantId ?? null,
      env: rec.environment ?? null,
      id: String(rec.evidenceId),
      evidenceHash: rec.evidenceHash ?? '',
      chainHash: rec.proofChainHash ?? '',
      // Console-form evidenceId IS the decision id; Academy-form ids never join.
      evidence: rec.sourceApp === 'academy-platform' ? [] : [{ id: String(rec.evidenceId), verdict }],
    });
  }
  if (bytes.agentSessionBundle) {
    const b = bytes.agentSessionBundle;
    const r = verifyAgentSessionBundle(b, { jwks: bytes.agentSessionJwks ?? bytes.jwks });
    members.push({
      kind: 'AGENT_SESSION',
      verdict: ['VERIFIED', 'INVALID'].includes(r.verdict) ? r.verdict : 'UNVERIFIABLE',
      tenant: b.commitment.payload.tenantId,
      env: b.commitment.payload.environment,
      sessionId: b.events?.[0]?.payload?.sessionId ?? '',
    });
  }

  // ── Academy terminal-outcome records ─────────────────────────────────────────
  // Independent re-implementation. The signed fields come from the record's own
  // `signedPayload` string, the verdict from the sanctioned SE v1 primitives, and
  // every floor below can only lower a verdict. The outcome block is never signed.
  const SIGNED = ['schemaVersion', 'evidenceId', 'evidenceHash', 'proofChainHash', 'capabilityId', 'action', 'actorId', 'actorRole', 'createdAt', 'signingKeyId', 'environment', 'tenantId'];
  function outcomeOf(raw, terminal) {
    if (!terminal || !raw || typeof raw !== 'object') return null;
    if (raw.proves !== 'HANDLER_REPORTED_OUTCOME_ONLY' || raw.signatureCovered !== false) return null;
    const st = typeof raw.outcomeStatus === 'string' && raw.outcomeStatus ? raw.outcomeStatus : null;
    const hs = typeof raw.outcomeHash === 'string' && raw.outcomeHash ? raw.outcomeHash : null;
    const f = raw.fields && typeof raw.fields === 'object' && !Array.isArray(raw.fields) ? raw.fields : {};
    if (st === null && hs === null && Object.keys(f).length === 0) return null;
    return `${st ?? ''}|${hs ?? ''}`;
  }
  async function academyMember(env, strixCopy) {
    const p = env.proof ?? {};
    let signed = null;
    try {
      const o = JSON.parse(p.signedPayload ?? '');
      if (o && typeof o === 'object' && !Array.isArray(o)) signed = o;
    } catch {
      signed = null;
    }
    let verdict = 'UNVERIFIABLE';
    if (signed && typeof p.signature === 'string') {
      try {
        const rec = { ...signed, signature: p.signature, sourceApp: 'academy-platform' };
        const canonical = buildCanonicalPayload(rec);
        const cands = bytes.jwks ? resolveJwksByKid(rec.signingKeyId, bytes.jwks) : [];
        let any = false;
        for (const jwk of cands ?? []) {
          let key;
          try {
            key = createPublicKey({ key: jwk, format: 'jwk' });
          } catch {
            continue;
          }
          if (verifySignature(canonical, p.signature, key)) any = true;
        }
        // The rebuilt canonical bytes must be exactly the string Academy presents as signed.
        const same = Buffer.from(canonical).toString('utf8') === p.signedPayload;
        verdict = (cands ?? []).length === 0 ? 'UNVERIFIABLE' : !any || !same ? 'INVALID' : 'VERIFIED';
      } catch {
        verdict = 'UNVERIFIABLE';
      }
    }
    const s = signed ?? {};
    let inputs = 'NOT_SUPPLIED';
    // An address Academy withheld is an input we were not given, not a null one.
    if (signed && p.actorEmailWithheld !== true && p.capabilityId && p.source && p.hashedAt && p.actorId && p.actorRole && p.action) {
      const h = sha(
        JSON.stringify({
          capabilityId: p.capabilityId,
          actorId: p.actorId,
          actorRole: p.actorRole,
          actorEmail: p.actorEmail ?? null,
          action: p.action,
          reason: p.reason ?? null,
          source: p.source,
          timestamp: p.hashedAt,
        }),
      );
      inputs = h === s.evidenceHash ? 'MATCH' : 'MISMATCH';
    }
    if (inputs === 'MISMATCH') verdict = 'INVALID';
    const envDiffers =
      !!signed &&
      ((p.tenantId !== undefined && p.tenantId !== s.tenantId) ||
        (p.environment !== undefined && p.environment !== s.environment) ||
        (p.capabilityId !== undefined && p.capabilityId !== s.capabilityId) ||
        (p.action !== undefined && p.action !== s.action));
    if (envDiffers && verdict === 'VERIFIED') verdict = 'UNVERIFIABLE';
    let copy = 'NOT_SUPPLIED';
    if (strixCopy && signed) {
      const f = strixCopy.fields ?? {};
      const rc = (o) => ['complianceMode', 'euAiActArticle12', 'euAiActArticle14', 'euAiActArticle28'].map((k) => String(o?.[k] ?? null)).join();
      copy = strixCopy.signature === p.signature && SIGNED.every((k) => String(f[k]) === String(s[k])) && rc(f.regulatoryContext) === rc(s.regulatoryContext) ? 'MATCHES' : 'DIFFERS';
      if (copy === 'DIFFERS' && verdict === 'VERIFIED') verdict = 'UNVERIFIABLE';
    }
    const terminal = s.action === 'execute';
    const outcome = verdict === 'VERIFIED' ? outcomeOf(p.outcomeBinding, terminal) : null;
    return {
      kind: 'ACADEMY_OUTCOME',
      verdict,
      tenant: typeof s.tenantId === 'string' ? s.tenantId : null,
      env: typeof s.environment === 'string' ? s.environment : null,
      id: String(s.evidenceId ?? p.evidenceId ?? ''),
      kid: typeof s.signingKeyId === 'string' ? s.signingKeyId : '',
      cap: typeof s.capabilityId === 'string' ? s.capabilityId : '',
      createdAt: typeof s.createdAt === 'string' ? s.createdAt : null,
      terminal,
      evidenceHash: String(s.evidenceHash ?? ''),
      chainHash: String(s.proofChainHash ?? ''),
      outcome,
      inputs,
      copy,
      evidence: [],
    };
  }
  for (const [name, v] of Object.entries(bytes)) {
    if (name === 'academyOutcome' || name.startsWith('academyOutcome')) {
      const suffix = name.slice('academyOutcome'.length);
      members.push(await academyMember(v, bytes['strixCopy' + suffix]));
    }
  }

  // Guard / MCP Proxy receipt stores (contract §18).
  const toolReceipts = [];
  for (const [name, v] of Object.entries(bytes)) {
    if (!name.startsWith('toolReceipts')) continue;
    const { store, tenant, env } = await checkToolStore(v, bytes.jwks);
    toolReceipts.push(store);
    members.push({ kind: 'TOOL_RECEIPTS', verdict: store.verdict, id: store.memberId, tenant, env, evidence: [], store });
  }

  const get = (k) => members.find((m) => m.kind === k);
  const CONV = /^trace-([a-z0-9]{20,40})-([A-Za-z0-9_-]{1,64})$/;
  const ok = (...m) => m.every((x) => x.verdict === 'VERIFIED');
  const links = [];
  const swarm = get('SWARM_RUN');
  const bearers = members.filter((m) => m.kind === 'DISCLOSURE_COMMITMENT' || m.kind === 'EVIDENCE_RECORD');
  const agent = get('AGENT_SESSION');
  const decl = (a, b) => (pack.declaredLinks ?? []).some((d) => (d.a === a && d.b === b) || (d.a === b && d.b === a));
  const tenantClash = (x, y) => x.tenant && y.tenant && x.tenant !== y.tenant;
  const push = (x, y, state) => {
    let s = state;
    // Two gateways are two independent stores: different tenants there is a fact, not a conflict.
    if (tenantClash(x, y) && !(x.kind === 'TOOL_RECEIPTS' && y.kind === 'TOOL_RECEIPTS')) s = 'CONTRADICTED';
    else if (s === 'UNLINKED' && decl(x.kind, y.kind)) s = 'DECLARED_ONLY';
    links.push({ a: x.kind, b: y.kind, state: s });
  };
  for (const disc of swarm ? bearers : []) {
    const hit = disc.evidence.find((e) => e.id === swarm.rootDecisionId);
    push(swarm, disc, hit ? (ok(swarm, disc) && hit.verdict === 'VERIFIED' ? 'LINKED' : 'EQUALITY_UNVERIFIED') : 'UNLINKED');
  }
  for (const other of [swarm, ...bearers].filter(Boolean)) {
    if (!agent) continue;
    const named = CONV.exec(agent.sessionId)?.[1] ?? null;
    const known = other.kind === 'SWARM_RUN' ? [other.rootDecisionId] : other.evidence.map((e) => e.id);
    const s = named === null ? 'UNLINKED' : known.includes(named) ? (ok(agent, other) ? 'LINKED' : 'EQUALITY_UNVERIFIED') : 'CONTRADICTED';
    const [x, y] = other.kind === 'SWARM_RUN' ? [other, agent] : [agent, other];
    const [p, q] = [x, y].sort((m, n) => ORDER.indexOf(m.kind) - ORDER.indexOf(n.kind));
    push(p, q, s);
  }
  const academyM = members.filter((m) => m.kind === 'ACADEMY_OUTCOME');
  // A record's chain hash is sha256(predecessor's chain hash + its own evidence hash),
  // so at most one chain value can be its predecessor and the search stops there.
  // Trying the previous record first only makes the search short; every presented
  // value is tried before a record is said to have no predecessor.
  const chainValues = [...new Set(members.filter((m) => m.chainHash).sort((a, b) => String(a.id).localeCompare(String(b.id), 'en', { numeric: true })).map((m) => m.chainHash))];
  const position = new Map(chainValues.map((c, i) => [c, i]));
  const predecessorOf = new Map();
  for (const m of members) {
    if (!m.chainHash || !m.evidenceHash) continue;
    const at = position.get(m.chainHash);
    const is = (c) => c !== undefined && sha(c + m.evidenceHash) === m.chainHash;
    predecessorOf.set(m, is(chainValues[at - 1]) ? chainValues[at - 1] : (chainValues.find(is) ?? null));
  }
  const chainStep = (prev, next) => !!prev.chainHash && predecessorOf.get(next) === prev.chainHash;
  function academyLink(x, y) {
    const both = ok(x, y);
    const rec = (m) => m.kind === 'ACADEMY_OUTCOME' || m.kind === 'EVIDENCE_RECORD';
    if (!rec(x) || !rec(y)) return { state: 'UNLINKED' };
    if (x.id === y.id) {
      if (!x.evidenceHash || x.evidenceHash !== y.evidenceHash) return { state: 'CONTRADICTED' };
      if ((x.outcome ?? '') !== (y.outcome ?? '')) return { state: 'CONTRADICTED' };
      return { state: both ? 'LINKED' : 'EQUALITY_UNVERIFIED' };
    }
    if (chainStep(x, y) || chainStep(y, x)) return { state: both ? 'CHAIN_ADJACENT' : 'EQUALITY_UNVERIFIED' };
    return { state: 'UNLINKED' };
  }
  for (const [i, ac] of members.entries()) {
    if (ac.kind !== 'ACADEMY_OUTCOME') continue;
    for (const [j, other] of members.entries()) {
      if (j === i || (other.kind === 'ACADEMY_OUTCOME' && j < i)) continue;
      const [p, q] = [ac, other].sort((m, n) => ORDER.indexOf(m.kind) - ORDER.indexOf(n.kind));
      const r = academyLink(p, q);
      push(p, q, r.state);
    }
  }
  // Nothing in a gateway receipt names another member, so a store is never joined.
  for (const [i, t] of members.entries())
    if (t.kind === 'TOOL_RECEIPTS') for (const other of members.slice(0, i)) if (other.kind !== 'ACADEMY_OUTCOME') push(other, t, 'UNLINKED');
  // The product view lists links in member order; sort identically so the two
  // outputs can be compared structurally.
  links.sort((l, m) => ORDER.indexOf(l.a) - ORDER.indexOf(m.a) || ORDER.indexOf(l.b) - ORDER.indexOf(m.b));

  const gaps = new Set(['COVERAGE_UNPROVEN']);
  for (const m of members) if (m.verdict !== 'VERIFIED') gaps.add(m.verdict === 'LEGACY_UNSIGNED' ? 'UNSIGNED_LEGACY_MEMBER' : 'MEMBER_NOT_VERIFIED');
  if (swarm?.receiptsPending > 0) gaps.add('RECEIPT_PENDING');
  if (swarm && swarm.actionCount === 0) gaps.add('NO_EXECUTION_OUTCOME');
  for (let i = 0; i < members.length; i++)
    for (let j = i + 1; j < members.length; j++) {
      if (tenantClash(members[i], members[j])) gaps.add('TENANT_MISMATCH');
      if (members[i].env && members[j].env && members[i].env !== members[j].env) gaps.add('ENVIRONMENT_MISMATCH');
    }
  for (const l of links) if (l.state === 'UNLINKED' || l.state === 'DECLARED_ONLY') gaps.add('MEMBER_UNLINKED');
  const firstReceipts = toolReceipts.filter((t) => t.calls.length).map((t) => t.calls[0].receiptId);
  if (firstReceipts.some((h, i) => firstReceipts.indexOf(h) !== i)) gaps.add('DUPLICATE_EVIDENCE');
  for (const t of toolReceipts) {
    gaps.add('DECIDED_BY_OWN_GATEWAY');
    if (t.counts.notRecorded) gaps.add('CALL_WITHOUT_OUTCOME');
    if (t.counts.unknown) gaps.add('CALL_OUTCOME_UNKNOWN');
    if (!t.keyChangeExplained) gaps.add('KEY_CHANGE_NOT_EXPLAINED');
  }
  if (academyM.length) gaps.add('NO_STRIX_EXECUTION_RECEIPT');
  for (const m of academyM) {
    if (m.copy === 'DIFFERS') gaps.add('SYNC_COPY_DIFFERS');
    if (m.inputs !== 'MATCH') gaps.add('CONTEXT_FIELDS_UNBOUND');
  }
  // Same-record pairs: contradicted → OUTCOME_CONTRADICTED; otherwise a duplicate.
  for (let i = 0; i < members.length; i++)
    for (let j = i + 1; j < members.length; j++) {
      const a = members[i], b = members[j];
      if (![a, b].some((m) => m.kind === 'ACADEMY_OUTCOME') || ![a, b].every((m) => m.kind === 'ACADEMY_OUTCOME' || m.kind === 'EVIDENCE_RECORD') || a.id !== b.id) continue;
      const r = academyLink(...[a, b].sort((m, n) => ORDER.indexOf(m.kind) - ORDER.indexOf(n.kind)));
      gaps.add(r.state === 'CONTRADICTED' ? 'OUTCOME_CONTRADICTED' : 'DUPLICATE_EVIDENCE');
    }
  if (members.some((m) => m.verdict === 'VERIFIED' && m.outcome)) gaps.add('OUTCOME_NOT_SIGNED');


  // ── Authorization provenance ─────────────────────────────────────────────────
  // Independent re-implementation of the classification (contract §11). Nothing
  // is read from a stored flag: authorization artifacts are verified here.
  function refuse(m) {
    throw new TracePackError(`authorizationRegistry refused: ${m}`);
  }
  function readRegistry(raw) {
    if (raw === undefined) return [];
    if (!raw || typeof raw !== 'object' || Array.isArray(raw) || Object.keys(raw).some((k) => k !== 'issuers') || !Array.isArray(raw.issuers)) refuse('shape');
    const ne = (a) => Array.isArray(a) && a.length > 0 && a.every((x) => typeof x === 'string' && x);
    const seen = new Set();
    for (const i of raw.issuers) {
      const allowed = ['issuerId', 'tenantIds', 'executionKids', 'executionKeyCustody', 'authorizationKids'];
      if (!i || Object.keys(i).some((k) => !allowed.includes(k)) || typeof i.issuerId !== 'string' || !i.issuerId) refuse('issuer');
      if (!ne(i.tenantIds) || !ne(i.executionKids) || !ne(i.authorizationKids)) refuse('issuer arrays');
      if (i.executionKeyCustody !== 'DEDICATED' && i.executionKeyCustody !== 'SHARED_WITH_STRIX') refuse('custody');
      if (i.executionKeyCustody === 'DEDICATED') {
        for (const k of i.executionKids) {
          if (k.toLowerCase().startsWith('strix-')) refuse('strix- kid declared DEDICATED');
          if (i.authorizationKids.includes(k)) refuse('execution kid is also an authorization kid');
        }
      }
      if (seen.has(i.issuerId)) refuse('duplicate issuer');
      seen.add(i.issuerId);
    }
    return raw.issuers;
  }
  readRegistry(bytes.authorizationRegistry); // malformed is still refused, but the pack's list is never used
  const registry = readRegistry(reader.registry);
  const RFC = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z$/;
  const tms = (x) => (typeof x === 'string' && RFC.test(x) && Number.isFinite(Date.parse(x)) ? Date.parse(x) : null);
  async function authEvidence(env) {
    let pl = null;
    try {
      const o = JSON.parse(env.canonicalPayload ?? '');
      if (o && typeof o === 'object' && !Array.isArray(o)) pl = o;
    } catch {
      pl = null;
    }
    let verdict = 'UNVERIFIABLE';
    if (pl && typeof env.signature === 'string') {
      const cands = bytes.jwks ? (resolveJwksByKid(env.signingKeyId, bytes.jwks) ?? []) : [];
      let any = false;
      for (const jwk of cands) {
        try {
          if (verifySignature(env.canonicalPayload, env.signature, createPublicKey({ key: jwk, format: 'jwk' }))) any = true;
        } catch {
          /* unusable key */
        }
      }
      verdict = cands.length === 0 ? 'UNVERIFIABLE' : any ? 'VERIFIED' : 'INVALID';
    }
    const s = (k) => (pl && typeof pl[k] === 'string' ? pl[k] : null);
    return {
      issuerId: String(env.issuerId ?? ''),
      verdict,
      kid: verdict === 'VERIFIED' ? env.signingKeyId : null,
      resolution: s('resolution'),
      tenant: s('tenantId'),
      env: s('environment'),
      cap: s('capabilityId'),
      granted: s('grantedAt') ?? s('resolvedAt'),
      notAfter: s('notAfter'),
      bound: s('boundEvidenceHash'),
      caller: s('calledByEvidenceHash'),
      payload: pl,
    };
  }
  const authEv = [];
  for (const [name, v] of Object.entries(bytes)) if (name.startsWith('authorizationArtifact')) authEv.push(await authEvidence(v));
  const swarmLinkedRoot = (sw) =>
    sw.verdict === 'VERIFIED' &&
    bearers.some(
      (b) =>
        (b.evidence ?? []).some((e) => e.id === sw.rootDecisionId && e.verdict === 'VERIFIED') &&
        links.some((l) => l.state === 'LINKED' && [l.a, l.b].includes('SWARM_RUN') && [l.a, l.b].includes(b.kind)),
    );
  const contradictedKinds = new Set(links.filter((l) => l.state === 'CONTRADICTED').flatMap((l) => [l.a, l.b]));
  const contra = (m) => contradictedKinds.has(m.kind);
  const authorization = [];
  for (const m of members) {
    if (m.kind === 'SWARM_RUN' && m.actionCount > 0) {
      const cls = m.verdict !== 'VERIFIED' ? ['UNVERIFIED_OR_CONTRADICTORY', ['EXECUTION_NOT_VERIFIED']] : contra(m) ? ['UNVERIFIED_OR_CONTRADICTORY', ['LINK_CONTRADICTED']] : swarmLinkedRoot(m) ? ['STRIX_AUTHORIZED', []] : ['REPORTED_AUTHORIZATION_UNESTABLISHED', ['DECISION_NOT_PRESENTED']];
      authorization.push({ kind: m.kind, memberId: m.id, class: cls[0], origin: 'STRIX_SIGNED', reasons: [...new Set(cls[1])].sort() });
    } else if (m.kind === 'ACADEMY_OUTCOME' && m.terminal) {
      const push = (cls, origin, reasons) => authorization.push({ kind: m.kind, memberId: m.id, class: cls, origin, reasons: [...new Set(reasons)].sort() });
      if (m.verdict !== 'VERIFIED') { push('UNVERIFIED_OR_CONTRADICTORY', 'ORIGIN_UNESTABLISHED', ['EXECUTION_NOT_VERIFIED']); continue; }
      if (contra(m)) { push('UNVERIFIED_OR_CONTRADICTORY', 'ORIGIN_UNESTABLISHED', ['LINK_CONTRADICTED']); continue; }
      const iss = registry.find((x) => m.tenant !== null && x.tenantIds.includes(m.tenant) && x.executionKids.includes(m.kid));
      const r = [];
      let origin = 'ORIGIN_UNESTABLISHED';
      if (!iss) r.push('ISSUER_NOT_REGISTERED');
      else if (iss.executionKeyCustody === 'SHARED_WITH_STRIX') { origin = 'EXTERNAL_SHARED_KEY'; r.push('EXECUTION_KEY_SHARED_WITH_STRIX'); }
      else origin = 'EXTERNAL_DEDICATED_KEY';
      // The list names keys; only the reader's own copy says which key a name means.
      if (iss && !reader.jwks) r.push('ISSUER_KEYS_NOT_FROM_READER');
      const mine = iss ? authEv.filter((e) => e.issuerId === iss.issuerId) : [];
      const applicable = mine.filter((x) => x.bound === null || x.bound === m.evidenceHash);
      if (applicable.length === 0) { r.push('NO_AUTHORIZATION_EVIDENCE'); if (mine.length > 0) r.push('AUTHORIZATION_BOUND_TO_OTHER_RECORD'); push('REPORTED_AUTHORIZATION_UNESTABLISHED', origin, r); continue; }
      // Judge every artifact naming this record; keep the worst. Order in the pack must not matter.
      const naming = applicable.filter((x) => x.bound !== null);
      const common = r;
      let kept = null;
      for (const e of naming.length ? naming : [applicable[0]]) {
        const r = [...common];
        const c = [];
        if (e.verdict === 'INVALID') c.push('AUTHORIZATION_INVALID');
        if (e.tenant !== null && e.tenant !== m.tenant) c.push('AUTHORIZATION_TENANT_MISMATCH');
        if (e.env !== null && e.env !== m.env) c.push('AUTHORIZATION_ENVIRONMENT_MISMATCH');
        if (e.cap !== null && e.cap !== m.cap) c.push('AUTHORIZATION_CAPABILITY_MISMATCH');
        if (c.length) { kept = ['UNVERIFIED_OR_CONTRADICTORY', [...r, ...c]]; break; }
        if (e.verdict !== 'VERIFIED') r.push('AUTHORIZATION_NOT_VERIFIED');
        if (e.verdict === 'VERIFIED' && (e.kid === null || !iss.authorizationKids.includes(e.kid))) r.push('AUTHORIZATION_KEY_NOT_ISSUER_KEY');
        if (e.resolution !== 'approved') r.push('AUTHORIZATION_NOT_APPROVAL');
        if (e.tenant === null) r.push('AUTHORIZATION_TENANT_UNBOUND');
        if (e.env === null) r.push('AUTHORIZATION_ENVIRONMENT_UNBOUND');
        if (e.cap === null) r.push('AUTHORIZATION_CAPABILITY_UNBOUND');
        if (e.bound === null) r.push('AUTHORIZATION_NOT_BOUND_TO_EXECUTION');
        else if (e.bound !== m.evidenceHash) r.push('AUTHORIZATION_BOUND_TO_OTHER_RECORD');
        const g = tms(e.granted), x = tms(m.createdAt), n = e.notAfter === null ? null : tms(e.notAfter);
        if (g === null || x === null || (e.notAfter !== null && n === null)) r.push('AUTHORIZATION_TIME_UNPARSABLE');
        else if (g > x || (n !== null && x > n)) r.push('AUTHORIZATION_OUT_OF_WINDOW');
        if (r.length && !kept?.[1].length) kept = ['REPORTED_AUTHORIZATION_UNESTABLISHED', r];
        kept ??= ['EXTERNALLY_AUTHORIZED_VERIFIED', []];
      }
      push(kept[0], origin, kept[1]);
    }
  }
  for (const a of authorization) {
    if (a.class === 'REPORTED_AUTHORIZATION_UNESTABLISHED') gaps.add('AUTHORIZATION_NOT_ESTABLISHED');
    if (a.class === 'UNVERIFIED_OR_CONTRADICTORY') gaps.add('AUTHORIZATION_UNVERIFIED_OR_CONTRADICTORY');
  }

  // ── Coverage ───────────────────────────────────────────────────────────────
  // Which presented, verified records are consecutive entries of one signed chain.
  // Between them nothing is missing; outside them nothing is known.
  const chained = [];
  const chainable = members.filter((m) => ['ACADEMY_OUTCOME', 'EVIDENCE_RECORD'].includes(m.kind) && m.verdict === 'VERIFIED' && m.evidenceHash && m.chainHash);
  for (const m of chainable) {
    if (!chained.some((c) => c.chainHash === m.chainHash)) chained.push(m);
  }
  const successors = new Map();
  for (const b of chained) {
    const p = predecessorOf.get(b);
    if (p) successors.set(p, [...(successors.get(p) ?? []), b]);
  }
  const follows = (a) => successors.get(a.chainHash) ?? [];
  const heads = new Set(chained);
  for (const a of chained) {
    const f = follows(a);
    if (f.length > 1) gaps.add('CHAIN_FORKED');
    if (f.length === 1) heads.delete(f[0]);
  }
  const coverage = [];
  for (const h of heads) {
    const run = [h];
    for (let f = follows(h); f.length === 1; f = follows(f[0])) run.push(f[0]);
    if (run.length > 1) coverage.push({ scope: 'SIGNED_CHAIN_SEGMENT', records: run.length, fromId: h.id, toId: run.at(-1).id });
  }
  coverage.sort((a, b) => a.fromId.localeCompare(b.fromId, 'en', { numeric: true }));
  for (const t of toolReceipts) if (t.verdict === 'VERIFIED' && t.calls.length > 1) coverage.push({ scope: 'SIGNED_CHAIN_SEGMENT', records: t.calls.length, fromId: t.calls[0].receiptId, toId: t.calls.at(-1).receiptId });

  // ── Issuer statements (contract §17) ───────────────────────────────────────
  // Read after every verdict, link and class. Independent re-implementation: this
  // counts back along the predecessor index instead of searching for each step.
  const recordAt = new Map(chained.map((m) => [m.chainHash, m]));
  const checkpoints = [];
  for (const [name, v] of Object.entries(bytes)) {
    if (!name.startsWith('chainCheckpoint')) continue;
    const e = await authEvidence(v);
    const p = e.payload ?? {};
    const iss = registry.find((x) => x.issuerId === e.issuerId);
    const why = [];
    if (!iss) why.push('ISSUER_NOT_REGISTERED');
    if (iss && !reader.jwks) why.push('ISSUER_KEYS_NOT_FROM_READER');
    if (e.verdict !== 'VERIFIED') why.push('SIGNATURE_NOT_VERIFIED');
    if (iss && e.verdict === 'VERIFIED' && !iss.authorizationKids.includes(e.kid)) why.push('KEY_NOT_ISSUER_KEY');
    const good = p.statement === 'chain_checkpoint' && p.schemaVersion === 1 && Number.isSafeInteger(p.recordCount) && p.recordCount >= 1 && /^[0-9a-f]{64}$/.test(typeof p.headChainHash === 'string' ? p.headChainHash : '') && tms(p.issuedAt) !== null;
    if (!good) why.push('MALFORMED');
    if (good && iss && !iss.tenantIds.includes(p.tenantId)) why.push('TENANT_NOT_ISSUERS');
    const c = { issuerId: e.issuerId, state: 'NOT_ESTABLISHED', reasons: why.sort(), statedRecords: null, presentedRecords: null, issuedAt: null };
    checkpoints.push(c);
    if (why.length) continue;
    c.statedRecords = p.recordCount;
    c.issuedAt = p.issuedAt;
    const head = recordAt.get(p.headChainHash);
    if (!head) {
      c.state = 'HEAD_NOT_PRESENTED';
      c.presentedRecords = 0;
      continue;
    }
    if (head.tenant !== p.tenantId || !iss.executionKids.includes(head.kid)) {
      c.reasons = ['HEAD_NOT_ISSUERS_RECORD'];
      continue;
    }
    let first = head;
    let have = 1;
    while (have <= p.recordCount && recordAt.has(predecessorOf.get(first))) {
      first = recordAt.get(predecessorOf.get(first));
      have++;
    }
    const complete = sha('genesis' + first.evidenceHash) === first.chainHash;
    c.presentedRecords = have;
    c.state = complete ? (have === p.recordCount ? 'ALL_PRESENT_TO_HEAD' : 'CONTRADICTED') : have < p.recordCount ? 'RECORDS_MISSING' : 'CONTRADICTED';
  }
  const CP_GAP = { RECORDS_MISSING: 'RECORDS_MISSING', HEAD_NOT_PRESENTED: 'RECORDS_MISSING', CONTRADICTED: 'CHECKPOINT_CONTRADICTED', NOT_ESTABLISHED: 'CHECKPOINT_NOT_ESTABLISHED' };
  for (const c of checkpoints) if (CP_GAP[c.state]) gaps.add(CP_GAP[c.state]);

  const callers = [];
  for (const a of authorization) {
    if (a.class !== 'EXTERNALLY_AUTHORIZED_VERIFIED') continue;
    const m = members.find((x) => x.kind === a.kind && x.id === a.memberId);
    const iss = registry.find((x) => x.tenantIds.includes(m.tenant) && x.executionKids.includes(m.kid));
    const e = authEv.find((x) => x.issuerId === iss.issuerId && x.bound === m.evidenceHash && x.caller);
    if (!e) continue;
    const by = chainable.find((x) => x !== m && x.evidenceHash === e.caller);
    callers.push({ memberId: a.memberId, issuerId: iss.issuerId, calledBy: by ? by.id : null, state: by ? 'NAMED_AND_PRESENTED' : 'NAMED_NOT_PRESENTED' });
    if (!by) gaps.add('CALLER_NOT_PRESENTED');
  }
  if (trust.keys === 'PACK') gaps.add('KEYS_FROM_PACK');

  // ── Unsigned context ───────────────────────────────────────────────────────
  // Telemetry beside the records. Read after every verdict above, so it cannot reach one.
  const recordIds = members.flatMap((m) => [m.id ?? m.sessionId ?? '', ...(m.evidence ?? []).map((e) => e.id)]).filter(Boolean);
  if (bytes.disclosureBundle) recordIds.push(bytes.disclosureBundle.commitment.payload.runId);
  for (const t of toolReceipts) for (const c of t.calls) recordIds.push(c.receiptId);
  const known = new Set(recordIds);
  const unsignedContext = Object.entries(bytes).filter(([n]) => n.startsWith('otelSpans')).map(([, v]) => readOtelContext(v, known));
  if (unsignedContext.length) gaps.add('UNSIGNED_CONTEXT_PRESENT');
  if (unsignedContext.some((c) => c.toolCallsWithoutRecord > 0)) gaps.add('TELEMETRY_CALLS_WITHOUT_RECORD');

  members.sort((p, q) => ORDER.indexOf(p.kind) - ORDER.indexOf(q.kind));
  const out = {
    packVersion: pack.packVersion,
    trust,
    members: members.map((m) => ({ kind: m.kind, verdict: m.verdict })),
    links,
    authorization,
    coverage,
    checkpoints,
    callers,
    toolReceipts,
    unsignedContext,
    gapCodes: [...gaps].sort(),
    completeness: 'NOT_PROVEN',
  };
  return { out, members, notes };
}

function esc(x) {
  return String(x).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
}
/** What an issuer's own signed count says against this pack, for the top of a report. */
export function checkpointWarning(o) {
  const states = (o.checkpoints ?? []).map((c) => c.state);
  if (states.includes('CONTRADICTED')) return 'An issuer’s signed record count does not match the records here.';
  if (states.includes('RECORDS_MISSING') || states.includes('HEAD_NOT_PRESENTED')) return 'By an issuer’s signed count, records are missing from this pack.';
  return '';
}

/** Signed times as written, shortened only when nothing is lost. */
const when = (at) => String(at).replace(/^(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(?:\.000)?Z$/, '$1 $2');

const REPORT_CSS = `:root{--bg:#f6f7f9;--card:#fff;--fg:#111c2b;--mut:#5a6a7d;--line:#e2e7ee;--ok:#0a6b3d;--okbg:#e7f6ee;--warn:#7d5200;--warnbg:#fdf2da;--bad:#a5121a;--badbg:#fdeaea;--plain:#eef1f5}
@media(prefers-color-scheme:dark){:root{--bg:#0b1118;--card:#131c27;--fg:#e8eef5;--mut:#9babbd;--line:#253243;--ok:#5fd39a;--okbg:#0f2c20;--warn:#eec05a;--warnbg:#31260c;--bad:#ff8a82;--badbg:#371418;--plain:#1e2937;color-scheme:dark}}
*{box-sizing:border-box}body{background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;padding:24px 16px}main{max-width:880px;margin:0 auto}
.ok{--tone:var(--ok);--tint:var(--okbg)}.warn{--tone:var(--warn);--tint:var(--warnbg)}.bad{--tone:var(--bad);--tint:var(--badbg)}.plain{--tone:var(--fg);--tint:var(--plain)}
.verdict{display:flex;gap:18px;background:var(--tint);border:1px solid var(--tone);border-radius:14px;padding:22px}.verdict svg{width:48px;height:48px;flex:none;fill:none;stroke:#fff;stroke-width:2.4;stroke-linecap:round;stroke-linejoin:round}.verdict circle{fill:var(--tone);stroke:none}@media(prefers-color-scheme:dark){.verdict svg{stroke:#0b1118}}.verdict div{min-width:0}
h1{font-size:.8rem;font-weight:600;margin:0;color:var(--mut)}.label{margin:2px 0 8px;color:var(--mut);overflow-wrap:anywhere}.verdict p{margin:6px 0 0}.verdict .label{margin:2px 0 8px}.verdict .headline{font-size:1.6rem;line-height:1.25;color:var(--tone);letter-spacing:-.01em}.first{border-top:1px solid var(--line);padding-top:10px;overflow-wrap:anywhere}
.caveat{color:var(--mut);font-size:.9rem;padding:0 4px}.caveat strong{color:var(--fg)}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 20px;margin:14px 0}h2{font-size:1rem;margin:0 0 8px}h2.group{margin:26px 0 0}h3{font-size:1.05rem;margin:0 0 2px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;overflow-wrap:anywhere}.note{color:var(--mut);font-size:.9rem;margin:6px 0}.note strong{color:var(--fg)}
.chip{display:inline-block;background:var(--tint);color:var(--tone);border-radius:999px;padding:1px 10px;font-size:.82rem;font-weight:600}
.reasons{list-style:none;padding:10px 12px;margin:10px 0;background:var(--tint);border-radius:8px}
.tiles{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0 4px}.tile{flex:1 1 90px;border:1px solid var(--line);border-radius:10px;padding:8px 10px}.tile b{display:block;font-size:1.35rem;line-height:1.2;color:var(--tone,inherit)}.tile span{color:var(--mut);font-size:.78rem}.doubt .tile{border-style:dashed}.doubt .tile b{color:var(--mut)}
table{width:100%;border-collapse:collapse}td,th{padding:9px 8px;border-bottom:1px solid var(--line);vertical-align:top;text-align:left}tr:last-child td{border-bottom:0}th{color:var(--mut);font-weight:600;font-size:.8rem}.end{text-align:right}
.scroll{overflow-x:auto}.when{white-space:nowrap;color:var(--mut)}.tool{font-weight:600;overflow-wrap:anywhere}.tool .chip{margin-left:6px}tr.broken td{background:var(--tint)}tr.broken td:first-child{box-shadow:inset 4px 0 0 var(--tone);color:var(--fg)}tr.broken .chip{border:1px solid var(--tone)}
code{color:var(--mut);font-size:.8em;overflow-wrap:anywhere}.keys{list-style:none;padding:0;margin:8px 0 0}.keys li{display:flex;flex-wrap:wrap;gap:4px 16px;justify-content:space-between;padding:8px 0;border-top:1px solid var(--line);overflow-wrap:anywhere}.print{font-size:.95rem;color:var(--fg);word-spacing:.15em}
ul{padding-left:20px;margin:8px 0}.limits li{margin:8px 0}.pairs td.ok,.pairs td.warn,.pairs td.bad{color:var(--tone)}.foot{text-align:right}
@media(max-width:600px){body{padding:12px 10px}.verdict{flex-direction:column;gap:10px;padding:16px}.verdict .headline{font-size:1.3rem}.card{padding:14px}.calls tr{display:flex;flex-wrap:wrap;gap:4px 14px;border-bottom:1px solid var(--line);padding:10px 0}.calls tr.broken{background:var(--tint);box-shadow:inset 4px 0 0 var(--tone);padding-left:8px}.calls td{border:0;padding:0;background:none}.calls tr.broken td{background:none;box-shadow:none}.calls .when,.calls .tool{flex:1 0 100%}.calls tr:first-child{display:none}.calls td[data-l]::before{content:attr(data-l) " ";color:var(--mut);font-size:.8rem}}`;

/** Rows per receipt store in the HTML report. */
export const MAX_CALLS_SHOWN = 500;

export function renderHtml(o, pk) {
  const W = { VERIFIED: 'Verified', INVALID: 'Failed verification', UNVERIFIABLE: 'Could not be verified', LEGACY_UNSIGNED: 'Unsigned (legacy)' };
  const KIND = { SWARM_RUN: 'Agent run', AGENT_SESSION: 'Browsing session', EVIDENCE_RECORD: 'Decision record', DISCLOSURE_COMMITMENT: 'Disclosed record set', ACADEMY_OUTCOME: 'External execution record', TOOL_RECEIPTS: 'Tool-call receipts' };
  const LINK = {
    LINKED: 'Linked: both sides name the same decision in signed bytes',
    EQUALITY_UNVERIFIED: 'Names match, but a side did not verify, so this proves nothing',
    UNLINKED: 'Not linked: nothing in the signed bytes connects them',
    DECLARED_ONLY: 'Declared by the operator only. Not proven',
    CONTRADICTED: 'Contradiction: the records disagree',
    CHAIN_ADJACENT: 'Adjacent in the signed hash chain. This orders them; it does not show they are about the same action',
  };
  const GAP = {
    COVERAGE_UNPROVEN: 'Completeness is not proven. A signed record shows what is included, never that nothing else happened.',
    NO_EXECUTION_OUTCOME: 'The run has no recorded action. A refused action writes no evidence record, so refusals are not visible in this trace.',
    RECEIPT_PENDING: 'Execution receipts are not closed. We cannot show the side effect itself was observed.',
    MEMBER_NOT_VERIFIED: 'At least one record did not verify.',
    UNSIGNED_LEGACY_MEMBER: 'At least one record is an unsigned legacy record.',
    TENANT_MISMATCH: 'Records name different tenants.',
    ENVIRONMENT_MISMATCH: 'Records name different environments (for example production and dev).',
    MEMBER_UNLINKED: 'At least one pair of records has no proven connection.',
    NO_STRIX_EXECUTION_RECEIPT: 'No Strix execution receipt exists for the external record. Another system executed it under its own authority.',
    OUTCOME_NOT_SIGNED: 'The reported outcome is stored beside the signed record, not inside it. It says where to look, not what happened at the processor.',
    SYNC_COPY_DIFFERS: 'The copy synchronized into Strix differs from the original.',
    DUPLICATE_EVIDENCE: 'The same signed records were presented more than once. They count once, whatever names they are given.',
    OUTCOME_CONTRADICTED: 'The same record is presented with different outcomes.',
    CHAIN_FORKED: 'Two verified records both claim to directly follow the same record. One chain cannot contain both.',
    UNSIGNED_CONTEXT_PRESENT: 'Telemetry is shown beside the records. Nobody signed it, and it proves nothing.',
    KEYS_FROM_PACK: 'The public keys came with the pack, so its author chose the keys that verify it. Supply your own copy to settle this.',
    RECORDS_MISSING: 'An issuer signed a count of its records that is higher than what is presented. Ask for the missing records.',
    CHECKPOINT_CONTRADICTED: 'An issuer signed a count of its records that the presented chain cannot match.',
    CHECKPOINT_NOT_ESTABLISHED: 'A signed count of records was included but could not be used, usually because you have not accepted its issuer.',
    CALLER_NOT_PRESENTED: 'An issuer signed that an action was called by a record that is not presented.',
    TELEMETRY_CALLS_WITHOUT_RECORD: 'Telemetry reports tool calls that match no presented record. It is unsigned, so this is a reason to look, not a finding.',
    DECIDED_BY_OWN_GATEWAY: 'The tool-call decisions were made and signed by a gateway its operator runs, with a key kept where it runs. Whoever controls that machine could have written a different history. Hosted Strix did not decide them.',
    CALL_WITHOUT_OUTCOME: 'At least one call was allowed and has no signed outcome. Allowed does not mean it ran.',
    CALL_OUTCOME_UNKNOWN: 'At least one call ended without an answer. It may have taken effect. Check the system it was aimed at.',
    KEY_CHANGE_NOT_EXPLAINED: 'The signing key changes partway through a receipt store with no valid rotation record.',
    CONTEXT_FIELDS_UNBOUND: 'Reason, source and actor email are not bound to the signed hash.',
    AUTHORIZATION_NOT_ESTABLISHED: 'For at least one execution, authorization is not independently established.',
    AUTHORIZATION_UNVERIFIED_OR_CONTRADICTORY: 'For at least one execution, the record or its authorization failed verification or the presented facts contradict.',
  };
  const cls = (v) => (v === 'VERIFIED' || v === 'LINKED' ? 'ok' : v === 'INVALID' || v === 'CONTRADICTED' ? 'bad' : 'warn');
  const chip = (tone, text) => `<span class="chip ${tone}">${text}</span>`;
  const rows = o.members.map((m) => `<tr><td>${esc(KIND[m.kind] ?? m.kind)}</td><td class="end">${chip(cls(m.verdict), esc(W[m.verdict] ?? m.verdict))}</td></tr>`).join('');
  const linkText = o.links.map((l) => `<tr><td>${esc(KIND[l.a])} \u2194 ${esc(KIND[l.b])}</td><td class="${cls(l.state)}">${esc(LINK[l.state] ?? l.state)}</td></tr>`);
  const lrows = o.links.length
    ? [...new Set(linkText)].map((t) => (linkText.filter((x) => x === t).length > 1 ? t.replace('</td>', ` (${linkText.filter((x) => x === t).length} pairs)</td>`) : t)).join('')
    : '<tr><td colspan="2">No pair of records to link.</td></tr>';
  const grows = o.gapCodes.map((g) => `<li>${esc(GAP[g] ?? g)} <code>${esc(g)}</code></li>`).join('');
  const AC = {
    STRIX_AUTHORIZED: 'Authorized through Strix: a verified Strix decision record is presented and joined',
    EXTERNALLY_AUTHORIZED_VERIFIED: 'Authorized by a registered external issuer, verified and bound to this record by a signed field',
    REPORTED_AUTHORIZATION_UNESTABLISHED: 'Execution is recorded, but its authorization is not independently established',
    UNVERIFIED_OR_CONTRADICTORY: 'The record or its authorization failed verification, or the presented facts contradict',
  };
  const arows = (o.authorization ?? []).length
    ? o.authorization.map((a) => `<tr><td>${esc(KIND[a.kind] ?? a.kind)} ${esc(a.memberId)}</td><td class="${a.class === 'UNVERIFIED_OR_CONTRADICTORY' ? 'bad' : a.class === 'REPORTED_AUTHORIZATION_UNESTABLISHED' ? 'warn' : 'ok'}">${esc(AC[a.class] ?? a.class)}${a.reasons.length ? ` <code>${esc(a.reasons.join(', '))}</code>` : ''}</td></tr>`).join('')
    : '<tr><td colspan="2">No execution record to classify.</td></tr>';
  const crows = (o.coverage ?? []).map((c) => `<li>Records ${esc(c.fromId)} to ${esc(c.toId)} are ${c.records} consecutive entries of one signed chain, so none is missing between them. Nothing is known about what came before, after or outside.</li>`).join('');
  const CP = {
    ALL_PRESENT_TO_HEAD: 'Every record it counted is presented, up to the moment it signed',
    RECORDS_MISSING: 'Records are missing',
    HEAD_NOT_PRESENTED: 'Its latest record is not presented',
    CONTRADICTED: 'The count cannot match the presented records',
    NOT_ESTABLISHED: 'Not used',
  };
  const prows = [
    ...(o.checkpoints ?? []).map((c) => `<li><strong>${esc(c.issuerId)}</strong>: ${esc(CP[c.state] ?? c.state)}${c.statedRecords === null ? '' : ` (${c.presentedRecords} presented, ${c.statedRecords} counted, signed ${esc(c.issuedAt)})`}${c.reasons.length ? ` <code>${esc(c.reasons.join(', '))}</code>` : ''}. The count is the issuer's own statement.</li>`),
    ...(o.callers ?? []).map((c) => `<li>Record ${esc(c.memberId)} was called by ${c.calledBy === null ? 'a record that is not presented' : `record ${esc(c.calledBy)}`}, according to ${esc(c.issuerId)}. The calling system did not confirm it.</li>`),
  ].join('');
  const trows = (o.unsignedContext ?? [])
    .flatMap((c) => c.spans.map((s) => {
      const a = s.attributes;
      const what = [a['gen_ai.operation.name'], a['gen_ai.tool.name'] ?? a['gen_ai.agent.name'] ?? a['gen_ai.agent.id'] ?? a['gen_ai.request.model']].filter(Boolean).join(' ') || 'unnamed span';
      return `<tr><td>${esc(s.startedAt)}</td><td>${esc(what)}${s.claimsRecord ? ` <code>claims record ${esc(s.claimsRecord)}${s.claimedRecordPresented ? '' : ' (not presented)'}</code>` : ''}</td></tr>`;
    }))
    .join('');
  const OUT = { SUCCEEDED: 'Succeeded', FAILED: 'Failed', UNKNOWN: 'Unknown: it may have taken effect', NOT_RECORDED: 'No outcome recorded', NOT_RUN: 'Not run', NOT_KNOWN: 'Not known', NOT_USABLE: 'An outcome is present and did not verify' };
  const WHY = {
    STORE_EMPTY: 'There are no receipts.',
    RECEIPT_SIGNATURE_INVALID: 'A receipt was changed after it was signed, or the key given is not the one that signed it.',
    RECEIPT_UNSIGNED: 'A receipt has no signature.',
    RECEIPT_UNREADABLE: 'A receipt could not be read.',
    KEY_NOT_FOUND: 'The public key for some records was not supplied, so they could not be checked. That is not a sign of tampering.',
    CHAIN_BROKEN: 'The chain of receipts is broken: some were removed, reordered, changed or damaged, or two gateways wrote to this store at once.',
    OUTCOME_INVALID: 'An outcome does not match its signature or the call it names.',
    OUTCOME_UNSIGNED: 'An outcome has no signature.',
    OUTCOME_UNREADABLE: 'An outcome could not be read.',
    OUTCOME_WITHOUT_RECEIPT: 'A signed outcome names a call whose receipt is not here: it was removed, or its line is damaged.',
    OUTCOME_SIGNED_BY_ANOTHER_KEY: 'An outcome was signed with a different key than the call it describes. Someone else may have written it.',
    KEY_CHANGE_NOT_EXPLAINED: 'The signing key changes partway through and nothing signed explains why. The later records may not be from the same gateway.',
    OUTCOME_REPEATED: 'More than one outcome claims the same call.',
    KEY_ROTATION_INVALID: 'A key change record does not verify or names a receipt that is not here.',
    KEY_ROTATION_UNREADABLE: 'A key change record could not be read.',
  };
  const tools = (o.toolReceipts ?? [])
    .map((t) => {
      const n = t.counts;
      const shown = t.calls.slice(-MAX_CALLS_SHOWN);
      const body = shown
        .map((c) => {
          const decisionTone = c.decision === 'ALLOW' ? 'plain' : 'warn';
          const outcomeTone = c.outcome === 'NOT_USABLE' ? 'bad' : ['UNKNOWN', 'NOT_RECORDED', 'FAILED'].includes(c.outcome) ? 'warn' : c.outcome === 'SUCCEEDED' ? 'ok' : 'plain';
          const broken = c.verdict === 'VERIFIED' ? '' : ` class="broken ${cls(c.verdict)}"`;
          return `<tr${broken}><td class="when">${esc(when(c.at))}</td><td class="tool">${esc(c.capability)}${c.verdict === 'VERIFIED' ? '' : ` ${chip(cls(c.verdict), esc(W[c.verdict] ?? c.verdict))}`}</td><td data-l="Decision">${chip(decisionTone, { ALLOW: 'Allowed', DENY: 'Refused' }[c.decision] ?? 'Unreadable')}</td><td data-l="Outcome">${chip(outcomeTone, esc(OUT[c.outcome] ?? c.outcome))}${c.errorCode ? ` <code>${esc(c.errorCode)}</code>` : ''}</td></tr>`;
        })
        .join('');
      const tile = (v, label, tone = '') => `<div class="tile ${v && tone ? tone : ''}"><b>${esc(v)}</b><span>${label}</span></div>`;
      const trusted = t.verdict === 'VERIFIED';
      return `<section class="card"><h3>${esc(t.server || t.memberId)}: ${chip(cls(t.verdict), esc(W[t.verdict] ?? t.verdict))}</h3>${t.server ? '<p class="note">The sender chose this name. It is not signed.</p>' : ''}
${t.reasons.length ? `<ul class="reasons ${cls(t.verdict)}">${t.reasons.map((w) => `<li>${esc(WHY[w] ?? w)} <code>${esc(w)}</code></li>`).join('')}</ul>` : ''}<div class="tiles${trusted ? '' : ' doubt'}">${tile(n.calls, 'calls')}${tile(n.allowed, 'allowed')}${tile(n.refused, 'refused', 'warn')}${tile(n.succeeded, 'succeeded', 'ok')}${tile(n.failed, 'failed', 'warn')}${tile(n.unknown, 'unknown', 'warn')}${tile(n.notRecorded, 'no outcome', 'warn')}${n.unreadable ? tile(n.unreadable, 'unreadable', 'bad') : ''}</div><p class="note">${n.calls} call(s): ${n.allowed} allowed, ${n.refused} refused${n.unreadable ? `, ${n.unreadable} unreadable` : ''}. Of those allowed, ${n.succeeded} succeeded, ${n.failed} failed, ${n.unknown} unknown, ${n.notRecorded} with no outcome.${trusted ? ' The chain is unbroken from its first receipt. The newest receipts could have been removed together with their outcomes, and this check could not tell.' : ' <strong>Do not rely on these counts.</strong>'}</p>
${shown.length < t.calls.length ? `<p class="note">The newest ${shown.length} are listed. The JSON output has all ${t.calls.length}.</p>` : ''}<div class="scroll"><table class="calls"><tr><th scope="col">Signed at (UTC)</th><th scope="col">Tool</th><th scope="col">Decision</th><th scope="col">Outcome</th></tr>${body}</table></div></section>`;
    })
    .join('');
  const tcount = (o.unsignedContext ?? []).reduce((n, c) => n + c.droppedAttributes, 0);
  const contra = o.links.filter((l) => l.state === 'CONTRADICTED').length;
  const shortBy = checkpointWarning(o);
  const failed = o.members.filter((m) => m.verdict === 'INVALID').length;
  const unsure = o.members.length - failed - o.members.filter((m) => m.verdict === 'VERIFIED').length;
  const bad = [
    !o.members.length && 'There are no records in it.',
    failed && `${failed} of ${o.members.length} record set(s) failed verification.`,
    unsure && `${unsure} of ${o.members.length} record set(s) could not be verified.`,
    contra && `${contra} contradiction(s) between records.`,
  ].filter(Boolean).join(' ');
  const keys = (o.trust?.fingerprints ?? []).slice(0, 50).map((k) => `<li><span>${esc(k.kid)}</span><code class="print">${esc(k.fingerprint)}</code></li>`).join('');
  const tone = failed || contra || shortBy ? 'bad' : bad ? 'warn' : 'ok';
  const mark = { ok: '<path d="M7 12.5l3.2 3.2L17 9"/>', warn: '<path d="M12 7v6M12 16.6v.1"/>', bad: '<path d="M8 8l8 8M16 8l-8 8"/>' }[tone];
  const first = (o.toolReceipts ?? []).flatMap((t) => t.calls).find((c) => c.verdict !== 'VERIFIED');
  const section = (title, inner) => `<section class="card"><h2>${title}</h2>${inner}</section>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Strix Trace report</title>
<style>${REPORT_CSS}</style></head><body><main>
<header class="verdict ${tone}"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="11"/>${mark}</svg><div><h1>Trace report</h1><p class="label">${esc(pk.label ?? '')}</p>
<p class="headline">${bad ? '<strong>Do not rely on this report.</strong>' : `<strong>Every record here checks out.</strong>`}</p>${bad ? `<p>${bad} Ask the sender for a new report made from the original records, and ask what happened to these.</p>` : ''}${shortBy ? `<p><strong>${esc(shortBy)}</strong></p>` : ''}${first ? `<p class="first">First call ${first.verdict === 'INVALID' ? 'that failed verification' : 'that could not be verified'}: <strong>${esc(first.capability)}</strong>, dated ${esc(when(first.at))} UTC. ${first.verdict === 'INVALID' ? 'What that record says cannot be trusted.' : 'What that record says is not established.'}</p>` : ''}</div></header>
<div class="caveat"><p>This shows whether the records were changed and how they connect. It does not show that the actions were right.${o.trust?.issuers === 'PACK_NOT_USED' ? ' The pack also came with its own list of accepted issuers. That list was not used: only the person checking can choose whom to accept.' : ''}</p><p><strong>If someone sent you this page, do not take its word for it.</strong> Check the original records with a checker you got yourself.</p></div>
${section('Records', `<table>${rows}</table>`)}
${tools ? `<h2 class="group">Tool calls</h2>${tools}` : ''}
${section('Signed with', `<p class="note">${o.trust?.keys === 'READER' ? 'Keys supplied by the person who ran this check.' : 'Keys that came with the records. Ask the signer for the fingerprint another way, such as by phone, and compare.'}</p><ul class="keys">${keys || '<li>No key was given.</li>'}</ul>`)}
${o.links.length || !tools ? section('Connections', `<table class="pairs">${lrows}</table>`) : ''}
${(o.authorization ?? []).length || !tools ? section('Where authorization comes from', `<table class="pairs">${arows}</table>`) : ''}
${crows ? section('What the chain covers', `<ul>${crows}</ul>`) : ''}
${prows ? section('What the issuers state', `<ul>${prows}</ul>`) : ''}
${(o.unsignedContext ?? []).length ? section('Telemetry (not signed)', `<p class="note">Reported by the agent's own tooling. It is not evidence and changed nothing above. ${tcount} other attribute(s) were left out.</p><table>${trows}</table>`) : ''}
${section('What is missing or limited', `<ul class="limits">${grows}</ul>`)}
${pk.provenance ? section('How this was collected', `<p>${esc(pk.provenance)}</p><p class="note">Operator statement. It is not verified by this report.</p>`) : ''}
<p class="foot"><code>completeness: ${esc(o.completeness)}</code></p></main></body></html>`;
}

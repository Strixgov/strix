#!/usr/bin/env node
/**
 * trace-attest — put a trace verification result in a standard signed envelope.
 *
 *   node scripts/trace-attest.mjs keygen <dir>
 *   node scripts/trace-attest.mjs create <pack-dir> --out <file> [--key <private.pem>] [--jwks <keys.json>] [--registry <issuers.json>]
 *   node scripts/trace-attest.mjs verify <file> --pack <pack-dir> [--pub <public.pem>] [--jwks <keys.json>] [--registry <issuers.json>]
 *
 * Contract: docs/architecture/strix-traces-v1.md §13. The envelope is DSSE; the
 * content is an in-toto Statement whose subjects are the pack's files.
 *
 * WHO SIGNS. Whoever ran the verifier, with their own key. It is a statement by
 * that key holder ("I ran this check on these bytes and got this result"), not
 * by Strix, and it does not make the pack a Strix-signed grouping. A key that
 * appears in the pack's own key set is refused, so a Strix signing key cannot be
 * used by accident.
 *
 * `verify` never takes the statement's word: it re-hashes the files and runs the
 * verifier again, and reports the signature, the files and the result apart.
 *
 * --jwks and --registry are the checker's own keys and accepted issuers, as in
 * verify-trace. Their hashes go into the statement, so a result reached with them
 * says so; `verify` needs the same files to repeat it.
 *
 * Exit: 0 signature, files and result all check · 1 something failed ·
 *       2 usage · 3 not established (unsigned, or no public key supplied).
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { keyFingerprint, openEnvelope, signEnvelope, STATEMENT_TYPE } from './lib/dsse.mjs';
import { readKeyFile, readPackFolder } from './lib/read-pack.mjs';
import { sha, TracePackError, verifyTrace } from './lib/verify-trace-core.mjs';

/** An identifier for the predicate shape. Nothing is published at this address yet. */
export const PREDICATE_TYPE = 'https://www.strixgov.com/attestations/trace-verification/v0.1';

const [cmd, target, ...rest] = process.argv.slice(2);
const usage = (m, code = 2) => {
  if (m) console.error(`trace-attest: ${m}`);
  console[code ? 'error' : 'log']((globalThis.__strixCommand ? `Usage: ${globalThis.__strixCommand}` : 'Usage: trace-attest.mjs') + ' keygen <dir> | create <pack-dir> --out <file> [--key <pem>] | verify <file> --pack <dir> [--pub <pem>]   (create and verify also take [--jwks <file>] [--registry <file>])');
  process.exit(code);
};
const fail = (m) => {
  console.error(`trace-attest: ${m}`);
  process.exit(1);
};
if (process.argv.includes('--help')) usage(null, 0);
const FLAGS = { keygen: [], create: ['--out', '--key', '--jwks', '--registry'], verify: ['--pack', '--pub', '--jwks', '--registry'] };
if (!FLAGS[cmd] || !target || target.startsWith('--')) usage();
const opt = {};
for (let i = 0; i < rest.length; i += 2) {
  if (!FLAGS[cmd].includes(rest[i]) || !rest[i + 1] || rest[i + 1].startsWith('--')) usage(`unexpected ${rest[i]}`);
  opt[rest[i].slice(2)] = rest[i + 1];
}

async function check(dir) {
  const { packBytes, pack, bytes } = readPackFolder(dir);
  const reader = {};
  const readerInputs = {};
  for (const n of ['jwks', 'registry']) {
    if (!opt[n]) continue;
    const raw = readFileSync(opt[n]);
    reader[n] = n === 'jwks' ? readKeyFile(opt[n]) : JSON.parse(raw);
    readerInputs[n] = { sha256: sha(raw) };
  }
  const { out } = await verifyTrace({ pack, bytes, reader });
  const subject = [{ name: 'trace-pack.json', digest: { sha256: sha(packBytes) } }, ...Object.values(pack.files ?? {}).map((f) => ({ name: f.path, digest: { sha256: f.sha256 } }))].sort((a, b) => (a.name < b.name ? -1 : 1));
  return { bytes: { ...bytes, readerJwks: reader.jwks }, out, subject, readerInputs };
}

try {
  if (cmd === 'keygen') {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    mkdirSync(target, { recursive: true });
    writeFileSync(join(target, 'trace-attest-private.pem'), privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600, flag: 'wx' });
    writeFileSync(join(target, 'trace-attest-public.pem'), publicKey.export({ type: 'spki', format: 'pem' }), { flag: 'wx' });
    console.log(`New key ${keyFingerprint(publicKey)}. Keep the private file private; give readers the public file another way than with the attestation.`);
  } else if (cmd === 'create') {
    if (!opt.out) usage('--out is required');
    const { bytes, out, subject, readerInputs } = await check(target);
    let key = null;
    let keyid;
    if (opt.key) {
      key = createPrivateKey(readFileSync(opt.key));
      if (key.asymmetricKeyType !== 'ed25519') fail('the key must be Ed25519');
      const pub = createPublicKey(key);
      const x = pub.export({ format: 'jwk' }).x;
      const inPack = [bytes.jwks, bytes.agentSessionJwks, bytes.readerJwks].flatMap((j) => j?.keys ?? []).some((k) => k.x === x);
      if (inPack) fail('this key also signed records in the pack. Use your own key: this statement is yours, not the issuer’s');
      keyid = keyFingerprint(pub);
    }
    const statement = {
      _type: STATEMENT_TYPE,
      subject,
      predicateType: PREDICATE_TYPE,
      predicate: {
        verifier: { id: 'strix-platform/scripts/verify-trace.mjs' },
        proves: 'SIGNER_REPORTS_THIS_VERIFICATION_RESULT_ONLY',
        timeVerified: new Date().toISOString(),
        timeBasis: 'SIGNER_CLOCK',
        readerInputs,
        result: out,
      },
    };
    writeFileSync(opt.out, JSON.stringify(signEnvelope(statement, key, keyid), null, 2) + '\n');
    console.log(key ? `Signed by ${keyid}: ${opt.out}` : `Written UNSIGNED (no --key): ${opt.out}`);
  } else {
    if (!opt.pack) usage('--pack is required');
    const pub = opt.pub ? createPublicKey(readFileSync(opt.pub)) : null;
    const { signature, statement } = openEnvelope(JSON.parse(readFileSync(target, 'utf8')), pub);
    if (statement.predicateType !== PREDICATE_TYPE) fail(`unknown predicate type ${statement.predicateType}`);
    const now = await check(opt.pack);
    const files = isDeepStrictEqual(statement.subject, now.subject) ? 'MATCH' : 'DIFFER';
    // JSON round-trip: the statement went through JSON, so compare like with like.
    const inputs = isDeepStrictEqual(statement.predicate?.readerInputs ?? {}, now.readerInputs);
    const result = inputs && isDeepStrictEqual(statement.predicate?.result, JSON.parse(JSON.stringify(now.out))) ? 'REPRODUCED' : 'NOT REPRODUCED';
    console.log(`  signature: ${signature}${pub ? ` (key ${keyFingerprint(pub)})` : ''}`);
    console.log(`  files:     ${files}`);
    console.log(`  result:    ${result}`);
    if (!inputs) console.log('  The statement was made with other keys or accepted issuers than the ones given here. Pass the same --jwks and --registry files.');
    console.log('  This shows who reported the result and that it can be repeated. Completeness: NOT PROVEN.');
    process.exitCode = signature === 'INVALID' || files === 'DIFFER' || result !== 'REPRODUCED' ? 1 : signature === 'VERIFIED' ? 0 : 3;
  }
} catch (e) {
  if (e instanceof TracePackError || e instanceof SyntaxError || e.code || e.message?.startsWith('not ') || e.message?.startsWith('payloadType')) fail(e.message);
  throw e;
}

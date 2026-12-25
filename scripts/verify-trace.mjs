#!/usr/bin/env node
/**
 * verify-trace — independent re-verification of one or more Strix Trace packs.
 *
 *   node scripts/verify-trace.mjs <pack-dir> [more-pack-dirs…] [--json] [--html out.html] [--otlp out.json]
 *        [--jwks your-keys.json] [--registry your-issuers.json]
 *
 * --jwks replaces the pack's keys with yours. --registry is your list of accepted
 * issuers; a list inside the pack is never used. An external issuer counts only
 * when you give both.
 *
 * Contract: docs/architecture/strix-traces-v1.md §6. The verification itself is
 * scripts/lib/verify-trace-core.mjs, which shares ZERO code with the product view.
 *
 * With several packs, --json prints one JSON line per pack, each pack's result
 * is independent, and the exit code is the worst one. Nothing is cached between
 * runs: a stored verdict is the thing this tool exists not to trust.
 *
 * Exit codes: 0 every presented member VERIFIED and no link CONTRADICTED ·
 *             1 a pack file does not match its recorded hash (or unreadable) ·
 *             3 anything else (a member is not VERIFIED, or a link is
 *               CONTRADICTED). 2 = usage. Severity for several packs: 1 > 3 > 0.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { exitCodeFor, plain, renderHtml, TracePackError, verifyTrace } from './lib/verify-trace-core.mjs';
import { readKeyFile, readPackFolder } from './lib/read-pack.mjs';
import { traceToOtlp } from './lib/trace-otlp.mjs';

/** The package calls this tool under its own name. */
const ME = globalThis.__strixCommand ?? 'verify-trace';
const PER_PACK = ['--html', '--otlp'];
const VALUE_FLAGS = [...PER_PACK, '--jwks', '--registry'];
const args = process.argv.slice(2);
const dirs = args.filter((a, i) => !a.startsWith('--') && !VALUE_FLAGS.includes(args[i - 1]));
const valueOf = (f) => (args.includes(f) ? args[args.indexOf(f) + 1] : null);
const asJson = args.includes('--json');
const usage = (m, code = 2) => {
  if (m) console.error(`${ME}: ${m}`);
  console[code ? 'error' : 'log'](`Usage: ${globalThis.__strixCommand ?? 'node scripts/verify-trace.mjs'} <pack-dir> [more-pack-dirs…] [--json] [--html out.html] [--otlp out.json] [--jwks keys.json] [--registry issuers.json]`);
  process.exit(code);
};
if (args.includes('--help')) usage(null, 0);
const unknown = args.filter((a) => a.startsWith('--') && a !== '--json' && !VALUE_FLAGS.includes(a));
if (unknown.length) usage(`unknown option ${unknown[0]}`);
if (!dirs.length) usage();
for (const f of VALUE_FLAGS) {
  if (!args.includes(f)) continue;
  if (!valueOf(f) || valueOf(f).startsWith('--')) usage(`${f} needs a file name`);
  if (dirs.length > 1 && PER_PACK.includes(f)) usage(`${f} works on one pack at a time`);
}

const readerFile = (f) => {
  if (!valueOf(f)) return undefined;
  try {
    return JSON.parse(readFileSync(valueOf(f), 'utf8'));
  } catch (e) {
    return usage(`${f}: ${e.message}`);
  }
};
let mine;
try {
  mine = valueOf('--jwks') ? readKeyFile(valueOf('--jwks')) : undefined;
} catch (e) {
  usage(`--jwks: ${e.message}`);
}
const reader = { jwks: mine, registry: readerFile('--registry') };

const codes = [];
for (const dir of dirs) {
  try {
    const { pack, bytes } = readPackFolder(dir);
    const { out, members, notes } = await verifyTrace({ pack, bytes, reader });
    for (const n of notes) console.error(`${ME}: ${plain(n)}`);
    if (valueOf('--html')) writeFileSync(valueOf('--html'), renderHtml(out, pack));
    if (valueOf('--otlp')) writeFileSync(valueOf('--otlp'), JSON.stringify(traceToOtlp({ pack, out, members, bytes }), null, 2) + '\n');
    if (asJson) console.log(dirs.length > 1 ? JSON.stringify({ pack: dir, ...out }) : JSON.stringify(out, null, 2));
    else printText(out, pack, dir);
    codes.push(exitCodeFor(out));
  } catch (e) {
    const known = e instanceof TracePackError || typeof e?.code === 'string';
    if (!known) throw e;
    console.error(`${ME}: ${plain(e.message)}`);
    if (asJson && dirs.length > 1) console.log(JSON.stringify({ pack: dir, error: e.message }));
    codes.push(1);
  }
}
process.exitCode = codes.includes(1) ? 1 : codes.includes(3) ? 3 : 0;

function printText(out, pack, dir) {
  const console = { log: (line) => globalThis.console.log(plain(line)) };
  console.log(`${ME} — ${pack.label ?? dir}`);
  console.log(`  keys: ${out.trust.keys === 'READER' ? 'yours' : 'from the pack (compare the fingerprint with one you got from the signer another way)'}; accepted issuers: ${{ READER: 'yours', PACK_NOT_USED: 'none (the pack’s own list is not used)', NONE: 'none' }[out.trust.issuers]}`);
  for (const k of out.trust.fingerprints) console.log(`  key ${k.kid}: ${k.fingerprint}`);
  for (const m of out.members) console.log(`  ${m.kind.padEnd(22)} ${m.verdict}`);
  for (const l of out.links) console.log(`  link ${l.a} <-> ${l.b}: ${l.state}`);
  for (const a of out.authorization) console.log(`  authorization ${a.kind} ${a.memberId}: ${a.class}${a.reasons.length ? ` (${a.reasons.join(', ')})` : ''}`);
  for (const t of out.toolReceipts ?? []) {
    const n = t.counts;
    console.log(`  tool calls ${t.server || t.memberId}: ${n.calls} (${n.allowed} allowed, ${n.refused} refused${n.unreadable ? `, ${n.unreadable} unreadable` : ''}; ${n.succeeded} succeeded, ${n.failed} failed, ${n.unknown} unknown, ${n.notRecorded} with no outcome)${t.reasons.length ? ` — ${t.reasons.join(', ')}` : ''}`);
  }
  for (const c of out.coverage ?? []) console.log(`  coverage: records ${c.fromId} to ${c.toId} are ${c.records} consecutive entries of one signed chain; nothing is known before, after or outside it`);
  for (const c of out.checkpoints ?? []) console.log(`  checkpoint ${c.issuerId}: ${c.state}${c.reasons.length ? ` (${c.reasons.join(', ')})` : ` (${c.presentedRecords} of ${c.statedRecords} records)`}`);
  for (const c of out.callers ?? []) console.log(`  record ${c.memberId} called by ${c.calledBy ?? 'a record not presented'} (stated by ${c.issuerId} only)`);
  for (const u of out.unsignedContext ?? []) console.log(`  unsigned telemetry: ${u.spanCount} span(s), ${u.unreadableSpans} unreadable, ${u.droppedAttributes} attribute(s) left out; not evidence`);
  if (!out.members.length) console.log('  There are no records to check here. That is not a pass.');
  console.log(`  gaps: ${out.gapCodes.join(', ')}`);
  console.log('  Completeness: NOT PROVEN (a signed root proves inclusion, never that nothing else happened)');
}

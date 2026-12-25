/**
 * strix-traces — a report from the receipts a Strix gateway already wrote.
 * Nothing here signs a receipt, changes a store, or uses the network.
 */
import { constants, copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { exitCodeFor, fingerprint, plain, renderHtml, sha, TracePackError, verifyTrace } from '../../../scripts/lib/verify-trace-core.mjs';
import { readPackFolder } from '../../../scripts/lib/read-pack.mjs';
import { reduceOtlp } from '../../../scripts/lib/trace-otlp.mjs';
import { COMPARE_OK, compareStores, storesIn } from './compare.mjs';
import { defaultRoots, findStores, publicOnly, readStore, serverName, storesAt } from './stores.mjs';

const VERSION = __VERSION__;
const HELP = `strix-traces ${VERSION}
Turn the signed receipts of a Strix Guard or MCP Proxy into a report another person can check.

  strix-traces report [--store <folder>]... [--only <server>]... [--out <folder>] [--title <text>]
                      [--keys <public-jwk.json>]... [--telemetry <otlp.json>]
      Read the receipt stores on this machine (or the folders you name) and write a
      report folder. Send the whole folder.
        --only       include just this server's store (the name "stores" prints)
        --title      the heading of the report
        --keys       a public key kept somewhere else than beside the receipts
        --telemetry  an OpenTelemetry trace file, to find calls that have no receipt
  strix-traces check <folder> [--jwks <keys.json>] [--json] [--html <file>] [--otlp <file>]
      Check a report folder someone sent you. Use --jwks with a key you got from them separately.
        --json   print the full result    --html   write your own copy of the report
        --otlp   write the calls as OpenTelemetry spans, for a tracing tool
  strix-traces compare <earlier-folder> <later-folder>
      Show whether anything in the earlier folder was removed or changed since.
  strix-traces demo [--out <folder>]
      Three reports from invented data: an original, one with an edited record, and one
      with records cut off. No setup needed.
  strix-traces checker [--out <file.html>]
      Write the offline checking page, to open in a browser or give to a colleague.
  strix-traces stores
      List the receipt stores found on this machine.
  strix-traces keys <folder>
      Show the fingerprint of each public key in a report folder.

  strix-traces attest ...    Sign or check a statement that you ran the check (attest --help)
  strix-traces issuer ...    Tools for another system that signs its own authorizations (issuer --help)

Exit codes: 0 checked out, 1 could not be used, 2 wrong command, 3 a record failed or could not be checked.
Works offline. report, check and compare never read a private key.`;

class Usage extends Error {}
/** Names in a pack are someone else's text: line by line, with control characters shown instead of obeyed. */
const lines = (x) => String(x).split('\n').map(plain).join('\n');
const say = (x) => console.log(lines(x));
const warn = (x) => console.error(lines(`strix-traces: ${x}`));

function options(args, spec) {
  const o = { _: [] };
  for (const [k, many] of Object.entries(spec)) o[k] = many ? [] : null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (!a.startsWith('--')) {
      o._.push(a);
      continue;
    }
    const k = a.slice(2);
    if (!(k in spec)) throw new Usage(`unknown option ${a}`);
    const v = args[++i];
    if (v === undefined || v.startsWith('--')) throw new Usage(`${a} needs a value`);
    if (spec[k]) o[k].push(v);
    else if (o[k] !== null) throw new Usage(`${a} was given twice`);
    else o[k] = v;
  }
  return o;
}
const readJson = (f) => {
  try {
    return JSON.parse(readFileSync(f, 'utf8'));
  } catch (e) {
    throw new TracePackError(`${f}: ${e.message}`);
  }
};

const COUNT = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
function summary(t) {
  const n = t.counts;
  const word = { VERIFIED: 'all verified', INVALID: 'FAILED VERIFICATION', UNVERIFIABLE: 'could not be verified' }[t.verdict];
  return `${t.server || t.memberId}: ${COUNT(n.calls, 'call')}, ${word}${t.reasons.length ? ` (${t.reasons.join(', ')})` : ''}
      ${n.allowed} allowed (${n.succeeded} succeeded, ${n.failed} failed, ${n.unknown} unknown, ${n.notRecorded} with no outcome), ${n.refused} refused${n.unreadable ? `, ${n.unreadable} unreadable` : ''}`;
}

async function report(args) {
  const o = options(args, { store: true, only: true, out: false, title: false, keys: true, telemetry: false });
  if (o._.length) throw new Usage(`unexpected ${o._[0]}`);
  const roots = defaultRoots();
  let dirs;
  try {
    dirs = o.store.length ? o.store.flatMap(storesAt) : findStores(roots);
  } catch (e) {
    throw e.code ? e : new TracePackError(e.message);
  }
  if (o.only.length) {
    const missing = o.only.filter((n) => !dirs.some((d) => serverName(d) === n));
    if (missing.length) throw new TracePackError(`no store named ${missing.join(', ')}. Found: ${dirs.map(serverName).join(', ') || 'none'}.`);
    dirs = dirs.filter((d) => o.only.includes(serverName(d)));
  }
  dirs = [...new Set(dirs)];
  if (!dirs.length) throw new TracePackError(`no receipts found. Looked in:\n${roots.map((r) => `  ${r}`).join('\n')}\nMake one governed tool call first, or name a folder with --store.`);

  const stores = dirs.map((d) => {
    try {
      return readStore(d, { keysGiven: o.keys.length > 0 });
    } catch (e) {
      throw e.code ? e : new TracePackError(e.message);
    }
  });
  for (const s of stores) for (const n of s.notes) warn(n);
  const extra = o.keys.flatMap((f) => {
    const j = readJson(f);
    try {
      return (Array.isArray(j.keys) ? j.keys : [j]).map(publicOnly);
    } catch (e) {
      throw new TracePackError(`${f}: ${e.message}`);
    }
  });
  const keys = [...new Map([...stores.flatMap((s) => s.keys), ...extra].map((k) => [`${k.kid} ${k.x}`, k])).values()];

  const now = new Date();
  const out = resolve(o.out ?? `strix-trace-${now.toISOString().slice(0, 19).replace(/[-:]/g, '').replace('T', '-')}`);
  if (existsSync(out) && readdirSync(out).length) throw new TracePackError(`${out} already has files in it. Choose another --out; nothing was written.`);
  mkdirSync(join(out, 'pack'), { recursive: true });
  const put = (name, text) => writeFileSync(join(out, name), text, { mode: 0o600 });
  const files = {};
  const add = (name, value) => {
    const text = `${JSON.stringify(value, null, 1)}\n`;
    put(join('pack', `${name}.json`), text);
    files[name] = { path: `${name}.json`, sha256: sha(text) };
  };
  add('jwks', { keys });
  stores.forEach((s, i) => add(`toolReceipts${i || ''}`, { server: s.server, receipts: [...s.receipts], outcomes: [...s.outcomes], snapshots: [...s.snapshots] }));
  if (o.telemetry) add('otelSpans', reduceOtlp(readJson(o.telemetry)));
  const leftOut = stores.reduce((n, s) => n + s.leftOut, 0);
  put(
    join('pack', 'trace-pack.json'),
    `${JSON.stringify({ packVersion: 1, collectedAt: now.toISOString(), label: o.title ?? `Tool calls: ${stores.map((s) => s.server).join(', ')}`, provenance: `Collected with strix-traces ${VERSION} at ${now.toISOString()} from ${COUNT(stores.length, 'receipt store')}. ${COUNT(leftOut, 'unsigned field')} (such as names and reasons) left out.`, files }, null, 1)}\n`,
  );

  const { pack, bytes } = readPackFolder(out);
  const r = await verifyTrace({ pack, bytes });
  put('report.html', renderHtml(r.out, pack));
  copyFileSync(fileURLToPath(new URL('./check.html', import.meta.url)), join(out, 'check.html'));
  put(
    'READ-ME-FIRST.txt',
    `pack/         The original signed records and the public keys. This is the evidence.
report.html   The same records as a page to read, made by the sender.
check.html    A page that checks the "pack" folder in your browser, offline.

1. Check the pack folder yourself. Use strix-traces, or a copy of check.html, that you
   got yourself. Everything in this folder came from the sender, check.html included.
2. Your check shows a key fingerprint. Ask the sender to read theirs to you another way,
   such as by phone. If they differ, someone else signed these records.
3. If the check fails, do not rely on the report. Ask for a new one made from the original
   records, and ask what happened to these.
4. Keep this folder. Compared with a later one, it can show that records were removed.

What this can show: these receipts were signed by that key, none was changed, and none
is missing between the first and the last one here.
What it cannot show: that newer receipts were not cut off, that every tool call went
through the gateway, or that a call had the effect it reported.
`,
  );

  say(`Wrote ${out}\n`);
  for (const t of r.out.toolReceipts) say(`  ${summary(t)}`);
  if (r.out.unsignedContext.some((c) => c.toolCallsWithoutRecord)) say(`\n  Telemetry names ${COUNT(r.out.unsignedContext.reduce((n, c) => n + c.toolCallsWithoutRecord, 0), 'call')} with no receipt here. Telemetry is not signed; look into it.`);
  const code = exitCodeFor(r.out);
  if (code) say('\nThis report does not pass. A problem named above is shown in it, and anyone who checks it will see the same.');
  say(`\nOpen:  ${join(out, 'report.html')}`);
  if (keys.length) say(`Tell the recipient your key fingerprint separately (not in the same message):\n${keys.map((k) => `  ${k.kid}  ${fingerprint(k)}`).join('\n')}`);
  say('\nTool names, times, decisions and error codes are in the folder. Arguments and results are not, only their hashes.\nA short or easily guessed value can be found from its hash by trying likely values, so choose who gets the folder.');
  return code;
}

function compare(args) {
  const o = options(args, {});
  if (o._.length !== 2) throw new Usage('compare needs two folders: the earlier one, then the later one');
  const [a, b] = o._.map(readPackFolder);
  const swapped = a.pack.collectedAt && b.pack.collectedAt && a.pack.collectedAt > b.pack.collectedAt;
  // Keys from both, the earlier ones first. The later folder cannot swap a key: its first
  // receipts must be the earlier ones, and a new key counts only with a rotation record the
  // old key signed.
  const jwks = { keys: [...(a.bytes.jwks?.keys ?? []), ...(b.bytes.jwks?.keys ?? [])] };
  if (swapped) warn('the first folder was made after the second. Give the older one first, or a removal will look like an addition.');
  return Promise.all([a, b].map((p) => verifyTrace({ pack: p.pack, bytes: { ...p.bytes, jwks } }))).then(([ra, rb]) => {
    let bad = false;
    let unchecked = false;
    for (const [name, r] of [['earlier', ra], ['later', rb]])
      for (const t of r.out.toolReceipts) {
        if (t.verdict !== 'VERIFIED') (unchecked = true), say(`The ${name} folder, ${summary(t)}`);
      }
    const rows = compareStores(storesIn(a.bytes), storesIn(b.bytes));
    if (!rows.length) throw new TracePackError('the earlier folder has no tool-call receipts');
    const TEXT = {
      SAME: 'nothing changed',
      EXTENDED: 'everything from before is still here, and new calls were added',
      OUTCOMES_ADDED: 'the same calls, and more of them now have an outcome',
      RECEIPTS_REMOVED: 'RECEIPTS WERE REMOVED',
      HISTORY_CHANGED: 'HISTORY WAS CHANGED',
      OUTCOMES_REMOVED_OR_CHANGED: 'OUTCOMES WERE REMOVED OR CHANGED',
      STORE_NOT_FOUND: 'THIS STORE IS NOT IN THE LATER FOLDER (removed, restarted or replaced)',
      NOT_ESTABLISHED: 'THE RECORDS THEMSELVES DO NOT CHECK OUT (see above), so matching copies prove nothing',
      NOTHING_TO_COMPARE: 'the earlier folder had no receipts here',
    };
    for (const r of rows) {
      // Two matching copies of a record that fails its check are not good news.
      if (unchecked && COMPARE_OK.includes(r.result)) (r.result = 'NOT_ESTABLISHED'), (bad = true);
      say(`${r.server}: ${TEXT[r.result]} (${r.before} before, ${r.after} after${r.at ? `; first difference at receipt ${r.at}` : ''}) ${r.result}`);
    }
    return bad || unchecked || swapped || rows.some((r) => !COMPARE_OK.includes(r.result)) ? 3 : 0;
  });
}

/** Pages in a folder came from its sender. Say so when they are not what this program would write. */
async function aboutPages(folder) {
  const theirs = (f) => (existsSync(join(folder, f)) ? readFileSync(join(folder, f), 'utf8') : null);
  const page = theirs('check.html');
  if (page !== null && page !== readFileSync(new URL('./check.html', import.meta.url), 'utf8'))
    warn('check.html in that folder is not the one this version writes. It may come from another version, or have been changed. Do not use it; the result above does not depend on it.');
  const shown = theirs('report.html');
  if (shown === null) return;
  const { pack, bytes } = readPackFolder(folder);
  if (shown !== renderHtml((await verifyTrace({ pack, bytes })).out, pack))
    warn('report.html in that folder is not what these records produce here. It may come from another version, or have been changed. Go by the result above; --html writes your own copy.');
}

/** Invented data, signed once with a key that no longer exists. Every copy says so. */
async function demo(args) {
  const o = options(args, { out: false });
  const out = resolve(o.out ?? 'strix-traces-demo');
  if (existsSync(out) && readdirSync(out).length) throw new TracePackError(`${out} already has files in it. Choose another --out; nothing was written.`);
  const src = fileURLToPath(new URL('../demo/store/', import.meta.url));
  const text = (f) => readFileSync(join(src, f), 'utf8');
  const store = (name, receipts, outcomes) => {
    const dir = join(out, 'stores', name, 'support-desk');
    mkdirSync(join(dir, 'keys'), { recursive: true });
    writeFileSync(join(dir, 'receipts.jsonl'), receipts);
    writeFileSync(join(dir, 'execution-outcomes.jsonl'), outcomes);
    writeFileSync(join(dir, 'keys', 'public-jwk.json'), text('keys/public-jwk.json'));
    return dir;
  };
  const rows = text('receipts.jsonl').trimEnd().split('\n');
  const ends = text('execution-outcomes.jsonl').trimEnd().split('\n');
  const all = (l) => l.map((x) => `${x}\n`).join('');
  const cases = [
    ['1-original', 'The records as the gateway wrote them', rows, ends],
    ['2-edited', 'A refused refund edited to look approved', rows.map((r, i) => (i === 4 ? r.replace('"decision":"DENY"', '"decision":"ALLOW"') : r)), ends],
    ['3-cut', 'The last four calls removed, with their outcomes', rows.slice(0, 3), ends.slice(0, 3)],
  ];
  say('SYNTHETIC DATA: an invented support agent, signed with a throwaway key.\n');
  const quiet = console.log;
  for (const [name, title, r, e] of cases) {
    const dir = store(name, all(r), all(e));
    console.log = () => {};
    let code;
    try {
      code = await report(['--store', dir, '--out', join(out, name), '--title', `SYNTHETIC DEMO. ${title}`]);
    } finally {
      console.log = quiet;
    }
    say(`${name}: ${title}\n   ${code === 0 ? 'checks out' : 'FAILS THE CHECK'} -> ${join(out, name, 'report.html')}`);
  }
  say('\nReport 3 checks out on its own: a chain cannot show that its newest records are gone.\nSomeone who kept report 1 can. Comparing 1 with 3:');
  await compare([join(out, '1-original'), join(out, '3-cut')]);
  return 0;
}

const [cmd, ...given] = process.argv.slice(2);
/** --out=x is --out x. */
const args = given.flatMap((a) => (/^--[a-z-]+=/.test(a) ? [a.slice(0, a.indexOf('=')), a.slice(a.indexOf('=') + 1)] : [a]));
/** The repository's own tools, bundled beside this file. */
const tool = async (name, argv) => {
  globalThis.__strixCommand = `strix-traces ${cmd}`;
  process.argv = [process.argv[0], process.argv[1], ...argv];
  await import(new URL(`./${name}.mjs`, import.meta.url).href);
};
try {
  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') say(HELP);
  else if (cmd === '--version' || cmd === '-v') say(VERSION);
  else if (args.includes('--help') && !['attest', 'issuer'].includes(cmd)) say(HELP);
  else if (cmd === 'report') process.exitCode = await report(args);
  else if (cmd === 'demo') process.exitCode = await demo(args);
  else if (cmd === 'compare') process.exitCode = await compare(args);
  else if (cmd === 'check') {
    if (!args.length) throw new Usage('check needs a report folder');
    await tool('verify-trace', args);
    for (const [i, a] of args.entries()) if (!a.startsWith('--') && !['--html', '--otlp', '--jwks', '--registry'].includes(args[i - 1]) && existsSync(join(a, 'pack'))) await aboutPages(a).catch(() => {});
  } else if (cmd === 'checker') {
    const o = options(args, { out: false });
    if (o._.length) throw new Usage(`unexpected ${o._[0]}`);
    const to = resolve(o.out ?? 'strix-traces-check.html');
    copyFileSync(fileURLToPath(new URL('./check.html', import.meta.url)), to, constants.COPYFILE_EXCL);
    say(`Wrote ${to}\nOpen it in a browser and choose a report folder. It works offline and sends nothing.`);
  } else if (cmd === 'attest') await tool('trace-attest', args);
  else if (cmd === 'issuer') await tool('external-authorization', args);
  else if (cmd === 'stores') {
    const roots = defaultRoots();
    const found = findStores(roots);
    if (found.length) for (const d of found) say(`${COUNT(readStore(d).receipts.length, 'receipt')}  ${d}`);
    else say(`No receipt stores found. Looked in:\n${roots.map((r) => `  ${r}`).join('\n')}`);
  } else if (cmd === 'keys') {
    if (args.length !== 1) throw new Usage('keys needs one report folder');
    for (const k of readPackFolder(args[0]).bytes.jwks?.keys ?? []) say(`${k.kid}  ${fingerprint(k)}`);
  } else throw new Usage(`unknown command ${cmd}`);
} catch (e) {
  if (e instanceof Usage) {
    warn(`${e.message}. Run strix-traces --help.`);
    process.exitCode = 2;
  } else if (e instanceof TracePackError || typeof e?.code === 'string') {
    const WHY = { EACCES: 'permission denied', EPERM: 'permission denied', EEXIST: 'it already exists; nothing was written', ENOSPC: 'the disk is full', ENOENT: 'it does not exist', ENOTDIR: 'part of the path is a file, not a folder', EROFS: 'the disk is read-only' };
    warn(WHY[e.code] ? `cannot use ${e.dest ?? e.path}: ${WHY[e.code]}.` : e.message);
    process.exitCode = 1;
  } else throw e;
}

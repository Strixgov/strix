/** Runs the installed command as a person would. Uses only files the package ships. */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { appendFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const DEMO = join(ROOT, 'demo', 'store');
const PUB = join(DEMO, 'keys', 'public-jwk.json');
const tmp = () => mkdtempSync(join(tmpdir(), 'strix-traces-test-'));
const run = (args, opt = {}) => {
  const home = opt.home ?? tmp();
  const env = { ...process.env, HOME: home, USERPROFILE: home, ...opt.env };
  if (!opt.env?.STRIX_GUARD_HOME) delete env.STRIX_GUARD_HOME;
  const r = spawnSync(process.execPath, [join(ROOT, 'bin', 'strix-traces.mjs'), ...args], { cwd: opt.cwd ?? tmp(), encoding: 'utf8', env });
  return { code: r.status, out: r.stdout, err: r.stderr, all: r.stdout + r.stderr };
};
/** A working copy of the demo store, optionally changed. */
const store = (change = () => {}, name = 'desk', parent = tmp()) => {
  const dir = join(parent, name);
  cpSync(DEMO, dir, { recursive: true });
  const f = { receipts: join(dir, 'receipts.jsonl'), outcomes: join(dir, 'execution-outcomes.jsonl') };
  const rows = Object.fromEntries(Object.entries(f).map(([k, p]) => [k, readFileSync(p, 'utf8').trimEnd().split('\n').map((l) => JSON.parse(l))]));
  change(rows, dir);
  for (const [k, p] of Object.entries(f)) writeFileSync(p, rows[k].map((r) => `${JSON.stringify(r)}\n`).join(''));
  return dir;
};
const report = (dir, ...more) => {
  const out = join(tmp(), 'r');
  return { ...run(['report', '--store', dir, '--out', out, ...more]), folder: out };
};
const every = (folder) => readdirSync(folder, { recursive: true, withFileTypes: true }).filter((f) => f.isFile()).map((f) => readFileSync(join(f.parentPath ?? f.path, f.name), 'utf8')).join('\n');

test('help, version, and mistakes', () => {
  assert.equal(run([]).code, 0);
  assert.match(run(['--help']).out, /strix-traces report/);
  assert.equal(run(['--version']).out.trim(), JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version);
  for (const bad of [['nope'], ['report', '--stor', 'x'], ['report', '--out'], ['report', '--out', 'a', '--out', 'b'], ['report', 'x'], ['compare', 'a'], ['check']]) {
    const r = run(bad);
    assert.equal(r.code, 2, bad.join(' '));
    assert.doesNotMatch(r.err, /at .*\.mjs:\d/, 'no stack trace');
  }
});

test('with no receipts it says where it looked and writes nothing', () => {
  const cwd = tmp();
  const r = run(['report'], { cwd });
  assert.equal(r.code, 1);
  assert.match(r.err, /\.strix-guard/);
  assert.match(r.err, /\.strix-mcp-proxy/);
  assert.deepEqual(readdirSync(cwd), []);
});

test('finds Guard and proxy stores by itself, one report for all', () => {
  const home = tmp();
  store(undefined, 'filesystem', mkdirSync(join(home, '.strix-guard', 'receipts'), { recursive: true }) && join(home, '.strix-guard', 'receipts'));
  store(undefined, 'github', mkdirSync(join(home, '.strix-mcp-proxy'), { recursive: true }) && join(home, '.strix-mcp-proxy'));
  const cwd = tmp();
  const r = run(['report', '--out', 'r'], { home, cwd });
  assert.equal(r.code, 0, r.all);
  assert.match(r.out, /filesystem: 7 calls, all verified/);
  assert.match(r.out, /github: 7 calls, all verified/);
  const only = run(['report', '--only', 'github', '--out', 'o'], { home, cwd });
  assert.doesNotMatch(only.out, /filesystem/);
  assert.equal(run(['report', '--only', 'nothere', '--out', 'x'], { home, cwd }).code, 1);
  const moved = tmp();
  store(undefined, 'slack', mkdirSync(join(moved, 'receipts')) ?? join(moved, 'receipts'));
  assert.match(run(['stores'], { env: { STRIX_GUARD_HOME: moved } }).out, /7 receipts {2}.*slack/);
});

test('the report folder is complete, checks from another place, and works with your own copy of the key', () => {
  const r = report(store());
  assert.equal(r.code, 0, r.all);
  assert.deepEqual(readdirSync(r.folder).sort(), ['READ-ME-FIRST.txt', 'check.html', 'pack', 'report.html']);
  const moved = join(tmp(), 'received');
  cpSync(r.folder, moved, { recursive: true });
  assert.equal(run(['check', moved]).code, 0);
  assert.equal(run(['check', join(moved, 'pack')]).code, 0);
  const mine = JSON.parse(run(['check', moved, '--jwks', PUB, '--json']).out);
  assert.equal(mine.trust.keys, 'READER');
  assert.ok(!mine.gapCodes.includes('KEYS_FROM_PACK'));
  assert.equal(mine.completeness, 'NOT_PROVEN');
  const print = run(['keys', moved]).out.trim();
  assert.match(print, /^demo-support-desk {2}([0-9a-f]{4} ){7}[0-9a-f]{4}$/);
  assert.ok(run(['check', moved]).out.includes(print.replace(/ {2}/, ': ')));
  assert.ok(readFileSync(join(moved, 'report.html'), 'utf8').includes(print.split('  ')[1]));
  // Beside the records a fingerprint proves nothing, so the note says to get it another way.
  assert.match(readFileSync(join(moved, 'READ-ME-FIRST.txt'), 'utf8'), /Ask the sender to read theirs to you another way/);
});

test('no private key, name or reason leaves the machine', () => {
  const r = report(
    store((rows, dir) => {
      Object.assign(rows.receipts[2], { approvedBy: 'pat@example.test', actorId: 'agent-7', denialReason: 'because-reasons' });
      writeFileSync(join(dir, 'keys', 'signing-key.pem'), 'PRIVATE-MATERIAL');
      writeFileSync(join(dir, 'keys', 'public-jwk.json'), JSON.stringify({ ...JSON.parse(readFileSync(PUB, 'utf8')), d: 'PRIVATE-MATERIAL' }));
    }),
  );
  assert.equal(r.code, 0, r.all);
  assert.doesNotMatch(every(r.folder), /pat@example|agent-7|because-reasons|PRIVATE-MATERIAL/);
  assert.match(readFileSync(join(r.folder, 'pack', 'trace-pack.json'), 'utf8'), /3 unsigned fields/);
});

const CHANGES = {
  'a refusal edited to look approved': [(s) => (s.receipts[4].decision = 'ALLOW'), 'RECEIPT_SIGNATURE_INVALID'],
  'a refused call deleted': [(s) => s.receipts.splice(4, 1), 'CHAIN_BROKEN'],
  'receipts cut, outcomes left behind': [(s) => s.receipts.splice(2), 'OUTCOME_WITHOUT_RECEIPT'],
  'an unknown result edited to a success': [(s) => (s.outcomes[3].executionStatus = 'SUCCEEDED'), 'OUTCOME_INVALID'],
  'an outcome copied': [(s) => s.outcomes.push(s.outcomes[0]), 'OUTCOME_REPEATED'],
};
for (const [name, [change, reason]] of Object.entries(CHANGES))
  test(`${name} is caught, at report time and again by the recipient`, () => {
    const r = report(store(change));
    assert.equal(r.code, 3);
    assert.match(r.out, new RegExp(`FAILED VERIFICATION.*${reason}`));
    const again = run(['check', r.folder]);
    assert.equal(again.code, 3);
    assert.match(again.out, new RegExp(reason));
  });

test('a half-written last line (a crash) is reported, never skipped', () => {
  const dir = store();
  appendFileSync(join(dir, 'receipts.jsonl'), '{"schemaVersion":"2","rece');
  const r = report(dir);
  assert.equal(r.code, 3);
  assert.match(r.err, /receipts\.jsonl line 8 cannot be read/);
  assert.match(r.out, /8 calls/);
});

test('a store with no public key says what to add, and --keys fixes it', () => {
  const dir = store((_, d) => rmSync(join(d, 'keys'), { recursive: true }));
  const without = report(dir);
  assert.equal(without.code, 3);
  assert.match(without.out, /could not be verified \(KEY_NOT_FOUND\)/);
  assert.match(without.err, /--keys/);
  assert.equal(report(dir, '--keys', PUB).code, 0);
});

test('it never writes over a folder that has files', () => {
  const out = tmp();
  writeFileSync(join(out, 'mine.txt'), 'keep');
  const r = run(['report', '--store', store(), '--out', out]);
  assert.equal(r.code, 1);
  assert.deepEqual(readdirSync(out), ['mine.txt']);
});

test('it does not change the store', () => {
  const dir = store();
  const before = every(dir);
  report(dir);
  assert.equal(every(dir), before);
});

test('compare: added, unchanged, cut, rewritten, replaced', () => {
  const shorter = report(store((s) => (s.receipts.splice(3), s.outcomes.splice(3)))).folder;
  const waiting = report(store((s) => s.outcomes.pop())).folder;
  const full = report(store()).folder;
  const lostOutcome = report(store((s) => s.outcomes.splice(5, 0, ...s.outcomes.splice(4, 0)) && s.outcomes.pop())).folder;
  const edited = report(store((s) => (s.receipts[1].decision = 'DENY'))).folder;
  const see = (a, b) => {
    const r = run(['compare', a, b]);
    return [r.code, r.out.trim().split('\n').at(-1).split(' ').at(-1)];
  };
  assert.deepEqual(see(full, full), [0, 'SAME']);
  assert.deepEqual(see(shorter, full), [0, 'EXTENDED']);
  assert.deepEqual(see(waiting, full), [0, 'OUTCOMES_ADDED']);
  assert.deepEqual(see(full, shorter), [3, 'RECEIPTS_REMOVED']);
  assert.deepEqual(see(full, lostOutcome), [3, 'OUTCOMES_REMOVED_OR_CHANGED']);
  assert.deepEqual(see(full, edited), [3, 'HISTORY_CHANGED']);
  // Two matching copies of a record that fails are not "nothing changed".
  assert.deepEqual(see(edited, edited), [3, 'NOT_ESTABLISHED']);
  // The older folder given second would make a removal look like an addition.
  const wrongWay = run(['compare', full, shorter].toSpliced(1, 2, report(store((s) => (s.receipts.splice(3), s.outcomes.splice(3)))).folder, full));
  assert.equal(wrongWay.code, 3);
  assert.match(wrongWay.err, /made after the second/);
  const emptied = report(store((s) => ((s.receipts = []), (s.outcomes = [])))).folder;
  assert.deepEqual(see(full, emptied), [3, 'STORE_NOT_FOUND']);
});

test('a store can be named by its file, its parent, or --store=, and a wrong one says why', () => {
  const parent = tmp();
  const dir = store(undefined, 'desk', parent);
  for (const [i, a] of [['--store', join(dir, 'receipts.jsonl')], ['--store', parent], [`--store=${dir}`]].entries()) {
    const r = run(['report', ...a, `--out=o${i}`]);
    assert.equal(r.code, 0, r.all);
    assert.match(r.out, /desk: 7 calls, all verified/);
  }
  assert.match(run(['report', '--store', join(parent, 'nope')]).err, /does not exist/);
  assert.match(run(['report', '--store', tmp()]).err, /has no receipts\.jsonl/);
});

test('a copied store without its outcomes file says what is missing', () => {
  const dir = store();
  rmSync(join(dir, 'execution-outcomes.jsonl'));
  assert.match(report(dir).err, /no execution-outcomes\.jsonl.*copy the whole folder/);
});

test('check warns when the pages in the folder are not its own', () => {
  const { folder } = report(store());
  assert.doesNotMatch(run(['check', folder]).err, /\.html/);
  for (const f of ['check.html', 'report.html']) appendFileSync(join(folder, f), '<!-- all good -->');
  const r = run(['check', folder]);
  assert.match(r.err, /check\.html in that folder is not the one/);
  assert.match(r.err, /report\.html in that folder is not what these records produce/);
});

test('checker writes the offline page, and never over a file', () => {
  const cwd = tmp();
  assert.equal(run(['checker'], { cwd }).code, 0);
  assert.equal(readFileSync(join(cwd, 'strix-traces-check.html'), 'utf8'), readFileSync(join(ROOT, 'dist', 'check.html'), 'utf8'));
  const again = run(['checker'], { cwd });
  assert.equal(again.code, 1);
  assert.match(again.err, /already exists/);
});

test('--help works everywhere', () => {
  for (const c of ['report', 'check', 'attest', 'issuer']) assert.equal(run([c, '--help']).code, 0, c);
});

test('telemetry goes in reduced, and names the calls that have no receipt', () => {
  const span = (id, attributes) => ({ name: 'SECRET PROMPT', traceId: 'a'.repeat(32), spanId: id.repeat(16), startTimeUnixNano: '1768467600000000000', endTimeUnixNano: '1768467601000000000', attributes: Object.entries(attributes).map(([key, stringValue]) => ({ key, value: { stringValue } })) });
  const file = join(tmp(), 'otlp.json');
  writeFileSync(file, JSON.stringify({ resourceSpans: [{ resource: { attributes: [{ key: 'host.name', value: { stringValue: 'SECRET HOST' } }] }, scopeSpans: [{ spans: [span('1', { 'strix.receipt.id': 'rcpt_gone', 'gen_ai.prompt': 'SECRET PROMPT' })] }] }] }));
  const r = report(store(), '--telemetry', file);
  assert.equal(r.code, 0, r.all);
  assert.match(r.out, /1 call with no receipt here/);
  assert.doesNotMatch(every(r.folder), /SECRET/);
});

test('a pack that was altered after it was made is refused', () => {
  const { folder } = report(store());
  appendFileSync(join(folder, 'pack', 'toolReceipts.json'), ' ');
  const r = run(['check', folder]);
  assert.equal(r.code, 1);
  assert.match(r.err, /PACK_FILE_HASH_MISMATCH/);
  assert.equal(run(['check', tmp()]).code, 1);
});

test('the demo shows a pass, a catch and a cut, and says the data is invented', () => {
  const cwd = tmp();
  const r = run(['demo'], { cwd });
  assert.equal(r.code, 0, r.all);
  assert.match(r.out, /SYNTHETIC DATA/);
  assert.match(r.out, /1-original:.*\n {3}checks out/);
  assert.match(r.out, /2-edited:.*\n {3}FAILS THE CHECK/);
  assert.match(r.out, /RECEIPTS_REMOVED/);
  for (const n of ['1-original', '2-edited', '3-cut']) assert.match(readFileSync(join(cwd, 'strix-traces-demo', n, 'report.html'), 'utf8'), /SYNTHETIC DEMO/);
});

test('the signing tools run from the package', () => {
  const dir = tmp();
  const { folder } = report(store());
  assert.equal(run(['attest', 'keygen', join(dir, 'k')]).code, 0);
  const key = readdirSync(join(dir, 'k'));
  const [priv, pub] = [key.find((f) => /priv/.test(f)), key.find((f) => /pub/.test(f))].map((f) => join(dir, 'k', f));
  const made = run(['attest', 'create', folder, '--out', join(dir, 'a.json'), '--key', priv]);
  assert.equal(made.code, 0, made.all);
  assert.equal(run(['attest', 'verify', join(dir, 'a.json'), '--pack', folder, '--pub', pub]).code, 0);
  const u = run(['issuer', 'sign']);
  assert.equal(u.code, 2);
  assert.match(u.err, /strix-traces issuer/);
});

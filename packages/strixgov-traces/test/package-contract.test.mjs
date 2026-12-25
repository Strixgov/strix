import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { builtinModules } from 'node:module';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));

test('everything package.json ships exists, including the tests `npm test` runs', () => {
  for (const f of pkg.files) assert.ok(existsSync(join(root, f)), f);
  assert.equal(pkg.scripts.test, 'node scripts/run-tests.mjs');
  assert.ok(pkg.files.includes('test/'));
});

test('it is MIT and publishes publicly', () => {
  assert.equal(pkg.private, undefined);
  assert.equal(pkg.publishConfig.access, 'public');
  assert.equal(pkg.license, 'MIT');
  assert.match(readFileSync(new URL('../LICENSE', import.meta.url), 'utf8'), /^MIT License/);
});

test('no dependencies: every import in dist is part of Node', () => {
  assert.equal(pkg.dependencies, undefined);
  const known = new Set([...builtinModules, ...builtinModules.map((m) => `node:${m}`)]);
  for (const f of readdirSync(join(root, 'dist')).filter((n) => n.endsWith('.mjs')))
    for (const [, m] of readFileSync(join(root, 'dist', f), 'utf8').matchAll(/^\s*(?:import|export)\s(?:[^'";]*?\sfrom\s)?["']([^"']+)["'];?$/gm)) assert.ok(known.has(m), `${f} imports ${m}`);
});

test('the demo store holds no private key', () => {
  assert.deepEqual(readdirSync(join(root, 'demo', 'store', 'keys')), ['public-jwk.json']);
  assert.deepEqual(Object.keys(JSON.parse(readFileSync(join(root, 'demo', 'store', 'keys', 'public-jwk.json'), 'utf8'))).sort(), ['crv', 'kid', 'kty', 'x']);
});

test('the README names every command, and the changelog has this version', () => {
  const readme = readFileSync(join(root, 'README.md'), 'utf8');
  for (const c of ['report', 'check', 'compare', 'demo', 'stores', 'keys', 'attest', 'issuer']) assert.match(readme, new RegExp(`strix-traces ${c}`), c);
  assert.ok(readFileSync(join(root, 'CHANGELOG.md'), 'utf8').includes(`## ${pkg.version}`));
});

#!/usr/bin/env node
/**
 * Build the offline trace checker: one HTML file, no server, no network.
 *   node scripts/build-trace-viewer.mjs <out.html> [--module <out.mjs>]
 *
 * It bundles the same scripts/lib/verify-trace-core.mjs the command line runs.
 * --module also writes the bundle as a module, so tests can run the browser code
 * in Node and compare the two. The output is a build product; do not commit it.
 */
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const [out, flag, moduleOut] = process.argv.slice(2);
if (!out || out.startsWith('--') || (flag && (flag !== '--module' || !moduleOut))) {
  console.error('Usage: build-trace-viewer.mjs <out.html> [--module <out.mjs>]');
  process.exit(2);
}
const HERE = join(dirname(fileURLToPath(import.meta.url)), 'trace-viewer');
const shim = join(HERE, 'node-shim.mjs');
const bundle = async (format) => {
  const r = await build({
    entryPoints: [join(HERE, 'page.mjs')],
    bundle: true,
    write: false,
    format,
    target: 'es2022',
    charset: 'ascii',
    legalComments: 'inline',
    alias: { 'node:crypto': shim, 'node:util': shim },
    inject: [shim],
    logLevel: 'error',
  });
  return r.outputFiles[0].text;
};
// `</script` inside a string would end the element early.
const script = (await bundle('iife')).replace(/<\/script/gi, '<\\/script');
const hash = 'sha256-' + createHash('sha256').update(script).digest('base64');
const page = readFileSync(join(HERE, 'page.html'), 'utf8').replace('__SCRIPT_HASH__', () => hash).replace('__SCRIPT__', () => script);
writeFileSync(resolve(out), page);
if (moduleOut) writeFileSync(resolve(moduleOut), await bundle('esm'));
console.log(`${out} ${(page.length / 1024).toFixed(0)} KB`);

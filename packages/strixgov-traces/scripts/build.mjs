/** Bundle the CLI, the repository's trace tools and the offline page into dist/. No runtime dependencies. */
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const at = (p) => fileURLToPath(new URL(p, import.meta.url));
const { version } = JSON.parse(readFileSync(at('../package.json'), 'utf8'));
rmSync(at('../dist'), { recursive: true, force: true });
mkdirSync(at('../dist'));
await build({
  entryPoints: { cli: at('../src/cli.mjs'), 'verify-trace': at('../../../scripts/verify-trace.mjs'), 'trace-attest': at('../../../scripts/trace-attest.mjs'), 'external-authorization': at('../../../scripts/external-authorization.mjs') },
  outdir: at('../dist'),
  outExtension: { '.js': '.mjs' },
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node20',
  legalComments: 'inline',
  define: { __VERSION__: JSON.stringify(version) },
  logLevel: 'error',
});
execFileSync(process.execPath, [at('../../../scripts/build-trace-viewer.mjs'), at('../dist/check.html')], { stdio: 'inherit' });

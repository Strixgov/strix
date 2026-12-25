/** Runs every shipped test and fails if there are none (an empty run is not a pass). */
import { spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const files = readdirSync(join(root, 'test')).filter((f) => f.endsWith('.test.mjs')).map((f) => join(root, 'test', f));
if (!files.length) {
  console.error('No test files found.');
  process.exit(1);
}
const r = spawnSync(process.execPath, ['--test', '--test-reporter=tap', ...files], { cwd: root, encoding: 'utf8', maxBuffer: 1 << 26 });
process.stdout.write(r.stdout);
process.stderr.write(r.stderr);
const passed = Number(/^# pass (\d+)/m.exec(r.stdout)?.[1] ?? 0);
if (r.status === 0 && passed < 20) {
  console.error(`Only ${passed} tests passed; at least 20 are expected.`);
  process.exit(1);
}
process.exit(r.status ?? 1);

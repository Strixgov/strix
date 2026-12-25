#!/usr/bin/env node
import { existsSync } from 'node:fs';

const [major] = process.versions.node.split('.').map(Number);
if (major < 20) {
  console.error(`strix-traces needs Node 20 or newer. This is Node ${process.versions.node}.`);
  process.exit(2);
}
const entry = new URL('../dist/cli.mjs', import.meta.url);
if (!existsSync(entry)) {
  console.error('strix-traces is not built. In the source tree run: pnpm --filter @strixgov/traces build');
  process.exit(2);
}
await import(entry.href);

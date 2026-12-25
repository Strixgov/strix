#!/usr/bin/env node
/**
 * Fresh-clone guard for @strixgov/swarm-adapter's test suite.
 *
 * This package differs from its three sibling guards (mcp-adapter, mcp-proxy,
 * claude-code) in a way that matters: those need only `pnpm install`, but this
 * one is TypeScript and its tests import the COMPILED output
 * (`../dist/index.js`, `../dist/bindings/*.js`), not `src/`. `dist/` is
 * gitignored, is not tracked, and no `prepare`/`postinstall` hook builds it —
 * so on a genuine fresh clone `pnpm install` alone leaves the suite failing
 * 0 pass / 3 fail with "Cannot find module .../dist/index.js".
 *
 * It also depends on @strixgov/sdk, whose `./swarm` subpath resolves to
 * `governance-sdk/dist/swarm/index.js` — so that workspace dependency must be
 * BUILT too, not merely linked. That is why the fix below is an ordered pair
 * of builds rather than one; the same ordering already exists in the root
 * package.json `build:console:vercel` script.
 *
 * The guard reports the dependency problem and the build problem separately,
 * because they have different fixes and a fresh clone can hit both at once.
 * Silent on success, so CI output is unchanged.
 */

import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const packageRoot = join(dirname(fileURLToPath(import.meta.url)), "..");

/**
 * Compiled entry points the tests import directly. Checked on disk rather than
 * via import() so that "never built" is distinguishable from "built but its
 * own imports are broken" — those have different fixes.
 */
const BUILD_OUTPUTS = [
  "dist/index.js",
  "dist/bindings/claude-agent-sdk.js",
  "dist/bindings/langgraph.js",
];

/**
 * The one workspace dependency the compiled output imports at module scope.
 * Its `./swarm` subpath points into governance-sdk's own dist/, so an
 * unresolvable result here means the SDK is either unlinked or unbuilt.
 *
 * Deliberately NOT listed: @langchain/*, @anthropic-ai/claude-agent-sdk, zod.
 * They appear in test imports but are not declared dependencies — the bindings
 * are dependency-light by design and those tests skip when the peer framework
 * is absent, so requiring them here would fail a correctly set up tree.
 */
const REQUIRED_DEPS = ["@strixgov/sdk/swarm"];

/**
 * @param {string} specifier
 * @returns {Promise<boolean>} true if the specifier loads.
 */
async function resolves(specifier) {
  try {
    await import(specifier);
    return true;
  } catch (err) {
    if (err?.code === "ERR_MODULE_NOT_FOUND") return false;
    return true;
  }
}

const missingBuild = BUILD_OUTPUTS.filter(
  (rel) => !existsSync(join(packageRoot, rel)),
);

/** @type {string[]} */
const missingDeps = [];
for (const specifier of REQUIRED_DEPS) {
  if (!(await resolves(specifier))) missingDeps.push(specifier);
}

if (missingBuild.length > 0 || missingDeps.length > 0) {
  /** @type {string[]} */
  const lines = ["", "  @strixgov/swarm-adapter: cannot run tests yet.", ""];

  if (missingDeps.length > 0) {
    lines.push(
      "  Cannot resolve:",
      ...missingDeps.map((d) => `    - ${d}`),
      "",
    );
  }

  if (missingBuild.length > 0) {
    lines.push(
      "  Not built (the tests import compiled output, not src/):",
      ...missingBuild.map((f) => `    - ${f}`),
      "",
    );
  }

  lines.push(
    "  This package is TypeScript and its dist/ is gitignored, so a fresh",
    "  clone needs an install and TWO builds — @strixgov/sdk first, because",
    "  this package imports its compiled ./swarm subpath:",
    "",
    "      pnpm install                                   # from the repo root",
    "      pnpm --filter @strixgov/sdk run build",
    "      pnpm --filter @strixgov/swarm-adapter run build",
    "      pnpm --dir packages/strixgov-swarm-adapter test",
    "",
    "  Nothing is wrong with the published package: dist/ ships in the npm",
    "  tarball (see the `files` field) and is built by prepublishOnly. This",
    "  only affects running the suite from a source checkout.",
    "",
  );

  process.stderr.write(lines.join("\n") + "\n");
  process.exit(1);
}

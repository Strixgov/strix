#!/usr/bin/env node
/**
 * Fresh-clone guard for @strixgov/mcp-adapter's test suite.
 *
 * This package is part of the strix-platform pnpm workspace. It resolves
 * `@strixgov/tool-gateway` through a workspace link (declared as a required
 * peerDependency plus a `workspace:*` devDependency, resolved in
 * pnpm-lock.yaml as `link:../tool-gateway`). In a checkout that has not been
 * installed, that link does not exist, and `node --test` fails with ~20
 * ERR_MODULE_NOT_FOUND stack traces that name the missing specifier but never
 * say what to do about it. Read cold, that looks like a broken package rather
 * than an uninstalled tree.
 *
 * This guard prints the one command that fixes it and exits non-zero instead.
 * It is silent on success, so CI — which runs `pnpm install --frozen-lockfile`
 * first — never sees extra output.
 *
 * Why dynamic import() and not require.resolve():
 * tool-gateway's package.json "exports" map declares only an "import"
 * condition and does not export "./package.json", so BOTH
 * require.resolve("@strixgov/tool-gateway") and
 * require.resolve("@strixgov/tool-gateway/package.json") throw even when the
 * package is correctly installed. import() is also the exact operation
 * src/index.mjs and the tests perform, which makes a pass here a faithful
 * predicate for "the suite can load" rather than an approximation of it.
 */

/**
 * Every specifier the suite needs in order to run honestly.
 *
 * - @strixgov/tool-gateway (+ its /adapters/mcp subpath) are imported by
 *   src/index.mjs at module scope, so every test that touches the adapter
 *   fails without them.
 * - @strixgov/verifier is a real `dependencies` entry used by bin/demo.mjs.
 *   test/verifier-round-trip.test.mjs is written to SKIP without it, but
 *   test/cli-demo.test.mjs FAILS — so it is a hard requirement, and treating
 *   it as merely nice-to-have produces two confusing downstream failures
 *   instead of one actionable message. Requiring it here also means the
 *   byte-compatibility round-trip can never silently skip its way to green.
 */
const REQUIRED = [
  "@strixgov/tool-gateway",
  "@strixgov/tool-gateway/adapters/mcp",
  "@strixgov/verifier",
];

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
    // The package is present but threw while loading (a syntax error inside
    // it, a broken transitive import). That is a real failure, but it is not
    // the one this guard exists to explain — let the test run surface it
    // verbatim rather than mislabelling it as "not installed".
    return true;
  }
}

/** @param {string[]} specifiers */
async function findMissing(specifiers) {
  /** @type {string[]} */
  const missing = [];
  for (const specifier of specifiers) {
    if (!(await resolves(specifier))) missing.push(specifier);
  }
  return missing;
}

const missing = await findMissing(REQUIRED);

if (missing.length > 0) {
  // Deduplicate to package names: reporting both "@strixgov/tool-gateway" and
  // "@strixgov/tool-gateway/adapters/mcp" is noise for one missing install.
  const packages = [...new Set(missing.map((s) => s.split("/").slice(0, 2).join("/")))];

  process.stderr.write(
    [
      "",
      "  @strixgov/mcp-adapter: dependencies are not installed.",
      "",
      "  Cannot resolve:",
      ...packages.map((p) => `    - ${p}`),
      "",
      "  This package resolves its Strix dependencies through the pnpm",
      "  workspace, so the repository has to be installed once before its",
      "  tests can run:",
      "",
      "      pnpm install                                   # from the repo root",
      "      pnpm --dir packages/strixgov-mcp-adapter test",
      "",
      "  Nothing is wrong with the published package: installing it from npm",
      "  pulls @strixgov/tool-gateway in automatically as a required peer",
      "  dependency. This only affects running the suite from a source checkout.",
      "",
    ].join("\n") + "\n",
  );
  process.exit(1);
}

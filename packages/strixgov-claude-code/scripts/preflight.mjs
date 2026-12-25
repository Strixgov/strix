#!/usr/bin/env node
/**
 * Fresh-clone guard for @strixgov/claude-code's test suite.
 *
 * Sibling of the guards in packages/strixgov-mcp-adapter/scripts/ and
 * packages/strixgov-mcp-proxy/scripts/. Duplicated rather than shared on
 * purpose: these packages publish independently, so importing a guard across
 * the workspace would add a dependency edge that does not exist at runtime.
 *
 * This package resolves both of its dependencies through pnpm workspace links
 * (`workspace:*`, resolved in pnpm-lock.yaml as `link:../<pkg>`). In a
 * checkout that has not been installed, those links do not exist and
 * `node --test` fails with ERR_MODULE_NOT_FOUND traces that name the missing
 * specifiers but never say what to do about it.
 *
 * This guard prints the one command that fixes it and exits non-zero instead.
 * Silent on success, so CI output is unchanged.
 *
 * Why dynamic import() and not require.resolve():
 * tool-gateway's package.json "exports" map declares only an "import"
 * condition and does not export "./package.json", so require.resolve throws
 * even when the package is correctly installed. import() is also the exact
 * operation src/decide.mjs and the tests perform.
 *
 * Unlike the swarm-adapter guard, this package needs no build step — its
 * source ships as .mjs and the tests import ../src/*.mjs directly.
 */

/**
 * Both are imported at module scope by src/decide.mjs, so every test that
 * touches the decision path fails without them.
 */
const REQUIRED = [
  "@strixgov/tool-gateway",
  "@strixgov/capabilities-claude-code",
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
    // Present but throwing while loading (a syntax error inside it, a broken
    // transitive import). Real, but not the failure this guard explains — let
    // the test run surface it verbatim rather than mislabelling it.
    return true;
  }
}

/** @type {string[]} */
const missing = [];
for (const specifier of REQUIRED) {
  if (!(await resolves(specifier))) missing.push(specifier);
}

if (missing.length > 0) {
  process.stderr.write(
    [
      "",
      "  @strixgov/claude-code: dependencies are not installed.",
      "",
      "  Cannot resolve:",
      ...missing.map((p) => `    - ${p}`),
      "",
      "  This package resolves its Strix dependencies through the pnpm",
      "  workspace, so the repository has to be installed once before its",
      "  tests can run:",
      "",
      "      pnpm install                                  # from the repo root",
      "      pnpm --dir packages/strixgov-claude-code test",
      "",
      "  Nothing is wrong with the published package: installing it from npm",
      "  pulls these in automatically as regular dependencies. This only",
      "  affects running the suite from a source checkout.",
      "",
    ].join("\n") + "\n",
  );
  process.exit(1);
}

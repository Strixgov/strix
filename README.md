# Strix Governance — public execution-control packages

This repository is the **public release surface** for the open-source
pieces of [Strix](https://www.strixgov.com), an execution-control system
for AI agents. Everything here runs locally and needs no Strix account.
The trust primitives — the verifier, the tool-gateway, and the capability
packs — are **MIT-licensed**. The MCP runtime packages
(`@strixgov/mcp-adapter`, `@strixgov/mcp-proxy`) are source-available under
**Elastic License 2.0** (free to use, not to resell as a competing managed
service). `@strixgov/governed-egress` is source-available under the **Strix
Proprietary Software License**: production use needs a signed Agreement. See
[LICENSING_BOUNDARY.md](LICENSING_BOUNDARY.md).

It is a mirror, not the source of truth — the canonical code lives
upstream in the Strix monorepo and synchronizes here at release time.
See [MIRROR.md](MIRROR.md) for the model and [CONTRIBUTING.md](CONTRIBUTING.md)
for how changes flow.

## Strix Governance Guard — local MCP execution control

[![Strix Governance Guard — Glama directory score](https://glama.ai/mcp/servers/Strixgov/strix/badges/score.svg)](https://glama.ai/mcp/servers/Strixgov/strix)

The [Glama directory listing](https://glama.ai/mcp/servers/Strixgov/strix) is for
[`@strixgov/guard`](packages/strixgov-guard/), a local CLI that wraps configured
MCP servers through `@strixgov/mcp-proxy`. Classified low-risk reads can pass;
other calls require human approval by default, and decisions on the proxied
path produce signed, independently verifiable receipts. Unknown servers require
approval until classified. Direct API calls and unwrapped routes remain outside
Guard's coverage.

Install locally with Node.js 20+ using `npx @strixgov/guard init` (backs up and
updates your MCP client configuration). See the [Guard setup and coverage guide](packages/strixgov-guard/README.md).

The badge links to directory discovery and reflects Glama's own listing grades;
it is not a certification of execution security, complete route coverage, or
managed deployment. This listing is local-only: no Glama-managed release or
third-party managed hosting is authorized. Guard is MIT-licensed; the MCP proxy
it configures is Elastic-2.0. See [licensing](LICENSING_BOUNDARY.md) for boundaries.

Governed Egress is a separate data-release product, not a Guard integration.

## Packages

| Package | What it is | npm |
|---|---|---|
| [`@strixgov/verifier`](packages/strixgov-verifier/) | Offline verifier for Ed25519-signed Strix evidence + receipts. Zero runtime deps; `node:crypto` + `fetch` only. The cryptographic primitive everything else is checked against. | [`@strixgov/verifier`](https://www.npmjs.com/package/@strixgov/verifier) |
| [`@strixgov/tool-gateway`](packages/tool-gateway/) | Governed tool execution for AI agents at the action boundary: classify → evaluate → allow / deny / hold, with an Ed25519-signed append-only receipt for every decision. Local-first. | [`@strixgov/tool-gateway`](https://www.npmjs.com/package/@strixgov/tool-gateway) |
| [`@strixgov/capabilities-claude-code`](packages/strixgov-capabilities-claude-code/) | Pre-classified capability registry for Claude Code's built-in tools. Drop-in starter for the tool-gateway. | [`@strixgov/capabilities-claude-code`](https://www.npmjs.com/package/@strixgov/capabilities-claude-code) |
| [`@strixgov/capabilities-mcp-common`](packages/strixgov-capabilities-mcp-common/) | Pre-classified capability registry for popular MCP servers (Slack, GitHub, Linear, Notion, Filesystem, Postgres, Email). Drop-in starter for the tool-gateway. | [`@strixgov/capabilities-mcp-common`](https://www.npmjs.com/package/@strixgov/capabilities-mcp-common) |
| [`@strixgov/mcp-adapter`](packages/strixgov-mcp-adapter/) | One-call governance wrapper for any MCP server. Wraps every `callTool` with policy evaluation, signed execution receipts, and an optional approval gate — five-line integration, no changes to your tool implementations. `npx @strixgov/mcp-adapter demo` shows the full round-trip in under 20 seconds. | [`@strixgov/mcp-adapter`](https://www.npmjs.com/package/@strixgov/mcp-adapter) |
| [`@strixgov/mcp-proxy`](packages/strixgov-mcp-proxy/) | Standalone governed proxy that wraps any stdio MCP server — no code change to the server. Persistent signing key, configurable approval gate, and a signed receipt per tool call. | [`@strixgov/mcp-proxy`](https://www.npmjs.com/package/@strixgov/mcp-proxy) |
| [`@strixgov/sdk`](packages/governance-sdk/) | The open proof surface: verifiers and signers for the signed-evidence schemas (SE v1, MC-1, AC-1, AA-1, swarm, proof bundles) plus JWKS resolution. Verification helpers only — policy decisions and token minting stay in the control plane. | [`@strixgov/sdk`](https://www.npmjs.com/package/@strixgov/sdk) |
| [`@strixgov/governed-action`](packages/strixgov-governed-action/) | `governedAction()` wraps any async function and `governedFetch()` wraps an HTTP call, so an arbitrary REST mutation becomes a governed action with an `npm install`-and-go path. Canonicalization is imported from `@strixgov/sdk`, never re-implemented. | [`@strixgov/governed-action`](https://www.npmjs.com/package/@strixgov/governed-action) |
| [`@strixgov/traces`](packages/strixgov-traces/) | `strix-traces`: turns the receipts Strix Guard or MCP Proxy already write into a report another person can check offline. | [`@strixgov/traces`](https://www.npmjs.com/package/@strixgov/traces) |
| [`@strixgov/swarm-adapter`](packages/strixgov-swarm-adapter/) | Governance binding for in-process orchestration frameworks (LangGraph first): a signed `delegate()` and a `governedTool()` that routes through the real swarm boundary. Imports nothing from LangChain. | [`@strixgov/swarm-adapter`](https://www.npmjs.com/package/@strixgov/swarm-adapter) |
| [`@strixgov/guard`](packages/strixgov-guard/) | Local CLI for supported, explicitly wrapped MCP routes: classified low-risk reads may pass, other calls require approval by default; proxied decisions produce signed receipts. | [`@strixgov/guard`](https://www.npmjs.com/package/@strixgov/guard) |
| [`@strixgov/mcp-token-validator`](packages/strixgov-mcp-token-validator/) | Independent validator for Strix `execution_authorization_v1` tokens. Drop into your own MCP server, proxy, or credential broker to enforce capability-scoped governance — no Strix runtime dependency, no network calls, Ed25519 against your trusted JWKS using only `node:crypto`. | [`@strixgov/mcp-token-validator`](https://www.npmjs.com/package/@strixgov/mcp-token-validator) |
| [`@strixgov/rcm-reference`](packages/strixgov-rcm-reference/) | Canonical governed-agent **reference architecture** for healthcare revenue-cycle management. The same prior-auth agent runs the same task ungoverned vs. governed across six real-world failure modes, on a real X12 278 surface, synthetic patients only. Dependency-free ESM; `node --test`, no install. | [`@strixgov/rcm-reference`](https://www.npmjs.com/package/@strixgov/rcm-reference) |
| [`@strixgov/execution-authority`](packages/strixgov-execution-authority/) | External SDK for bounded authority over one exact proposed action, redemption before handler entry, outcome reporting and independent evidence verification. npm 0.1.0 is published; this tree prepares 0.1.1. SDK publication does not establish a deployed authority service or a live integration. | [`@strixgov/execution-authority`](https://www.npmjs.com/package/@strixgov/execution-authority) |

### Source-available here, not yet on npm

These ship their full source and tests in this repo so they can be read and
run, but they are **not published to the npm registry** — `npm install` will
not resolve them yet. Listed so the set is complete rather than flattering.

| Package | What it is |
|---|---|
| [`@strixgov/claude-code`](packages/strixgov-claude-code/) | Claude Code Governance Pack. `npx @strixgov/claude-code init` adds a PreToolUse hook that governs the tool-execution surfaces Claude Code exposes and emits signed decision receipts — no fork, no workflow change. |
| [`@strixgov/verify-embed`](packages/strixgov-verify-embed/) | One-line `<strix-verify>` web component — a browser WebCrypto SE v1 verifier. One of three independent SE v1 implementations held in conformance against a shared golden-vector corpus. |
| [`@strixgov/visual-receipts`](packages/visual-receipts/) | Human-readable projection of a verification result. Renders **from** signed evidence after verification; never the source of truth. |
| [`@strixgov/trust-mark-embed`](packages/strixgov-trust-mark-embed/) | One-line `<strix-trust-mark>` web component rendering the four-state Consumer Trust Mark (TM-1) from a licensee's public status surface. Render-only — re-derive independently with `npx @strixgov/verifier trustmark`. |
| [`@strixgov/capabilities-odysseus`](packages/strixgov-capabilities-odysseus/) | Pre-classified capability registry for the Odysseus self-hosted AI workspace (shell, files, email, web, scheduler, memory, secrets, MCP passthrough). |
| [`@strixgov/mcp-credentials`](packages/strixgov-mcp-credentials/) | OS-keychain credential store for upstream MCP server tokens. Store once, never re-paste. |
| [`@strixgov/healthcare-demo`](packages/strixgov-healthcare-demo/) | Healthcare governance demo surface. Synthetic data only. |
| [`@strixgov/repo-proof-contract`](packages/strixgov-repo-proof-contract/) | Language-neutral contract for the Repo-to-Proof manifest. The JSON Schema is the source; the TypeScript and Python bindings are generated from it, and `npm run check:bindings` re-derives them to prove the committed copies still match. |
| [`@strixgov/governed-egress`](packages/governed-egress/) | Governed AI Egress, self-hosted: a drop-in proxy for OpenAI- and Anthropic-shaped chat calls that detects identifiers, tokenizes them before release, re-scans, and releases only the exact bytes it authorized; a container build; and a Claude Code prompt hook. A clean result means no findings by its detector, not that the text contains no sensitive data. Strix Proprietary Software License. |

Each package is self-contained under `packages/<name>/`, at the exact
path its published `package.json` declares in `repository.directory`, so
the "Repository" link on every npm page resolves here.

## How they fit together

```
        AI agent (Claude Code, Cursor, MCP client, autonomous coder)
                              │
                  @strixgov/tool-gateway          ← classify + evaluate + sign
              (+ capabilities-* registries)         every tool call
                              │
                         Tool / MCP server
                              │
                  Ed25519-signed receipt  ──────► @strixgov/verifier
                                                   (anyone, offline, no account)
```

The tool-gateway produces receipts; the verifier proves them. The two
capability packs are starter risk classifications you hand to the
gateway. The verifier is also what proves Strix's hosted governance
evidence — the same primitive, whether the record came from the local
gateway or the platform.

## Evaluate Strix Governance in your developer workflow

Start with the problem you need to solve. The paths below use existing
public packages and specimens, not a hosted trial or an assurance claim.

| I need to… | Start here | Scope |
|---|---|---|
| Gate MCP write operations before dispatch | [Guard setup and coverage audit](packages/strixgov-guard/README.md) · [MCP approval guide](https://www.strixgov.com/blog/human-approval-for-mcp-write-operations) | Configured, wrapped routes only; direct calls remain outside the boundary. |
| Bind policy to an exact tool invocation | [MCP adapter](packages/strixgov-mcp-adapter/) · [Tool gateway](packages/tool-gateway/) · [Approval replay guide](https://www.strixgov.com/blog/prevent-ai-tool-approval-replay) | Local integration; use the adapter's separate authorization and outcome records where supported. |
| Check signed decision receipts without the issuer's service | [Verifier offline fixtures](packages/strixgov-verifier/examples/) · [Verification guide](https://www.strixgov.com/blog/verify-ai-authorization-evidence) | Check the supplied bytes and trusted key; not proof of policy correctness, destination outcome or coverage. |
| Inspect missing records or changed history | [Strix Traces](packages/strixgov-traces/) · [SIEM evidence guide](https://www.strixgov.com/blog/detect-missing-ai-evidence-in-siem) | Compare retained snapshots; a clean list alone does not establish completeness. |
| Examine changing execution authority | [Stripe refund timing examination](https://lab.strixgov.com/stripe-refunds/) · [Coverage drift guide](https://www.strixgov.com/blog/detect-ai-governance-coverage-drift) | Documented bounded examination, including failures and residual timing window; not universal enforcement. |

### Run a local verification regression in CI

Clone this repository and use Node.js 20 or newer. No npm install, account,
credentials or live request is needed for these fixtures:

```bash
git clone https://github.com/Strixgov/strix.git
cd strix
node scripts/check-public-receipts.mjs
```

The same command can run in an existing CI job after checking out a reviewed
commit. Pin the commit in your own workflow for reproducibility. It expects
two successful cases (valid receipt and intact chain) and two specific refusal
cases (tampered receipt and broken chain). Unexpected output, exit status or
missing inputs fail the job. All four fixtures use the public throwaway test
key; they do not represent real actions or independently operated systems.

For an evidence record retrieved from the public proof API, use a reviewed
published version (this example fetches the record and key online):

```bash
npx --yes @strixgov/verifier@1.26.0 5686
```

For offline receipt verification with your own independently acquired key:

```bash
npx --yes @strixgov/verifier@1.26.0 receipt ./receipt.json --jwks ./trusted-jwks.json
```

The initial package acquisition may use npm; once installed, the receipt
subcommand does not require the producer's service. Check the verification
scope and verify key provenance separately. A signed decision is not a
destination outcome.

Report reproducible issues or successful **independent** runs via the
[public issue tracker](https://github.com/Strixgov/strix/issues). Include
the reviewed commit, Node version, commands, expected/observed result and
the relevant fixture name. Do not post private receipts, credentials or
sensitive data. For security-sensitive issues follow [CONTRIBUTING.md](CONTRIBUTING.md).

See the package-specific guides for configuration and authorization boundaries.

## Verify in Claude Code (plugin)

A Claude Code plugin wraps the same verifier as a slash command, an MCP
server, and an opt-in stop hook — so you can verify a Strix-governed record
from inside a session. It vendors `@strixgov/verifier`, so it launches
offline; Strix is never on the trust path, and nothing in the plugin decides a
verdict (it shells out to the verifier and relays its exit code).

The plugin is published from the one public Strix marketplace,
[`Strixgov/skills`](https://github.com/Strixgov/skills); this repository is
the package source mirror and carries no marketplace of its own.

```
/plugin marketplace add Strixgov/skills
/plugin install strix-verifier@strixgov
/strix-verifier:strix-verify 5686
```

Live verification fetches the proof record + JWKS from `www.strixgov.com`; see
the plugin README in Strixgov/skills for fully-offline and
restricted-environment (egress-blocked) options.

## Marketing assets

Public-source bundles for the launch material that demonstrates these
packages. Pure static HTML + JSX + media — no build step, MIT-licensed,
clone-and-host.

| Bundle | What it is |
|---|---|
| [`marketing/mcp-tool-gateway/`](marketing/mcp-tool-gateway/) | 55-second branded video that wraps the `@strixgov/tool-gateway` CLI walkthrough (init, capabilities, allow, deny, receipts, chain) with six animated scenes. ~13 MB. |
| [`marketing/enforcement-story/`](marketing/enforcement-story/) | Scroll-driven 2-act story page: clinical-data submission (allowed + signed) and adversarial prompt (denied + audited). Shows the same kernel evaluating both. Pure static HTML/CSS/JS, no build step. |

See [MIRROR.md](MIRROR.md#repo-root) for how the marketing surface relates to upstream.

## Running the test suites

Every package is pure-ESM with no build step and ships its tests:

```bash
# all packages
npm test --workspaces --if-present

# one package
cd packages/strixgov-verifier && npm test
```

## License

Two-tier, and frozen in CI (`scripts/lint-license-parity.mjs`). The open
trust primitives — `@strixgov/verifier`, `@strixgov/tool-gateway`, and the
two `@strixgov/capabilities-*` packs — are **MIT**; the runtime control
surfaces `@strixgov/mcp-adapter` and `@strixgov/mcp-proxy` are **Elastic License
2.0** (source-available; free to use, not to resell as a competing managed
service). `@strixgov/governed-egress` is under the **Strix Proprietary Software
License** (source-available for inspection and verification; production use
needs a signed Agreement). The repository root
is MIT. Each package declares its own license — see [LICENSE](LICENSE), each
package's own `LICENSE`, and [LICENSING_BOUNDARY.md](LICENSING_BOUNDARY.md).

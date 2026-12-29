# Changelog

All notable changes to `@strixgov/mcp-proxy` are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.6] - 2026-12-29

### Security
- Pins `@strixgov/tool-gateway` 0.5.7, so the proxy deletes timed-out approval requests that a crash left in the
  approvals folder, when it starts and as calls arrive.

## [0.3.5] - 2026-12-25

### Fixed
- Pins `@strixgov/capabilities-mcp-common` 0.1.3, which lists the reads that current filesystem, GitHub and Slack servers
  offer. 0.3.4 pins 0.1.2, so with `classifiedReadsOnly` an ordinary `read_text_file` waited for a person.

### Changed
- With `classifiedReadsOnly`, a tool the pack lists as a read asks when its server declares `readOnlyHint: false`.

### Added
- Approval requests name the server (`serverId`), inside the bytes the approver signs. Capability ids come from shared
  packs, so two servers could show the approver the same one. Needs `@strixgov/tool-gateway` 0.5.6.

## [0.3.4] - 2026-12-25

### Security
- **In 0.3.3, `classifiedReadsOnly` and `connectedMode: false` did nothing when set in a config file.** The file was
  accepted, `--validate` passed, and the command-line program dropped both. Guard 0.3.0 relies on them, so with it a
  write named like a read (`search_and_replace`) ran without a person, and receipts were still copied to a hosted Strix
  when `STRIX_API_KEY` and `STRIX_TENANT_ID` were set. Programs calling `startProxy()` directly were not affected.

### Added
- `personalData` hides listed fields, emails, phone numbers, US social security numbers and card numbers in results, errors and hook output. Off by default. Works by field name and format, so it does not find names in prose.
- `receiptWitnessFile` keeps a second copy of each receipt's id and chain hash outside `storagePath`; a call is refused if it cannot be written. `forwardReceiptId` sends the receipt id upstream in `_meta["com.strixgov/receipt-id"]`. Both off by default.
- The command-line program now passes every setting in the config file to the proxy instead of a hand-kept list, so a new setting cannot be validated and then ignored.
- `approval.keepEvidence: true` keeps each signed approval in `<storagePath>/signed-approvals.jsonl`. Needs `requireSignedResponse`; startup refuses it without. `--validate` warns that the file holds call arguments.

## [0.3.3] - 2026-12-24

### Fixed
- **A call the client gave up on could still run.** When a client timed out, cancelled or disconnected while a call
  waited for approval, the request stayed open. Approving it later executed a call the agent had been told failed,
  and an agent that had retried could execute it twice. The request is now withdrawn, a late approval runs nothing,
  and the refusal is signed (`denialReason: CLIENT_CANCELLED`). A call already sent to the upstream cannot be recalled.
  Affects every earlier version.
- The command exits when its client closes stdin. Before, it could outlive the client.
- **`destructiveHint: true` is enforced.** The documented rule (such a tool is never below HIGH) was applied to
  `tools/list` filtering and denial receipts but not to the call itself, so a read-named tool that declares itself
  destructive ran under the LOW policy.
- A tool whose definition changes while a person is deciding is refused after the approval, with a signed DENY.
- The webhook message shows the arguments again (credentials redacted). It had shown `<unserializable>` since the
  redaction was added. Control characters are escaped, so an argument cannot add lines that look like ours.
- `stop()` withdraws waiting calls and records their refusals before returning.

### Added
- `classifiedReadsOnly: true`: a tool counts as LOW only when the capability list names it with mode READ. A guess from
  the name (`search_and_replace` begins with "search") and a LOW tool that writes become MEDIUM. Off by default; Guard
  0.3.0 turns it on.
- `connectedMode: false` in a config file: never copy receipts to a hosted Strix, even with `STRIX_API_KEY` and
  `STRIX_TENANT_ID` in the environment. Only `false` is accepted.

Pins `@strixgov/tool-gateway` 0.5.4 and `@strixgov/mcp-adapter` 0.1.7. Publish those two first.

## [0.3.2] - 2026-12-02

Pins `@strixgov/tool-gateway` 0.5.3 (exact; `workspace:*` is rewritten at `pnpm publish`) and `@strixgov/mcp-adapter` 0.1.6. Publish tool-gateway 0.5.3 first. No proxy source change: the reason a client sees for a denied call is now the specific one (`PROMPT_FAILED`, rate-limit, `USER_DENIED`) instead of `DENIED`, because tool-gateway 0.5.3 carries the unsigned `denialReason`. The MCP Registry `server.json` is prepared at 0.3.2; no 0.3.1 listing was published.

## [0.3.1] - 2026-12-02

Fixed in 0.3.2 (see above): this release pins `@strixgov/tool-gateway` 0.5.2 exactly, but the 0.5.2 on npm (published 2026-11-09) predates the unsigned `denialReason` change that landed on `main` on 2026-11-29 under the same version number. Installed from npm, one shipped test fails (`a client-visible denial names its reason`: the client sees `[reason: DENIED]` instead of `[reason: PROMPT_FAILED]`); the registry copy ran 234 pass / 1 fail. The call is still denied; only the reason text differs.

Builds on 0.3.0 (published 2026-12-01). Published after `@strixgov/mcp-adapter` 0.1.6, which this release pins exactly.

### Added
- Call hooks (`hooks`: a module with `beforeCall` / `afterCall`; allow, deny or modify, with `failMode` and a timeout).
  Denials are signed (`HOOK_DENIED`, `HOOK_FAILED`); modified arguments and results are re-scanned.
- OpenTelemetry export (`telemetry`): OTLP/HTTP JSON spans with hashes only, bounded queue, never affects a call.
- Detection hardening (see README, "Scanning and pinning hardening"): normalised and percent-decoded detection
  forms, split-credential findings with whole-result withholding, exact upstream-credential matching,
  `secretScanning.results: "block"`, control-character stripping (`secretScanning.stripControlCharacters`).
- `TOOL_DEFINITION_UNVERIFIED`: in `block` mode a call is refused when the pin cannot be checked. Pin hash covers
  `title`, `outputSchema`, `icons`, `execution`; paged tool lists are followed.
- `destructiveHint: true` raises capability risk to at least HIGH.
- Client errors for a signed denial end `[reason: <denialReason>]`.
- Audit events `tool_pins.repin_active` and `rate_limits.untrusted_actor` (startup warnings).

### Changed
- Unknown top-level config keys are refused by `loadConfig` and `--validate` (they were ignored or warned).
- CLI argument parsing is strict: unknown options, stray arguments and flags combined with `--config` are errors.
- Webhook approver: reads the request file by path, notifies without delaying the approval deadline, Slack-safe
  text with credentials redacted.
- HTTP upstream: address classifier extended; a truncated response body is an unknown outcome, not a failure.
- Startup failure after the upstream connected closes the upstream.

### Merge note
`main`'s 0.3.0 credential scanning, argument rules, `auditLog` and `--validate` are the single implementation.
The separate argument-rules module and the `contentScanning` option / `--scan-*` flags that existed only on the
0.2.6 branch were removed in favour of `secretScanning`, `--secret-scanning-*` and the 0.3.0 `argumentRules`
(`required`, `max`, `min`, `maxLength`, `in`, `pattern`, `notPattern`, `withinPath`). Defaults follow 0.3.0:
`secretScanning.results` is `warn`.

## [0.3.0] - 2026-12-01

Why 0.3.0 and not a patch: the features below were merged to `main` after 0.2.5 was published
(2026-11-29T08:41Z) while this file already listed them under 0.2.5, so the 0.2.5 on npm does not contain
them (its `src/` has no `http-upstream.mjs` and no `tool-guard.mjs`). Tool pinning also changes a default
(`toolPinning: block`) and credential scanning refuses calls that used to pass, so this is a minor release.

### Added
- Credential scanning of tool arguments and results (`src/content-guard.mjs`). `secretScanning.arguments`
  (default `block`): a call whose arguments contain a credential-shaped string is refused before the upstream
  is contacted, with a signed DENY (`SECRET_IN_ARGUMENTS`). `secretScanning.results` (default `warn`; `redact`
  opt-in): credential-shaped strings in a result are reported or replaced with `[REDACTED:<kind>]` before the
  client sees them. Formats listed in the README (cloud, source host, chat, payment and AI-provider keys,
  private-key blocks, JWTs); it is not data-loss prevention and a clean scan means "no listed format found".
  In `block` mode the matched text is not put in a receipt, audit event or log, and the denial receipt binds
  the arguments with the credential redacted. In `warn` and `off` modes the call is sent unchanged: the receipt
  hashes the real arguments and an approval request shows them. A credential used as an object key is masked in
  finding paths. A value too deep or large to scan is a finding (fails closed). CLI
  `--secret-scanning-args`, `--secret-scanning-results` (also with `--config`, where they override the file); config
  `secretScanning` (or `false`). Hardened after an independent review: linear-time matchers, private keys
  redacted through the END line, `redact` mode never returns an unscanned subtree, upstream error text scrubbed,
  more formats (GitLab, Stripe webhook, Google OAuth, Hugging Face, SendGrid, OpenAI legacy and service-account
  keys, `scheme://user:password@host`), a `result.unscanned_content` audit note for binary results, and argument
  `pattern` rules that repeat a group containing a quantifier or an alternation, or exceed 1,000 characters, refused at startup (a heuristic, not a proof of cost). `auditLog` accepts only true, an absolute path or `~/`; upstream error text is scrubbed in the audit log in every mode.
  **Behaviour change:** a call that carries a credential-shaped string in its arguments is now refused by
  default. Set `secretScanning.arguments` to `warn` or `off` to keep the old behaviour.
- `auditLog` (`true` or a file path): appends every audit event as one JSON line, created owner-only (an existing file keeps its mode). Unsigned operational
  log for log shippers; the signed receipts remain the record. Off by default.
- Argument rules (`argumentRules`): per tool (or `*`), constraints on a call's arguments (`required`, `max`,
  `min`, `maxLength`, `in`, `pattern`, `notPattern`, `withinPath`). A violated rule refuses the call with a
  signed DENY (`ARGUMENT_RULE_VIOLATION`) naming the path and rule, never the value. Rules only make a call
  stricter; they cannot turn a policy DENY or an approval requirement into a pass. `withinPath` refuses `..`
  escapes, backslash tricks, relative paths, NUL bytes and prefix look-alikes.
- `strix-mcp-proxy --validate --config <path>`: reads and checks a config, resolves the capability pack, prints
  what it would do (upstream origin and header names, never values; approval mode; pinning; scanning; rules) with
  warnings for risky settings, and exits 0 or 1. Connects to nothing. Unknown top-level config keys are
  reported (and warned about at startup): a typo in a security setting used to be ignored silently.
- Type declarations now cover the HTTP upstream, pinning, rate limits, scanning, rules and `describeConfig`.
- HTTP upstream (`upstream.url`, CLI `--upstream-url` / `--upstream-header-env`): the proxy keeps
  speaking stdio to its client and reaches a hosted MCP server over Streamable HTTP. Same policy,
  approval, receipt and outcome pipeline as a stdio upstream; no receipt or outcome schema change.
  New module `src/http-upstream.mjs` refuses non-https remote URLs, userinfo in URLs, literal
  credential header values, off-origin requests, all redirects, and hosts resolving to private,
  link-local, loopback or metadata addresses (`allowPrivateNetwork` admits private ranges only).
  Header credentials come from environment variables and are scrubbed from error messages. A sent
  but unanswered call is reported as `UPSTREAM_OUTCOME_UNKNOWN`, signed `FAILED`/`EXECUTOR_ERROR`,
  and never retried. Tests: `test/http-upstream.test.mjs`, `test/http-upstream-e2e.test.mjs`
  (a real SDK Streamable HTTP server on loopback), `test/http-upstream-config.test.mjs`.
  Observed once against one public hosted server (`https://mcp.deepwiki.com/mcp`, no credential).
  Not supported: the proxy listening on HTTP, legacy HTTP+SSE upstreams, OAuth.
- Tool-definition pinning (`toolPinning`, default `block`; CLI `--tool-pinning`, `--repin-tools`),
  in new `src/tool-guard.mjs`. Each tool's name, description, input schema and annotations are
  hashed on first sight and re-read before every call. A changed tool is hidden from `tools/list`
  and refused before the upstream with a signed DENY (`TOOL_DEFINITION_CHANGED`). Pins persist in
  `<storagePath>/tool-pins.json` (unsigned). Behaviour change for existing installs: a tool whose
  definition changes after the first run is now refused until an operator repins.
- `hideDeniedTools` (opt-in; CLI `--hide-denied-tools`): leaves tools policy always denies out of
  `tools/list`. Default unchanged: the list is passed through.
- `rateLimits` in config and `startProxy`. Fixes a silent gap: the option previously given to
  `@strixgov/mcp-adapter` was never applied (the gateway reads `policy.rateLimits`), so the proxy
  now passes limits inside `policy`. `policyVersion` is unchanged by them.
- HTTP upstream `maxResponseBytes` (default 8 MiB): an oversized response is discarded while
  streaming and the call fails.
- Research note behind these choices: `docs/strategy/mcp-gateway-landscape-2026-11-29.md`.
- `@modelcontextprotocol/sdk` range raised to `^1.10.0`, the first release with the Streamable
  HTTP client transport.

## [0.2.5] - 2026-11-29

Published to npm 2026-11-29T08:41Z by the operator. Documentation and metadata only; the package's `src/` is
that of 0.2.4. (An earlier version of this file listed the 0.3.0 features here by mistake.)

### Changed (documentation and package metadata)
- README opens with a "Choose your path" table (Guard, this proxy, the adapter, the verifier,
  hosted/commercial) and states the boundary in two lines before any feature list.
- Removed "v0.2.0 (planned)" wording that outlived 0.2.0: the feature table now reads "Shipped
  through 0.2.x" against "Not built (no date committed)". Mode 3 (capability-enforced) and the
  HTTP transport have not shipped in any release; the README no longer implies a version for them.
- Requirements note that `@strixgov/guard` needs Node 20 or later while this package still supports 18.
- `package.json` description no longer says Mode 3 is "the v0.2.0 upgrade path".
- `examples/synthetic-server/`: a dependency-free synthetic stdio MCP server, a config that classifies its
  three tools, and `quickstart.mjs`, a safe walkthrough (read passes, write pauses, a person decides,
  refusals never run, signed receipts, the verify command). Covered by `test/synthetic-quickstart.test.mjs`.
  No change to `src/` or `bin/`.
- README "Compatibility, as observed" table: two rows Observed, the rest Not tested or Not supported.
  (Confirmed present in the published 0.2.5 tarball; an earlier draft listed it under 0.3.0.)
- Adds `mcpName` (`io.github.Strixgov/mcp-proxy`) to `package.json`, which the official MCP Registry
  requires inside the published npm package to verify ownership, and a `server.json` for
  `mcp-publisher` (validated with `mcp-publisher validate`; not shipped in the tarball).
  The registry listing was published 2026-11-30 (pointer to the npm package).

## [0.2.4] - 2026-11-15

### Changed
- Pins `@strixgov/mcp-adapter` 0.1.5 (was 0.1.4), whose published package runs `npm test`.
- The Strix runtime dependencies (`@strixgov/tool-gateway`, `@strixgov/mcp-adapter`,
  `@strixgov/capabilities-mcp-common`) are pinned to exact versions (0.5.2, 0.1.5 and
  0.1.2) instead of ranges. `@strixgov/guard` launches a pinned proxy version; with
  ranges underneath it, a new tool-gateway release still changed what every Guard
  install ran. `@modelcontextprotocol/sdk` stays a range. A package-contract test
  fails if a Strix dependency is given a range again.

## [0.2.3] - 2026-11-07

- `approval.requireSignedResponse` and `approval.approverKeys` (file and webhook approval types): approving responses must be signed by a listed approver key. Requires `@strixgov/tool-gateway` 0.5.1. Startup fails if signing is required without valid keys.

## [0.2.2]

### Fixed
- The published package now ships its test suite (`test/`, except the monorepo-only
  `installed-tarball.test.mjs`) and `scripts/preflight.mjs`, so `npm test` runs in an installed
  copy. `scripts/run-tests.mjs` exits non-zero if no test files are found, if the runner reports
  zero or skipped-only tests, or if fewer than 60 tests run (Node counts an empty test file as one
  passing test).

## [0.2.1]

### Fixed
- `npm test` in the published package crashed with a missing
  `scripts/preflight.mjs` (the tarball did not ship `scripts/`). `test` now runs
  `scripts/run-tests.mjs`, which runs the suite in a source checkout and, in an
  installed copy, exits non-zero with an explanation rather than crashing or
  passing on zero tests. Reported by an external tester.

## [0.2.0]

Minor, not a patch: this release carries the already-merged shadow-discovery
feature (below) to npm for the first time, alongside a dependency-range fix.
Neither has shipped to npm before this release — `0.1.8` predates both.

### Added
- **Shadow discovery (GSD-1 Phase 4)** — `src/shadow-discovery.mjs`,
  on by default (opt out with `shadowDiscovery: false`). The proxy
  already sits on the live tool-call path; this module records what the
  upstream actually advertises and what the agent actually calls, and
  reports the delta against the classified capability set — the action
  surfaces static discovery (source scanners, Semgrep pack) structurally
  cannot see. Strictly observation: it never changes a verdict and never
  touches the policy / approval / receipt pipeline. Output is a
  `snapshot()` on the `startProxy` handle plus an append-only JSONL log
  at `<storagePath>/shadow-discovery.jsonl`; every snapshot and log line
  carries the mandatory `measurement` disclaimer (**unsigned
  measurement, never proof**) and nothing receipt-shaped. New exports:
  `createShadowDiscovery`, `SHADOW_LOG_BASENAME`,
  `SHADOW_MEASUREMENT_DISCLAIMER`; new handle fields `shadowDiscovery`,
  `shadowDiscoveryLogPath`. Program doc:
  `solo-builder-core/docs/proposals/governed-surface-discovery-v1.md`.

### Fixed
- `dependencies["@strixgov/tool-gateway"]` was published (in `0.1.8`) as
  `^0.4.1` — a hard, non-optional dependency, so a fresh `npm install
  @strixgov/mcp-proxy` resolved the highest matching version, `0.4.1`,
  never `0.5.0`. `0.5.0` fixed a real defect in `tool-gateway`'s
  `terminalApprove()`: a non-interactive-session guard that could never
  fire (`isTTY === false` — Node marks a real TTY `true` and leaves
  everything else `undefined`, never `false`), so a headless approval
  request fell through to writing a prompt banner onto `stdout`. For
  this package specifically, `stdout` **is** the live MCP JSON-RPC
  channel, so the stray banner corrupted the protocol stream a client
  was mid-parse on. The in-repo dependency range was corrected to
  `^0.5.0` when `tool-gateway@0.5.0` shipped, but this package was never
  republished against it — every `npm install` of `0.1.8` (and, by the
  same defect, of `0.1.5`–`0.1.7`) still pulled the buggy range. This
  release is the republish; no other code changed for this fix.

## [0.1.8]

Republish of 0.1.7 with correct dependency specifiers — code is
byte-identical. `0.1.7` was published with `npm publish`, which ships the
monorepo's raw `workspace:^…` specifiers in the tarball's package.json;
consumer installs (`npx -y @strixgov/mcp-proxy`) fail with
`EUNSUPPORTEDPROTOCOL`. `pnpm publish` rewrites them to real semver at
pack time (how 0.1.5/0.1.6 shipped correctly). 0.1.7 is deprecated on
the registry.

### Fixed
- Published dependency specifiers (`@strixgov/mcp-adapter`,
  `@strixgov/tool-gateway`, `@strixgov/capabilities-mcp-common`) resolve
  again for consumers.

### Added
- `prepublishOnly` guard: publishing this package with npm now aborts
  with instructions to use pnpm, so this defect class cannot ship again.

## [0.1.7] — published 2026-07-06, DEPRECATED (broken consumer installs)

Adds the webhook approval channel. No change to the receipt format or the
signing flow. **Do not install this version** — see 0.1.8 above.

(Version note: this feature was originally staged under 0.1.6, but
`0.1.6` had already been published to npm on 2026-06-09 as the
documentation + license-fidelity patch below — so the webhook channel
ships as 0.1.7.)

### Added
- **`approval.type: "webhook"`** — Slack-compatible approval notifications
  layered on the existing file approver (`src/webhook-approver.mjs`). Each
  APPROVAL_REQUIRED call still writes the request file and awaits the
  response file (timeout → DENY, unchanged); the webhook POSTs a
  `{ text, strix }` payload telling a human what is blocked and how to
  decide (`npx @strixgov/guard approve <requestId>`). Failure semantics are
  load-bearing and tested: a failed notification never approves and never
  auto-denies; a missing/invalid `webhookUrl` fails at startup, not at first
  call. New config keys: `approval.webhookUrl` (required for the type),
  `approval.requestDir`, `approval.pollIntervalMs`.

## [0.1.6] — published 2026-06-09

Documentation + license-fidelity patch. No functional change to the proxy,
the receipt format, the signing flow, or any runtime behavior.

### Fixed
- **`LICENSE` corrected to canonical Elastic License 2.0.** The Limitations
  clause read "provide the software to **others** as a hosted or managed
  service"; the canonical ELv2 wording is "to **third parties**." Corrected
  byte-for-byte against Elastic's published license. The `0.1.0` release note
  flagged this exact verification ("verify the bundled LICENSE against
  canonical ELv2 before tagging") — the deviation shipped anyway in 0.1.0 and
  0.1.5. Legal-text fidelity only; no change to intent or the MIT/ELv2 split.
  **Counsel should confirm before publish.**
- **README version labels.** Notes describing *current* behavior were tagged
  `v0.1.0` (the floor where they were first true); a reader on npm sees
  `0.1.5+`. Relabeled the current-behavior notes (transport scope, env-var
  substitution, feature-table column, Mode-3 seam, single-tenant boundary) to
  `v0.1.x`. Genuinely historical references (the `v0.1.0–v0.1.3` ephemeral-key
  known issue, `v0.1.4+` default `storagePath`) are unchanged.

### Note
- Closes findings F-3 and F-4 of
  `docs/reviews/mcp-proxy-publish-readiness-2026-06-07.md`. Repeatable
  publish gate: `scripts/mcp-proxy-preflight.mjs`.

## [0.1.5]

Documentation-hygiene patch. No functional change to the proxy, the
receipt format, the signing flow, or any runtime behavior.

### Fixed
- **`SECURITY.md`, `README.md`, and `CHANGELOG.md` cross-references**
  rewritten to remove links into the maintainer's internal source tree.
  The threat-model cross-reference in `SECURITY.md` now points reviewers
  at `security@strixgov.com`; runbook cross-references and an internal
  development-branch name embedded in a 0.1.0 release note have been
  removed. Static text only — no API, no behavior, no tests changed.

### Note
- Operators on 0.1.0 are encouraged to upgrade. v0.1.0 has been
  deprecated on npm to surface this guidance on install; `npm install
  @strixgov/mcp-proxy@0.1.0` continues to work but emits a deprecation
  warning pointing here.

## [0.1.4]

Fixes the silent-ephemeral-key footgun surfaced by the same dogfood that
produced 0.1.1–0.1.3. With `storagePath` unset, pre-0.1.4 left
`governMCPServer` to default both halves of persistence wrong:
`MemoryStorage` (so the proxy's receipts vanished on exit) AND
`generateSigningKey()` ephemeral (so the kid embedded in every on-disk
receipt pointed at a key that didn't exist anywhere). Operators who
worked around the storage half by pointing `storagePath` at
`~/.strix-gateway` saw receipts they could `strix-gateway receipts list`
but never `verify` — `kid not in keyring: strix-<serverId>` on every
record. This release makes "the receipts I wrote yesterday are
verifiable today" the default.

### Changed
- **Default `storagePath`** when `opts.storagePath` is undefined: now
  resolves to `path.join(os.homedir(), ".strix-mcp-proxy", serverId)`
  instead of leaving the value unset. Receipts persist as JSONL under
  that path; the Ed25519 signing key persists at
  `<storagePath>/keys/{signing-key.pem, public-jwk.json}` and is reused
  across restarts. The default is intentionally **not**
  `~/.strix-gateway`: the gateway CLI uses a multi-kid keyring layout
  (`active` pointer + `<kid>/` subdirs) while the proxy uses
  `loadOrCreateSigningKey`'s flat single-key layout, and sharing the
  same `keys/` directory produces silently-broken receipts (the proxy's
  flat key files are invisible to the keyring loader, or the v0.1 auto-
  migration clobbers the gateway's `active` pointer to the proxy's kid).
- **Audit event `signing.key.resolved`** now distinguishes
  `source: "persistent"` (operator-supplied `storagePath`) from
  `source: "persistent-default"` (auto-resolved per-serverId default).

### Added
- **`storagePath: null` opt-out.** Callers who genuinely want the pre-
  0.1.4 ephemeral behavior (CI smoke runs, demos that intentionally
  produce throwaway receipts) pass `storagePath: null` explicitly.
  Receipts within the session remain chain-coherent; signatures are
  unverifiable across restarts.

### Test
- `startTestProxy` helper now defaults to a per-test tmpdir so the
  suite never writes to the developer's home directory.
- Old `"no storagePath ⇒ in-memory ephemeral key (preserves pre-0.1.2
  default)"` test removed and replaced with two tests pinning the new
  default behavior + the explicit-`null` opt-out path.

### Migration notes for existing operators
- If your `notion-proxy-config.json` (or equivalent) sets
  `"storagePath": "~/.strix-gateway"` to share storage with the
  gateway CLI, **change it** — point at
  `"~/.strix-mcp-proxy/<serverId>"` instead (or any path you control
  that isn't aliased to `~/.strix-gateway`). Existing receipts at the
  old location remain readable but their kid is unverifiable because
  the proxy's old ephemeral key is gone. Future receipts written
  under the new default ARE verifiable end-to-end.
- If your code passes no `storagePath` and depended on receipts
  vanishing on exit, add `storagePath: null` to your `startProxy`
  call to preserve that behavior.

## [0.1.3]

Closes the headless-approval gap surfaced by the same dogfood run that
produced 0.1.1 / 0.1.2. With `approval.enabled: false` (the default)
every `APPROVAL_REQUIRED` call is silently denied; turning approval on
defaults to `terminalApprove`, which fails closed in any non-TTY context
including Claude Desktop's headless spawn. `@strixgov/tool-gateway`
already shipped a `fileApprover` that works in headless contexts, but
the proxy couldn't wire it up from JSON config because the gateway's
`approval.prompt` field expects a function — and JSON can't carry one.

### Added
- **`approval.type` JSON config field** with three accepted values:
  - **`"auto"`** — auto-approves every `APPROVAL_REQUIRED` call with a
    signed `approval.approved: true` audit trail. Convenient for demos
    where you want to show the approval-loop fires; **defeats real
    governance** for non-trivial environments.
  - **`"file"`** — wires up `fileApprover` from `@strixgov/tool-gateway`.
    The proxy writes `<requestDir>/<requestId>.request.json` per
    approval-pending call; an out-of-band approver writes
    `<requestId>.response.json` with `{approved: true|false, approvedBy?, reason?}`.
    Works under Claude Desktop spawn, CI, or any headless context.
    `requestDir` defaults to `<storagePath>/approvals` when `storagePath`
    is set, or `./.strix-approvals` otherwise. `~` and `~/` are expanded
    to `os.homedir()` consistent with `storagePath`'s tilde handling.
    Optional `timeoutMs` (default 5min) and `pollIntervalMs` (default
    250ms) tunables.
  - **`"terminal"`** — explicit alias for the legacy default. Useful
    when an operator is testing the proxy directly from a TTY and wants
    to see the y/N prompt.
- Resolution order pinned and tested:
  1. Programmatic `approval.prompt` function (always wins)
  2. `approval.enabled === false`
  3. `approval.autoApprove === true` (long form of `type: "auto"`)
  4. `approval.type === "auto" | "file" | "terminal"`
  5. Unknown `type` ⇒ startup error (fail-fast, not silent fail-closed)
- 8 new tests covering each resolution branch.

### Fixed
- Unknown `approval.type` values now throw at startup with the message
  `unknown approval.type 'X' — expected "terminal", "file", or "auto"`,
  instead of silently falling through to a deny-everything state.

### Migration
- **`{enabled: false}`** (the docs-example default) is unchanged.
- **`{enabled: true}`** (no `type`) preserves the v0.1.2 behavior
  (defaults to `terminalApprove`, fails closed in non-TTY contexts).
- New JSON-config-friendly shapes for headless deployments:
  ```jsonc
  "approval": {
    "enabled": true,
    "type": "file",
    "requestDir": "~/.strix-gateway/approvals",
    "timeoutMs": 300000
  }
  ```
  or for demos:
  ```jsonc
  "approval": { "enabled": true, "type": "auto" }
  ```

### Verification
- 37 tests pass under `node --test`; 1 skipped (network-gated tarball
  install gate, opt in via `STRIX_RUN_TARBALL_INSTALL=1`).

## [0.1.2]

Closes the verifiability gap surfaced by a fresh dogfood run on Windows
(May 25 2026): receipts were correctly signed and written to JSONL on
disk, but the signing key was discarded the instant the proxy exited.
Every receipt produced under v0.1.0 / v0.1.1 carried a `signingKeyId`
(e.g. `strix-notion`) pointing at a key that no longer existed
anywhere — so `@strixgov/verifier` reported `KEY_NOT_FOUND` for every
local-mode receipt. Trust property was "tamper-evident at write time"
but not "externally re-verifiable after restart."

### Fixed
- **`startProxy` now persists the signing keypair to disk when
  `storagePath` is set.** Files land at:
  - `<storagePath>/keys/signing-key.pem` (PKCS8 PEM, mode 0600)
  - `<storagePath>/keys/public-jwk.json` (public JWK with `kid`, `kty`,
    `crv`, `x` — mode 0644)
  The same `kid` (e.g. `strix-notion`) is reused across restarts via
  `loadOrCreateSigningKey()` from `@strixgov/tool-gateway`, so JSONL
  receipts are independently verifiable after the proxy exits:
  ```sh
  npx @strixgov/verifier chain ~/.strix-gateway/receipts.jsonl \
    --jwks ~/.strix-gateway/keys/public-jwk.json
  ```
  Caller-supplied `opts.signingKey` still wins over disk persistence —
  operators integrating with a KMS or secrets manager are unaffected.
  When neither `signingKey` nor `storagePath` is set, behavior matches
  v0.1.1 (in-memory ephemeral key) — preserved as the default for tests
  and embedded use cases.
- A new `signing.key.resolved` audit event fires on the persistent
  path with `{source: "persistent", kid, keyPath}` so operators can
  confirm the disk-load happened.

### Breaking changes
- None. `startProxy` is already async; the new `loadOrCreateSigningKey`
  call slots into the existing async flow without changing the
  `governMCPServer` (synchronous) contract.

### Notes for existing users
- **Receipts produced under v0.1.0 / v0.1.1 remain unverifiable.** Their
  signing keys were ephemeral and are not recoverable. Starting with
  0.1.2, every new receipt written under a `storagePath` deployment is
  verifiable for the life of the persisted key.
- The first start under 0.1.2 generates a fresh keypair. Subsequent
  starts reuse it. To force key rotation, delete `<storagePath>/keys/`
  before restart; the next start will regenerate.

### Verification
- 4 new tests in `test/proxy-end-to-end.test.mjs`:
  - Disk files (PEM + JWK) created with correct shape + kid
  - kid survives a restart (the demo-story invariant)
  - Caller-supplied `signingKey` bypasses disk persistence
  - No-`storagePath` path preserves v0.1.1 in-memory default

## [0.1.1]

Bug-fix release that closes the gap surfaced when a fresh user ran the
"5-line integration (Claude Desktop)" path end-to-end and the proxy
exited at startup with `Cannot find package '@strixgov/capabilities-mcp-common'`.

### Fixed
- **`@strixgov/capabilities-mcp-common` is now a runtime `dependencies`
  entry, not a `devDependencies`-only listing.** Previously, every user
  who installed the proxy globally (`npm install -g @strixgov/mcp-proxy`)
  also had to discover and run a second `npm install -g
  @strixgov/capabilities-mcp-common` before the example config in the
  README would load — because npm doesn't install devDependencies for
  globally-installed packages. The README documents the companion pack
  as the default capability source, so it's a hard runtime dependency.
  This was a release blocker for the "zero-friction first run" claim
  in the README.
- **Clearer error when a `capabilities` import path can't be resolved.**
  `resolveCapabilities()` now catches `ERR_MODULE_NOT_FOUND` (and the
  related `Cannot find package` shape) and re-throws with an actionable
  hint pointing the operator at `npm install -g <pack>`. Previously
  the operator saw the bare Node loader error, which doesn't tell them
  how to fix it.

### Verification
- All 25 tests under `node --test` continue to pass.
- Manual dogfood: `npm install -g @strixgov/mcp-proxy@0.1.1` followed
  by `strix-mcp-proxy --config <path>` resolves
  `@strixgov/capabilities-mcp-common/notion` without a second install.

## [0.1.0]

Initial release. The Strix MCP Proxy — a standalone process that
wraps any upstream MCP server with governance, with **zero changes**
to the upstream's tool implementations.

This is the **distribution wedge** for governed agent tool execution
per [`docs/strategy/mcp-mode-ladder-v1.md`](https://github.com/Strixgov/strix/tree/main/docs/strategy/mcp-mode-ladder-v1.md):
fastest path to "Strix governs every MCP call on this machine,"
designed so Mode 3 (Capability-Enforced) is the v0.2.0 upgrade path
rather than a v1.0 rewrite.

### Added
- `COMMERCIAL.md` — plain-English summary of the ELv2 boundary,
  designed for both the developer evaluating the proxy (30-second
  decision tree) and the legal / procurement team reviewing it
  (10-row scenarios table with ✅ / 💰 / ⚠️ outcomes). Mirrors the
  posture of `@strixgov/mcp-adapter`'s COMMERCIAL.md with
  proxy-specific deployment scenarios (multi-tenant gateway, MSP,
  on-prem appliance). Ships in the npm tarball via the `files`
  allowlist.
- `strix-mcp-proxy` CLI — spawn over stdio in place of any upstream
  MCP server; configure via flags or a JSON config file. Compatible
  with Claude Desktop, mcp-cli, IDE integrations, and any other
  MCP-aware client that spawns its servers as child processes.
- `startProxy(opts)` programmatic API in `src/index.mjs` for
  embedding the proxy in a host process or test harness.
- `loadConfig(filePath)` + `resolveCapabilities(spec)` config-loader
  helpers — validated config-file shape, ~`/` expansion in
  `storagePath`, dynamic import of companion-pack capability arrays.
- Companion-pack-aware classification — accepts any
  `@strixgov/capabilities-mcp-common/*` import path via the
  `capabilities` config field. Heuristic fallback for unknown tools.
- Local-mode (in-memory + JSONL) signed Ed25519 receipts; opt-in
  connected mode (sync to `strixgov.com`) via `STRIX_API_KEY` +
  `STRIX_TENANT_ID` per the mcp-adapter contract.
- Approval gate plumbing — wired to `@strixgov/tool-gateway`'s
  approver interface; consumers supply their own
  Slack / webhook / web UI / terminal approver.
- Actor context forwarding — clients that put
  `_meta.strix_actor_id` / `_meta.strix_actor_role` on a callTool
  request get those fields bound into the receipt.
- Test mode (`transport: { kind: "test", ... }`) — caller supplies
  an `InMemoryTransport` pair so the full proxy pipeline can be
  exercised in-process without spawning subprocesses. Used by the
  end-to-end test suite.

### Verification
- 25 tests pass under `node --test` (+1 skipped: the network-gated
  tarball install smoke; opt in with `STRIX_RUN_TARBALL_INSTALL=1`):
  - `test/proxy-end-to-end.test.mjs` — full pipeline with linked
    InMemoryTransport pairs; ALLOW round-trip, DENY blocks the
    upstream + still emits signed receipt, companion-pack canonical
    receipt ids, actor-context forwarding, audit-event lifecycle,
    riskOverrides batch gating, startProxy validation errors.
  - `test/config.test.mjs` — config-file loader validation, ~/
    expansion, companion-pack dynamic import resolution.
  - `test/cli.test.mjs` — `--help`, `--version`, missing-arg errors,
    missing-file errors.
- Companion-pack lookup uses `cap.name` indexing so server-prefixed
  tool names (`notion-fetch`, `slack_send_message`) match the pack
  rather than falling through to the MEDIUM EXECUTE heuristic.

### Mode coverage
- **Mode 1 (Observed)** — every call produces a signed receipt.
- **Mode 2 (Approval-Gated)** — HIGH / CRITICAL or rule-targeted
  calls held at the action boundary; approver identity bound to
  the receipt; non-retroactive.
- **Mode 3 (Capability-Enforced)** — explicitly deferred to v0.2.0.
  The design seam (`buildUpstreamIface()` in `src/proxy.mjs`) is the
  single place where `execution_authorization_v1` token mint +
  transport will attach. The cryptographic primitive is already
  shipped at `@strixgov/mcp-token-validator`.

### License
- Source-available under [Elastic License 2.0](./LICENSE) — per the
  packaging spec at `docs/strategy/mcp-adapter-packaging-v1.md`,
  every commercial-tier package in the Strix bundle ships under
  ELv2; the trust primitives stay MIT.
- **NOTE for first publish:** verify the bundled `LICENSE` text
  against the canonical Elastic License 2.0 at
  https://www.elastic.co/licensing/elastic-license before tagging
  `mcp-proxy-v0.1.0`. The bundled text is the agent's best
  reproduction of the canonical license and should be reviewed by
  legal counsel before going live.

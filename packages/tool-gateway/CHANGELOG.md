# Changelog

All notable changes to `@strixgov/tool-gateway` are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.7] - 2026-12-29

### Security
- **`fileApprover` left a request file behind when its process was killed.** The file holds the call's arguments, and
  nothing removed it, even after a restart. Requests past their own timeout are now deleted when an approver is created,
  again when the ones found then expire, and on each call. A request another gateway in the same folder is still waiting
  on is kept. A file that records no timeout is kept for 24 hours.

## [0.5.6] - 2026-12-25

### Added
- `fileApprover` accepts `serverId` and names it in the request file, so the approver sees and signs which server a call is for.

## [0.5.5] - 2026-12-25

### Added
- `receiptWitness` writes a second copy of each receipt's id and chain hash before the call runs, so a removed last receipt can be noticed. If the copy cannot be written within 3 seconds the call is refused (`RECEIPT_WITNESS_FAILED`). `fileReceiptWitness(path)` appends to a file. Off by default. No receipt field changes.
- The executor passed to `execute` gets `{ receipt }` as a second argument, and an MCP handler gets `{ receiptId }`, so a tool can record which receipt allowed its change.
- `approval.keepEvidence: true` keeps each signed approval in `signed-approvals.jsonl` beside the receipts, so who approved a call can be checked later; before, the signed answer was deleted once read. Off by default because the file holds the call's arguments. The approval is stored before the receipt. If it is unsigned, describes a different call from the one about to run, or cannot be written, the call is denied (`APPROVAL_EVIDENCE_FAILED`). It is never sent in connected mode. The signed receipt is unchanged. Custom storage drivers need `appendApprovalEvidence()`; startup fails without it.

## [0.5.4] - 2026-12-24

- **Processes sharing a receipt directory now write one unbroken chain.** Two editor windows on the same MCP server start two gateways on the same files. Each read the last receipt and appended without seeing the other, so the chain forked and `strix-verify chain` failed on receipts nobody had touched (each signature still verified). The read and the append now happen under a lock file, `chain.lock`. If the lock cannot be taken within 15 seconds the receipt is not written and the call does not run. A lock left by a process that died is cleared after 10 seconds. Receipts already forked stay forked.
- **Two processes creating the signing key at the same moment now end up with the same key.** Before, about one simultaneous first start in five left them signing with different keys under one key id, and the losing process's receipts could not be verified. An existing private key is never replaced; if only its public file is missing, that file is rebuilt.
- New `JsonlStorage.withChainLock(fn)`. A custom storage driver may implement it; one that does not behaves as before. No receipt, key or signature format changes.

## [0.5.3] - 2026-12-02

- A DENY receipt now carries the reason it was denied (`denialReason`) as an UNSIGNED field set at mint time, so it is persisted with the receipt; before, it was attached after the write and a file store never kept it. The signed payload is unchanged (frozen schema); the field is advisory metadata, never proof. Rate-limit refusals, a prompt that could not run (`PROMPT_FAILED`) and a user or approver refusal each carry their own reason. This was merged to `main` on 2026-11-29 under version 0.5.2 after 0.5.2 had already been published (2026-11-09), so the npm 0.5.2 does not have it; `@strixgov/mcp-proxy` 0.3.1, which pins 0.5.2, therefore reports `[reason: DENIED]` where its tests expect `[reason: PROMPT_FAILED]`. 0.5.3 carries the change; `@strixgov/mcp-proxy` 0.3.2 pins it.
- The shipped test suite grows from 12 suites (115 tests) to 14 (123 tests): `denial-reason.test.mjs` and `policy-no-widening.test.mjs` (policy precedence and no-widening) join it. The runner's floor moves from 100 to 110 tests. No other source change.

## [0.5.2] - 2026-11-09

- The published package now ships a runnable test suite: `npm test` runs `scripts/run-tests.mjs` over the 12 suites that need no sibling monorepo package (115 tests). It exits non-zero on zero test files, zero tests, an unreadable summary, or fewer than 100 tests. 0.5.0 and 0.5.1 shipped no tests, so `npm test` there exited 0 with 0 tests. Suites that import sibling monorepo sources stay in the repository only. One source fix: `DurableApprovalLedger` (semgrep adapter) required `dir.startsWith("/")`, so it rejected every Windows directory; it now uses `path.isAbsolute`, unchanged on POSIX. Found when the shipped suite failed on Windows.

## [0.5.1] - 2026-11-07

- `fileApprover` accepts `requireSignedResponse` and `approverKeys`. An approving response must carry an Ed25519 signature over the exact request file (request id, SHA-256 of the request bytes, decision, time, key id). Unsigned, wrongly signed, replayed, stale or flipped responses are denied; the approver identity comes from the verified key. Denials need no signature. Misconfiguration throws at construction. Off by default; existing behaviour is unchanged.
- New exports: `signApprovalResponse`, `verifyApprovalResponse`, `approvalPreimage`, `approverKeyId`, `normalizeApproverKeys`, `sha256Hex`, `APPROVAL_SIGNATURE_VERSION`.
- `ApprovalResult.reason` gains `APPROVAL_UNSIGNED` and `APPROVAL_SIGNATURE_INVALID`. Receipt `approvalReason` is outside the signed payload, so no signed schema changes.

## [0.5.0] - 2026-08-03

Minor, not a patch: this release adds the signed post-execution outcome
surface. Consumers pinning `^0.4.1` will NOT receive it — the four in-repo
`workspace:^0.4.1` ranges (mcp-proxy, capabilities-mcp-common,
capabilities-odysseus, strix-ct-sequencer) were moved to `workspace:^0.5.0` in
the same change, because `pnpm publish` substitutes those ranges verbatim into
the published tarball and `^0.4.1` excludes 0.5.0.

### Added
- Signed post-execution outcome v1, deliberately separate from the existing
  pre-invocation authorization receipt. Outcomes bind the authorization receipt,
  observed `SUCCEEDED` / `FAILED` / `UNKNOWN` state, result hash or error code,
  tenant, environment, signing key ID, algorithm, and outcome hash.
- Append-only memory and JSONL outcome-storage drivers.
- Independent outcome verification helpers and a published JSON Schema.
- Signer/verifier canonical-byte parity tests, tamper tests, wrong-key,
  wrong-algorithm, missing-key, malformed-state, and authorization-link tests.

### Fixed
- `terminalApprove` no longer writes to stdout in a headless process. Its
  non-interactive guard compared `isTTY === false`, but Node marks a TTY with
  `isTTY === true` and leaves the property `undefined` on pipes, files and
  sockets — so the guard never fired for a spawned or piped process. Headless
  callers fell through to a human prompt banner on stdout and then blocked on
  readline for the full timeout (default 60s) before denying. The guard now
  requires both ends to be real TTYs and returns `PROMPT_FAILED` before any
  write. Callers injecting their own streams are unaffected: a stream with
  `isTTY: true` still exercises the prompt path.

### Security
- Outcome verification rejects fields outside the signed schema so unsigned
  display extensions cannot alter apparent execution state.
- A present signature with no resolvable key is reported as `KEY_NOT_FOUND`,
  distinct from an unsigned record.
- The `terminalApprove` fix above matters most for `@strixgov/mcp-proxy`, whose
  MCP JSON-RPC channel **is** stdout: a prompt banner written there corrupted
  the protocol stream a client was parsing. Both the old and new headless paths
  deny, so no action was ever wrongly authorized.

## [0.4.1]

### Changed
- Republished from a fresh commit. The `tool-gateway-v0.4.0` git tag was
  created against an outdated commit (six files behind main, predating the
  v0.4 backlog merges) and the registry publish never fired. v0.4.1 is the
  first published artifact; functionally equivalent to the intended v0.4.0
  content with no source changes versus current `main`.

## [0.4.0]

### Added
- v0.4-stable connected-mode wire envelope: `timestamp` + `nonce` for replay
  defense, timing-safe HMAC verification.
- `RateLimiter` unique-actor cap.
- Snapshot canonical-parity test against `@strixgov/verifier`.
- Connected-mode wire-envelope schema test.

### Changed
- Snapshots and registry now dispatch on `schemaVersion`.
- `onSyncError` now invoked via `queueMicrotask` so handler errors cannot
  starve the sync loop.

## [0.3.1]

### Fixed
- Verifier README typos; corrected `KeyRing`/`SigningKey` contradiction.
- Unexpanded `~` paths in storage examples.
- `Gateway.connectedSyncer` type drift between runtime and `.d.ts`.

### Added
- Companion-pack `.d.ts`-↔-runtime parity smoke test.

## [0.3.0]

### Added
- Experimental `connectedMode` (wire format `v0.3-experimental`) for
  upstream sync of receipts and snapshots. Fail-open: local execution
  is never blocked by upstream availability.
- Companion-pack ecosystem: `@strixgov/capabilities-claude-code` and
  `@strixgov/capabilities-mcp-common` ship pre-classified registries.

## [0.2.0]

### Added
- Multi-key `KeyRing` with rotation and doubly-signed chain snapshots
  at every key handoff.
- Per-capability sliding-window rate limits.
- Threshold-based escalation hooks.
- HMAC-signed `webhookApprover`.
- Signature-verified shared capability registry.

## [0.1.1]

### Added
- Receipt schema v2: binds `policyVersion` (content-addressable), `tenantId`,
  `environment`. v1 receipts continue to verify (verifier dispatches on
  `schemaVersion`).
- `Gateway` is an `EventEmitter`.
- `fileApprover` for headless / CI use.

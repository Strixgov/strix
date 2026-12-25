# Changelog

All notable changes to `@strixgov/guard` are documented here.

## [Unreleased]

## [0.3.0] - 2026-12-24

A minor version, not a patch: the newly pinned proxy refuses calls that 0.2.0
let through or held.

### Changed
- Generated entries launch `@strixgov/mcp-proxy@0.3.3` (was 0.2.4). With it, by
  default: a call whose arguments contain a credential-shaped string is refused
  and not sent (`SECRET_IN_ARGUMENTS`); a tool whose definition changes after it
  was first seen is refused until you repin it; and a denied call names its
  reason to the client (`USER_DENIED`, `APPROVAL_UNSIGNED`).
- `approve` without an approver key now refuses. An unsigned approval needs
  `--unsigned-approvals` on each command. Before, it wrote an unsigned response
  with a warning.

### Fixed (security review, 2026-12-24)
These affect 0.2.0 and earlier. The first two are fixed by the proxy this release launches.
- **Writes could run without approval on a known server.** A tool the capability pack does not list was judged by its
  name, so `search_and_replace` or `get_or_create_branch` counted as a read. Now only a read the pack names runs
  without a person (`classifiedReadsOnly`), and a tool that declares itself destructive is always held.
- **A call the agent had given up on could still run** when approved later. It is now withdrawn.
- **A request could change what you were shown.** Control characters in the agent's text could redraw the terminal, and
  arguments past 2,000 characters were cut. `approve` and `pending` now escape them, and `approve` shows every argument,
  with a field-by-field list after a long one.
- **Two client configs with the same server name were mixed up.** Both used one file, so one could run with the other's
  upstream and credentials, and `uninstall` could write one's token into the other. Each now keeps its own.
- **A server name could be used as a file path**, overwriting a `.json` file outside `~/.strix-guard`.
- Wrapping dropped `cwd`, `timeout`, `disabled` and `envFile`, and broke `${VAR}` in `env`. They are kept, and
  `uninstall` puts the entry back as it was. A server with `${...}` in its command or arguments is left unwrapped and
  reported as not governed, because only the client can expand it.
- Guard's proxies never copy receipts to a hosted Strix (`connectedMode: false`), whatever is in the environment.
- `init --webhook` now also applies to servers already wrapped.
- The coverage audit no longer counts another program that is merely passed the proxy's name as an argument.
- `approve` writes its answer in one step, so the proxy cannot read half of it.
- `approve` reports when the request stopped waiting while you were typing, instead of printing APPROVED.

### Upgrading
Run `npx @strixgov/guard@0.3.0 init` again and restart your MCP client. Servers
wrapped by an older Guard are re-pointed at the new proxy and get the new settings.
If two of your client configs have a server with the same name, check both entries: an
older Guard may already have mixed them up. Your originals are in `~/.strix-guard/backups/`.
More calls will ask for approval than before. Your approver key,
proxy configs and receipts are kept.

## [0.2.0] - 2026-11-15

### Changed (breaking)
- **Signed approvals are the default.** `init` requires an approver key and
  writes proxy configs that refuse any approval not signed by it. In a
  terminal, `init` creates the key if there is none (passphrase typed twice,
  never read from arguments, the environment or a pipe). Outside a terminal it
  refuses and says how to proceed. `--unsigned-approvals` opts out explicitly
  and prints a warning: unsigned approvals are files that any process running
  as you can write. `--signed-approvals` is still accepted and does nothing new.
- Re-running `init` upgrades what an older Guard wrote: entries it wrapped are
  re-pointed at the newly pinned proxy (their proxy configs are kept), and with
  an approver key their proxy configs are made to require signed approvals.
  Entries that launch the proxy with a config outside the Guard home are left
  alone.
- Generated entries launch `@strixgov/mcp-proxy@0.2.4`, which pins its Strix
  dependencies (tool-gateway, mcp-adapter, capabilities-mcp-common) exactly.
  Before this, a proxy pinned by Guard still resolved tool-gateway within a
  range, so a new tool-gateway release changed what existing installs ran.
- `engines.node` is `>=20` (Node 18 is end of life).

### Added
- `strix-guard uninstall [--config <path>] [--dry-run]`: restores each wrapped
  server's original command, args and env from its Guard proxy config, keeps
  any edits made to the client config after `init`, backs the config up first,
  and leaves `~/.strix-guard` (and its receipts) in place. Entries that launch
  the proxy with a config outside the Guard home, or whose proxy config is
  missing, are reported and left alone.
- On Windows, generated entries launch the proxy through `cmd /c npx …`,
  because MCP clients spawn commands without a shell and Node cannot spawn the
  `npx.cmd` shim that way. The coverage audit and `init` recognise both forms.
- `npm test` runs `scripts/run-tests.mjs`, which lists the test files itself
  (no shell glob, so it works on Windows) and exits non-zero on no tests, an
  unreadable summary or fewer than 45 tests (54 at 0.2.0).

## [0.1.4] - 2026-11-08
- Signed approvals (opt in): `approver init|show`, `init --signed-approvals`,
  signed `approve`. Pinned proxy version, structural wrapped-entry detection,
  verified proxy routes in the coverage audit, owner-only backups.

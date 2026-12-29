# @strixgov/mcp-proxy

**Put an authorization decision in front of the MCP tools your agent already uses. Point your MCP client at the proxy instead of the underlying server — every `callTool` is intercepted, evaluated against policy, and produces a signed Ed25519 receipt, whether the call was allowed or refused. Reads you classify as low-risk pass; writes and unclassified tools stop and wait for a person under Guard's defaults, or as your config says.**

## Choose your path

| You want | Use | Licence |
|---|---|---|
| The fastest start: wrap the MCP servers in Claude Code, Claude Desktop or Cursor (designed for all three; only Claude Code has been observed end to end, through Guard with unsigned approvals and with a hand-written config; signed approvals have not been exercised with a person), with signed approvals, in one command | [`npx @strixgov/guard init`](https://www.npmjs.com/package/@strixgov/guard) (Guard configures this proxy for you) | Guard: MIT |
| Hand-written policy for one server, a CI job, or a server Guard does not know | This package: `strix-mcp-proxy --config <file>` | Elastic-2.0 (free to use; see [`COMMERCIAL.md`](./COMMERCIAL.md)) |
| Governance inside your own MCP server code, no extra process | [`@strixgov/mcp-adapter`](https://www.npmjs.com/package/@strixgov/mcp-adapter) | Elastic-2.0 |
| To check a receipt without trusting Strix | [`@strixgov/verifier`](https://www.npmjs.com/package/@strixgov/verifier) | MIT |
| Hosted approvals, retention, enterprise features, a pilot | Email `sales@strixgov.com` (person-assisted today; there is no self-serve path from a local install to a hosted tenant) | Commercial |

What this gives you, and what it does not: the proxy decides by tool name and the classification you configure, and records what it decided. It does not read the SQL or message body to infer intent, it covers only the calls routed through it, and a signature authenticates a record without proving the policy was right or that the upstream tool did what it reported.

```sh
npm install -g @strixgov/mcp-proxy
strix-mcp-proxy --config ./proxy-config.json
```

### Try it safely first (0.2.5 and later)

A synthetic notes server ships in the package, so you can see the whole loop before routing anything real.
Nothing leaves your machine and no credential is involved.

```sh
npm install @strixgov/mcp-proxy
node node_modules/@strixgov/mcp-proxy/examples/synthetic-server/quickstart.mjs
```

In about three seconds it shows a classified read passing, a write pausing (the notes file is unchanged while
it waits), a person approving it so it runs, a second write refused, a call your policy denies never running,
and the four signed receipts that left. It then prints the `@strixgov/verifier` command that checks them.
A receipt is evidence of the proxy's recorded decision; it does not by itself prove the downstream server
executed the action. The notes file change is what shows that in this walkthrough. To write your own
config, start from `examples/synthetic-server/proxy-config.json`.

### Compatibility, as observed

Only what has been run is marked Observed. Needs Node 20 or later for Guard (18 or later for the proxy alone) and an MCP server your client starts with a command.

| Client or platform | Setup | Transport | Status | Detail |
|---|---|---|---|---|
| Claude Code 2.1.330 | Hand-written proxy config via --mcp-config | stdio | Observed | Read allowed; one write held then approved; one write held then refused; receipts verified offline. 2026-11-21, Linux container, Node 22, scripted approver, unsigned file approvals. |
| Scripted MCP client (SDK 1.29.0) | Guard init, and the synthetic quickstart | stdio | Observed | Guard init output accepted without edits; the quickstart loop runs. 2026-11-05 and 2026-11-22. A script, not a person or a product client. |
| Claude Code 2.1.330 | Guard init (unsigned approvals) | stdio | Observed | Read allowed; one write held then approved with guard approve; one held then refused with guard deny; receipts verified offline. 2026-11-22, Linux container, Node 22, scripted approver. Signed approvals not exercised. |
| Claude Desktop | Guard init or hand-written config | stdio | Not tested | Designed for; no run. |
| Cursor | Guard init or hand-written config | stdio | Not tested | Designed for; no run. |
| Windows | Guard writes a cmd /c npx entry | stdio | Not tested | Written by design because clients start commands without a shell; no run. |
| macOS | Any | stdio | Not tested | No run. |
| Clean machine, cold install | Any | stdio | Not tested | Every run so far was on a build container with the monorepo present. |
| A person approving at a terminal | Signed approvals | stdio | Not tested | Approvals so far came from a script. |
| Hosted MCP server over Streamable HTTP: `https://mcp.deepwiki.com/mcp` (public, no credential) | Programmatic `startProxy({ upstream: { url } })`, scripted SDK client | stdio in, HTTPS out | Observed | Three tools listed; one call allowed and answered; authorization receipt and execution outcome both verified with the proxy key. 2026-11-29, Linux container, Node 22. Unreleased code (0.3.0 source), not the npm package. One server, no credential, implementer run. |
| Hosted MCP servers that need a credential (header sourced from an env var) | Config `upstream.url` + `headers` | stdio in, HTTPS out | Not tested | Exercised only against a local test server on loopback. No vendor server with a credential has been run. |
| Hosted MCP servers over legacy HTTP+SSE | Any | HTTP | Not supported | Only Streamable HTTP is implemented. |
| An MCP client that itself connects to a URL | Any | HTTP (proxy listens) | Not supported | The proxy does not listen on HTTP. The client must start the proxy over stdio. |

Real upstream server observed: the published reference filesystem server (`@modelcontextprotocol/server-filesystem`) on a scratch directory, in one Claude Code run on 2026-11-21. Evidence: `docs/evidence/mcp-proxy-real-client-2026-11-21/`. The synthetic notes server shipped for the quickstart is a demonstration, not a real upstream, and shows nothing about any other server. Hosted server observed over Streamable HTTP: `https://mcp.deepwiki.com/mcp`, one scripted run on 2026-11-29 against the unreleased 0.3.0 source (no credential, implementer run); evidence: `docs/evidence/mcp-proxy-http-upstream-2026-11-29/`.

Compared to `@strixgov/mcp-adapter`, which is a library you integrate into
your own MCP server code: the proxy is a **standalone process** you run in
front of any existing MCP server, with **zero changes** to your tool
implementations. It's the "change your MCP endpoint" path — the lowest-friction
way to put Strix governance in front of an agent in production.

## What it does

```
MCP Client ──stdio──▶ [strix-mcp-proxy] ──stdio──▶ Upstream MCP Server (Notion, GitHub, Filesystem, …)
                            ▲
                            │
                    governMCPServer:
                    classify → policy → approval → receipt
```

For every incoming `callTool`:

1. **Classify** the tool via the configured companion pack (heuristic fallback for unknown).
2. **Evaluate** policy — `ALLOW` / `DENY` / `APPROVAL_REQUIRED`.
3. **Hold** for an approver when policy demands it.
4. **Execute** via the upstream MCP server (only on `ALLOW`).
5. **Sign** an Ed25519 receipt — allowed or denied — verifiable offline by `@strixgov/verifier` against the proxy's own public key (`public-jwk.json`).

Tool implementations are untouched. The MCP client (Claude Desktop, mcp-cli,
IDE integration, your own code) doesn't need to know Strix exists — it just
spawns this proxy in place of the upstream server.

> **Transport scope.** Versions through 0.2.5 wrap only **stdio** upstreams (the
> `command` / `args` pattern). Since 0.3.0 the proxy also supports an **HTTP upstream**: the
> client still starts the proxy over stdio, and the proxy reaches a hosted MCP server over
> Streamable HTTP (`upstream.url`, see [HTTP upstream](#http-upstream-since-030)).
>
> What that does and does not cover: a call governed this way is governed only because the
> client was pointed at the proxy instead of the vendor URL. A client configured with the
> vendor URL directly (Claude Desktop's "Add connector" pattern, for example) talks to the
> vendor and never reaches the proxy. The proxy does not listen on HTTP, does not support
> legacy HTTP+SSE servers, and does not run an OAuth flow. Preventing a client from reaching
> the vendor directly is
> [Posture B](https://github.com/Strixgov/strix/tree/main/docs/architecture/mcp-mode-3-enforcement-v1.md)
> in the Mode 3 architecture and is not built.

## Tool-definition pinning (since 0.3.0)

On by default. The first time the proxy sees a tool it hashes the tool's
name, description, input schema and annotations. Before every call it re-reads the upstream's
definitions. If a tool's definition changed since it was pinned:

- `toolPinning: "block"` (default): the tool is hidden from `tools/list`, and a call to it is
  refused before it reaches the upstream, with a signed DENY receipt (`denialReason:
  TOOL_DEFINITION_CHANGED`).
- `"warn"`: the change is reported in the audit stream (`tools.definition_changed`) and the call proceeds.
- `"off"`: no pinning.

Pins are kept in `<storagePath>/tool-pins.json`, so a change made while the proxy was stopped is
caught at the next start. To accept a change, restart with `--repin-tools` (or `repinTools: true`).

What it does not cover: the pin is over what the server *says* the tool is, not what its code
does. The pin file is unsigned, so anyone who can write it can change the pins. The first
definition the proxy sees is trusted.

**A guess is not a classification.** A tool the capability list does not name is classified from its name, and
`search_and_replace` begins with "search". If your policy lets LOW calls run, set `classifiedReadsOnly: true`: then
only a tool the list names with mode `READ` can be LOW.

Related options: `hideDeniedTools: true` leaves tools that policy always denies out of
`tools/list` (calling one by name is still refused). `rateLimits` takes
`{ "<capability id or prefix.*>": { "windowMs": 60000, "max": 10 } }` and refuses calls over the limit.

## Credential scanning (since 0.3.0)

On for arguments by default. A policy engine that decides on a tool's name and risk class
cannot see what a call carries. The proxy therefore also checks the call's content:

- **Arguments (outbound), `secretScanning.arguments`:** `block` (default) refuses a call whose arguments contain
  a credential-shaped string, before the upstream is contacted, with a signed DENY (`denialReason:
  SECRET_IN_ARGUMENTS`). `warn` reports it in the audit stream and allows the call. `off` disables the check.
- **Results (inbound), `secretScanning.results`:** `warn` (default) reports a credential-shaped string in a tool's
  result and returns the result unchanged. `redact` replaces each match with `[REDACTED:<kind>]` before the client
  sees it. The signed outcome is recorded over the upstream's answer as received; only the client's copy is
  rewritten.
- Formats: AWS access key ids, GitHub tokens (classic and fine-grained), GitLab tokens, Slack tokens, Stripe keys
  and webhook secrets, Google API keys and OAuth tokens, Anthropic and OpenAI keys, Hugging Face tokens,
  SendGrid keys, npm tokens, private-key blocks (matched through the END line, or to the end of the text when
  there is none), JWTs, and `scheme://user:password@host` URLs. Each is matched on a distinctive prefix or
  marker, to keep false positives rare. A letter or digit directly beside the value means it is part of a
  longer word and is not matched; an underscore or hyphen counts as a delimiter.
- In `block` mode the matched text is not put in a receipt, audit event or log: findings carry the kind and the
  JSON path (a credential used as an object key is masked in the path), and the denial receipt binds the
  arguments with the credential replaced by its marker. In `warn` and `off` modes the call is sent unchanged: the
  receipt hashes the real arguments, and an approval request shows them.
- A value too deep or too large to scan completely is reported as `scan_limit_exceeded`; `block` treats it as a
  finding, so an argument with more than 10,000 nodes, nesting deeper than 32 levels or a string over 1,000,000
  characters is refused in `block` mode even when it holds no credential.
- Error messages from the upstream are scrubbed in the audit stream, and in the client's copy in `redact` mode.
  Tool names and the actor fields a client puts in `_meta` are recorded as given.
- Image, audio and binary resource content is base64 and is not decoded: the audit stream records
  `result.unscanned_content` when a result carries any.

```json
{ "secretScanning": { "arguments": "block", "results": "redact" } }
```

What it does not do: it is not data-loss prevention. It does not find a password in prose, a card number,
personal data (see [Hide personal data](#hide-personal-data-in-results-not-yet-on-npm)), or a secret in a format not listed above, and a clean scan means "no listed format found", not
"no secret present". A credential that is encoded (base64, hex, URL-encoding), split across fields or interleaved
with zero-width characters is not matched, so `block` does not stop an agent that deliberately disguises one. In
`redact` mode, anything past 10,000 nodes or 32 levels of nesting is replaced with `[UNSCANNED:limit]` and a string
over 1,000,000 characters with `[UNSCANNED:string-too-large]`, so unscanned text is not returned; the audit stream
reports `scan_limit_exceeded`. A person who must send a credential on purpose sets `arguments` to `warn` or `off`.

## Hide personal data in results (since 0.3.4)

```json
{ "personalData": { "fields": ["name", "date_of_birth", "address"] } }
```

The agent receives `[HIDDEN:name]` instead of the value. Two things are hidden:

- **The fields you list**, wherever they appear in a JSON result, at any depth. `date_of_birth`, `dateOfBirth` and
  `Date of Birth` count as the same field. The whole value is hidden.
- **Emails, phone numbers, US social security numbers and payment card numbers** in any text, whether or not you list
  a field. Narrow this with `formats`: any of `email`, `phone`, `us_ssn`, `payment_card`.

It covers results, error messages, and whatever a call hook returns. `"mode": "warn"` only reports. The audit stream
says what kind was hidden and how many, never the value. A result too large or deeply nested to check is withheld.

It works by field name and by format, so it does **not** find a name or address in a sentence, in CSV, or under a
field you did not list. It does not look inside images, audio or base64 files. When you list fields and a result is not JSON, the audit stream records
`result.fields_not_checked`. Phone matching covers `+` international numbers and US numbers with separators, and can
hide other numbers of the same shape. A hidden number becomes text, which a client that checks `outputSchema` may
reject. It changes only what the agent sees: the approver sees the arguments, and the signed outcome covers the
original result. The surest protection is still a database view that leaves those columns out.

## Prove nothing was removed or went around (since 0.3.4)

- `"receiptWitnessFile": "/mnt/audit/heads.jsonl"` writes a second copy of each receipt's id and chain hash before the
  call runs. If it cannot be written within 3 seconds, the call is refused. The path must be outside `storagePath`, in a folder that
  already exists. Check it with `strix-verify chain ... --witness`.
- `"forwardReceiptId": true` sends the receipt id to the upstream in `_meta["com.strixgov/receipt-id"]`, so your tool
  can record it next to the change it makes. `strix-verify changes` then finds PostgreSQL changes with no receipt.

**Checking either one needs `@strixgov/verifier` 1.26.0 or later.** Version 1.25.1 and earlier ignore
`--witness` and can report success on a file whose last receipt was removed. `npm view @strixgov/verifier version` shows
what npm serves.

How to set up both checks, and what they cannot see, is in the `@strixgov/verifier` README.

## Argument rules (since 0.3.0)

`argumentRules` constrains what a call may carry, per tool name (or `*` for every tool):

```json
{
  "argumentRules": {
    "transfer_funds": [
      { "path": "amount", "max": 500 },
      { "path": "currency", "in": ["USD", "EUR"] }
    ],
    "read_file": [{ "path": "path", "withinPath": "/srv/data" }],
    "*": [{ "path": "query", "maxLength": 2000 }]
  }
}
```

Each rule has a dot `path` into the arguments and exactly one of `required`, `max`, `min`, `maxLength`, `in`,
`pattern`, `notPattern`, `withinPath`. A rule on a path that is absent passes (except `required`). A violated rule
refuses the call before the upstream is contacted, with a signed DENY (`denialReason: ARGUMENT_RULE_VIOLATION`)
and an error naming the path and rule, never the value. `withinPath` normalizes the string as a POSIX path and
refuses `..` escapes, backslash tricks, relative paths, NUL bytes and look-alike prefixes (`/srv/database` is not
inside `/srv/data`).

Rules only tighten: they run in addition to policy and approval and cannot turn a DENY or an approval
requirement into a pass. They match the upstream's own tool names. A path is a plain dot path: it has no wildcard for array elements
(`files.0` constrains the first element only), and a key that contains a dot cannot be addressed. A `pattern` or
`notPattern` is refused at startup if it is longer than 1,000 characters or repeats a group that contains a
quantifier or an alternation (`(a+)+`, `(a|aa)*`), which can take exponential time on a hostile string. That is a
heuristic, not a proof: other patterns are not checked for cost (`\d+\d+` is slow on long input), and a rule
is evaluated on the proxy's single thread, so keep patterns simple. They do not make an unclassified tool safe,
and a `withinPath` rule does not follow symlinks on the upstream's file system.

## Audit log file (since 0.3.0)

Off by default. `auditLog: true` (or an absolute file path, or one starting with `~/`) appends every
audit event the proxy emits once it is running, except the credential-resolution notice at startup, as one JSON line (`{"ts": "...", "kind": "...", "detail": {...}}`) to `<storagePath>/audit.jsonl`, created
owner-only when the proxy creates it (an existing file keeps its mode, and a symlink at the path is followed), so a
log shipper can follow the file. `true` needs a `storagePath`; a relative path is refused because it would depend on
where the client launched the proxy.

```json
{ "auditLog": true }
```

It is an operational log, not evidence: it is not signed or chained, a person who can write the file can change it,
and a failed write prints one warning and does not stop calls. The signed receipts remain the record. It is not
an OpenTelemetry exporter (that is a separate option, `telemetry`, in 0.3.1).

## Check a config before running it (since 0.3.0)

```sh
strix-mcp-proxy --validate --config ./proxy-config.json
```

Reads the config, resolves the capability pack, prints a JSON report of what it would do, and exits 0 (valid) or
1 (invalid). It opens no network connection of its own and starts no upstream, but resolving `capabilities` imports
that package's code, so only validate a config whose capability pack you would run. The report names the upstream origin and header names but
never header values, environment variable names or upstream arguments, and lists warnings: a default policy of
`ALLOW`, auto-approval, pinning or scanning turned off, no classified capabilities, and any top-level key the
proxy would silently ignore (a typo in a security setting). The same unknown-key warning is printed at startup; a top-level key that starts with `_` is treated as a
comment and ignored. `--validate` does not read the environment values behind `fromEnv` headers, but it warns
when one of those variables is not set in the shell that runs it, because startup refuses a missing one.

## HTTP upstream (since 0.3.0)

Replace `command`/`args` with `url`:

```json
{
  "serverId": "deepwiki",
  "upstream": {
    "url": "https://mcp.deepwiki.com/mcp",
    "headers": { "Authorization": { "fromEnv": "UPSTREAM_TOKEN", "prefix": "Bearer " } },
    "timeoutMs": 60000
  },
  "policy": { "default": "DENY", "riskOverrides": { "LOW": "ALLOW", "MEDIUM": "APPROVAL_REQUIRED" } }
}
```

Flag form: `strix-mcp-proxy --upstream-url https://mcp.example.com/mcp --upstream-header-env Authorization=UPSTREAM_TOKEN`.

Policy, approvals, receipts and outcomes work exactly as for a stdio upstream. What the HTTP
leg adds is a set of refusals, each covered by a test that counts requests:

| Refused | How |
|---|---|
| Plain `http://` to a remote host | Startup error. `http://` is accepted only for a loopback host. |
| A username or password in the URL | Startup error. |
| A literal value for a credential-shaped header (`Authorization`, `Cookie`, anything named like a token, key, secret or password) | Startup error. Use `{ "fromEnv": "VAR" }`. A missing variable is also a startup error. |
| A request to any origin other than the upstream's (or one listed in `allowedOrigins`) | Refused before it is sent. |
| Any redirect | `fetch` runs with `redirect: "manual"`; a 3xx is an error and is not followed. |
| A host that resolves to a private, link-local, loopback (unless the URL itself is loopback) or cloud-metadata address | Refused before it is sent. `allowPrivateNetwork: true` admits private ranges for an upstream inside your network; metadata and link-local stay refused. |
| A credential echoed in an upstream error | Scrubbed before it reaches the client or the gateway's error event. |
| A response body over `maxResponseBytes` (default 8 MiB) | Discarded while streaming; the call fails and is signed `FAILED`. The upstream may already have acted. |

A call that is sent but not answered within `timeoutMs` (default 60000) is reported to the
client as `UPSTREAM_OUTCOME_UNKNOWN` and is **not retried**: the upstream may have acted. The
signed execution outcome for it reads `FAILED` with `errorCode: EXECUTOR_ERROR`; the frozen
outcome schema has no "unknown" status, so the distinction lives in the error message and the
`upstream.outcome_unknown` audit event, not in the signed record. The upstream's origin is
recorded in the unsigned audit stream (`upstream.connected`), never in a receipt.

Known gap: the address check and the connection resolve the host separately, so a host whose
DNS answer changes between the two (rebinding) is not fully excluded.

## Scanning and pinning hardening (0.3.1)

Added on top of the 0.3.0 scanning and pinning:

- **Obfuscated credentials.** Detection also runs on a normalised form of each string (compatibility-normalised,
  with zero-width, soft-hyphen, bidi and other format and control characters removed) and on a best-effort
  percent-decoded form, so a key with a zero-width character inside it, written in fullwidth letters, or partly
  percent-encoded is still found. Redaction rewrites the cleaned text, so the output never still holds it.
- **Split credentials.** The concatenation of every string in a call or result is scanned too. A credential cut
  across two fields or content items is reported with the path `(split across fields)`; in `redact` mode a result
  with one is withheld whole rather than half-redacted.
- **Exact upstream credentials.** A copy of a credential the proxy itself holds for the upstream (header values,
  secret-looking `upstream.env` values, 10 or more characters) is a finding in any format.
- **`secretScanning.results: "block"`** withholds any result that contains a credential-shaped string.
- **Control characters.** ANSI escapes, other control characters and bidirectional overrides are removed from tool
  descriptions and text results (not image or audio payloads). Opt out: `secretScanning.stripControlCharacters:
  false` or `--keep-control-characters`.
- **Pins you cannot read.** In `block` mode a call is also refused (signed DENY `TOOL_DEFINITION_UNVERIFIED`) when
  the proxy cannot read the upstream's tool list to check the pin. The pin hash covers `title`, `outputSchema`,
  `icons` and `execution` as well as the description and input schema, and paged tool lists are followed.
- **`destructiveHint: true`** raises a tool's capability risk to at least HIGH.
- **Unknown config keys are refused** (`loadConfig` and `--validate`), because a misspelt security setting would
  otherwise be ignored silently. Keys starting with `_` are comments.
- **Network upstream checks.** The HTTP upstream address classifier covers IPv4-mapped, NAT64, 6to4, Teredo,
  zone-id and documentation ranges; an upstream response body that is cut off is reported as an unknown outcome.

Not covered, as before: base64, hex, reversed or homoglyph-substituted keys, and secrets with no recognisable format.

## Call hooks (0.3.1)

In npm 0.3.1 and later (not in 0.3.0). A hooks module checks a call's arguments before it is sent and its
result before the client sees it: "refunds over 500 are refused", "no paths outside /srv/data",
"run results through our injection classifier".

```json
"hooks": { "module": "./strix-hooks.mjs", "failMode": "closed", "timeoutMs": 5000 }
```

```js
// strix-hooks.mjs (path relative to the config file)
export function beforeCall(ctx) {
  // ctx: { serverId, tool, arguments, capability: { id, risk, mode }, actor: { id, role } }
  if (ctx.tool === "refund" && ctx.arguments.amount > 500) return { action: "deny", reason: "over 500" };
  return { action: "allow" }; // or { action: "modify", arguments: {...} }
}
export async function afterCall(ctx, result) {
  return { action: "allow" }; // or { action: "deny", reason } / { action: "modify", result }
}
```

- A before-hook denial is refused before the upstream, with a signed DENY (`HOOK_DENIED`).
- Modified arguments are what policy evaluates, the receipt binds and the upstream receives.
- A hook that throws, times out or returns an unrecognised verdict is a failure. With
  `failMode: "closed"` (default) the call is refused (`HOOK_FAILED`) or the result withheld; with
  `"open"` it proceeds and the failure is reported.
- A hook cannot turn a policy DENY into an ALLOW: governance still evaluates the call afterwards.
- An after-hook runs after the upstream acted. Withholding a result does not undo anything.
- The module runs inside the proxy with the proxy's privileges. Treat it like the upstream command.

## Identity

Without `STRIX_TRUSTED_ACTOR_ID`, the actor recorded in receipts is whatever the client puts in
`_meta.strix_actor_id`. Set `STRIX_TRUSTED_ACTOR_ID` (and optionally `STRIX_TRUSTED_ACTOR_ROLE`) for a fixed
workload identity, and `STRIX_REQUIRE_TRUSTED_IDENTITY=true` to reject client-only claims. `perActor` rate
limits only bound a caller when the identity is trusted (the proxy logs `rate_limits.untrusted_actor`
otherwise). A stdio upstream does not inherit any `STRIX_*` variable.

## Tool annotations (0.3.1)

A tool whose definition says `destructiveHint: true` is never classified below HIGH, whatever the
companion pack or default classifier said, so it follows your HIGH policy (approval or deny). This only
escalates; an upstream claiming `readOnlyHint` or `destructiveHint: false` changes nothing. Annotations
are part of the pinned definition, so they cannot be edited after first sight without a refusal.

## OpenTelemetry export (0.3.1)

`/v1/traces` is appended to `otlpEndpoint` unless already present. Send one span per signed receipt and one per execution outcome to an OTLP/HTTP collector:

```json
"telemetry": {
  "otlpEndpoint": "https://collector.example.com",
  "serviceName": "strix-mcp-proxy",
  "headers": { "authorization": { "fromEnv": "OTEL_AUTH_HEADER" } }
}
```

Spans carry identifiers and hashes only (receipt/outcome id, capability, decision, risk, execution
status, invocation and result hashes, key id), never arguments, results or credentials. Header values are
read from the environment. Export is best-effort: a collector outage is audited and dropped (3 s timeout,
no retry, bounded queue) and never affects a call. The receipt is still the evidence; a span is a
convenience copy pointing at it.

## 5-line integration (Claude Desktop)

Claude Desktop's config file lives at:

- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json` (resolves to `C:\Users\<you>\AppData\Roaming\Claude\claude_desktop_config.json` — outside any OneDrive Known Folder Move)
- **Linux:** `~/.config/Claude/claude_desktop_config.json`

```jsonc
{
  "mcpServers": {
    "notion": {
      "command": "strix-mcp-proxy",
      "args": ["--config", "/absolute/path/to/notion-proxy-config.json"],
      // Env vars set here propagate to the proxy and on to the upstream
      // MCP server via process.env (the proxy passes them through by
      // default — see `upstream.env` below to override explicitly).
      "env": {
        "NOTION_TOKEN": "secret_..."
      }
    }
  }
}
```

The config file at `notion-proxy-config.json` points the proxy at the
real Notion MCP server and sets your policy. See
[`examples/notion-proxy-config.json`](./examples/notion-proxy-config.json)
for a complete example.

## Config file shape

```jsonc
{
  "serverId": "notion",                         // namespace for capability ids
  "upstream": {
    "command": "npx",
    "args": ["-y", "@notionhq/notion-mcp-server"],
    // Optional. If omitted, the proxy passes process.env through to
    // the upstream (so env vars set in Claude Desktop's `env` block
    // reach the upstream automatically). Setting `upstream.env`
    // overrides that default — only the keys you list are passed.
    "env": {
      "NOTION_TOKEN": "secret_..."
    }
  },
  "capabilities": "@strixgov/capabilities-mcp-common/notion",  // import path
  "policy": {
    "rules": {
      "mcp.notion.create_database": "DENY"      // per-capability override
    },
    "riskOverrides": {
      "LOW": "ALLOW",
      "MEDIUM": "APPROVAL_REQUIRED",
      "HIGH": "APPROVAL_REQUIRED",
      "CRITICAL": "DENY"
    },
    "default": "DENY"
  },
  "approval": {
    "enabled": true,
    "type": "file",                             // headless-friendly approver (see "Approval modes" below)
    "requestDir": "~/.strix-mcp-proxy/notion/approvals",
    "timeoutMs": 300000                         // 5 minutes
  },
  "storagePath": "~/.strix-mcp-proxy/notion",   // optional (this IS the default for serverId="notion"); set to `null` for ephemeral

  // Optional. Explicit directory for the persistent Ed25519 signing key,
  // independent of storagePath. When set, the proxy generates or loads
  // the key from this path on startup (PKCS8 PEM at 0600 / public JWK
  // at 0644). Tilde is expanded via os.homedir().
  //
  // Useful when you want the signing key in a fixed, predictable location
  // (e.g. a secrets volume) that is separate from the receipts store.
  // Takes precedence over the storagePath-derived key location when both
  // are set. If neither keyPath nor storagePath is set the key is generated
  // in memory and not persisted.
  "keyPath": "~/.strix-mcp-proxy/my-server/keys"
}
```

`capabilities` can be either:
- a bare import path (`@strixgov/capabilities-mcp-common/notion`,
  `@strixgov/capabilities-mcp-common/github`, etc.) — resolved at startup
- an inline array of `McpCapability` objects (caller-managed classification)

### Where the upstream's secrets should live

The proxy does **no env-var substitution inside the config file** — there
is no `${NOTION_TOKEN}` template syntax. Two supported patterns for
upstream secrets:

1. **Set in Claude Desktop's `env` block** (recommended for
   first-time setup) — the MCP client passes them to the proxy
   process; the proxy passes `process.env` to the upstream by
   default. Token never appears in `notion-proxy-config.json`, so
   the config file is safe to check into source control (without the
   policy values that depend on environment, of course).
2. **Set in `upstream.env`** (recommended when the proxy is the
   only consumer of the upstream) — explicit, narrower exposure
   surface. Only the keys you list reach the upstream; everything
   else from `process.env` is filtered out.

On Windows specifically, prefer placing `storagePath` outside any
OneDrive Known Folder Move directory. The default `~/.strix-mcp-proxy/`
resolves to `C:\Users\<you>\.strix-mcp-proxy\` (a dotfile-style
directory under the user root), which is **not** covered by Known
Folder Move and stays local.

## Approval modes

The proxy's `approval` config field accepts a `type` string that maps to
the appropriate approver from `@strixgov/tool-gateway`. The gateway's
underlying `approval.prompt` field expects a function, which JSON config
can't carry — `type` is the JSON-friendly bridge.

| `approval.type` | What it does | When to use it |
|---|---|---|
| omitted, `approval.enabled: false` | No prompt — every `APPROVAL_REQUIRED` decision becomes `DENY` with `reason: "PROMPT_FAILED"`. | Default; safest if you haven't built an approval pathway yet. |
| `"auto"` | Auto-approves every call that hits the gate. Receipt records `approval.approved: true, approvedBy: "auto"`. | Demos; smoke tests; environments where you want to show the approval-loop wired up without a real human in the loop. **Defeats meaningful governance** for production. |
| `"file"` | Wires up `fileApprover`: proxy writes `<requestDir>/<requestId>.request.json`; an out-of-band approver writes `<requestId>.response.json` with `{approved, approvedBy?, reason?}`. | Production-leaning headless deployments — Claude Desktop, CI, containerised agents. Pair with whatever notification channel you want (Slack bot, GitHub Actions check, on-call rotation script) that ultimately writes the response file. |

**Signed approvals (0.2.3+).** With `"approval": { "type": "file", "requireSignedResponse": true, "approverKeys": [{ "publicKey": "<base64url Ed25519 public key>", "label": "alice" }] }`, an approving response must carry an Ed25519 signature from a listed key over the exact request file the proxy wrote, or the call is denied (`APPROVAL_UNSIGNED` / `APPROVAL_SIGNATURE_INVALID`). The recorded approver is the key's label and id, never text from the response file. Denials need no signature. Startup fails if `requireSignedResponse` is set without valid keys. This stops forging an approval by writing a file; it does not stop a process that can edit this config and restart the proxy. [`@strixgov/guard`](https://www.npmjs.com/package/@strixgov/guard) sets this up.
| `"terminal"` | Interactive `y/N` prompt on stdin. Fails closed (`PROMPT_FAILED → DENY`) in any non-TTY context. | Direct-CLI testing where you're running the proxy yourself and want to manually approve. **Not viable under Claude Desktop spawn** — Claude Desktop owns the stdio channel; there's no terminal to prompt to. |

**Keeping proof of who approved (since 0.3.4).** The approver's name in a receipt is not covered by the receipt's signature. Add `"keepEvidence": true` to a signed-approval config and the proxy also keeps what the approver signed, in `<storagePath>/signed-approvals.jsonl`. Then anyone with the approver's public key can check it offline:

```sh
npx @strixgov/verifier chain receipts.jsonl --jwks public-jwk.json \
  --approvals signed-approvals.jsonl --approver-key alice=<public key> \
  --require-approval HIGH,CRITICAL
```

- This check needs `@strixgov/verifier` 1.26.0 or later. Version 1.25.1 and earlier ignore these options, so their success says nothing about approvals.
- Get the public key from the approver, not from the proxy's folder.
- **The file holds the arguments of every approved call.** Receipts hold only a hash of them. Protect it like the data it contains; it is off by default for this reason.
- If an approval cannot be stored, the call is denied.
- It shows that the holder of that key said yes to that exact call. It does not show which person held the key, or that they understood what they approved.
- Without `--require-approval`, someone who edits the receipts file can hide that an approval was needed. Someone who removes both the last receipt and its approval is not detected.

**Example: file-based approval under Claude Desktop.** In your
`notion-proxy-config.json`:

```jsonc
"approval": {
  "enabled": true,
  "type": "file",
  "requestDir": "~/.strix-gateway/approvals",
  "timeoutMs": 300000        // 5 minutes
}
```

If the client gives up first (its own timeout, a cancel, or a disconnect), the
request file is removed, a late approval runs nothing, and the call is recorded
as a signed DENY with `denialReason: "CLIENT_CANCELLED"` (0.3.3+). Check how long
your client waits for a tool call: if that is shorter than `timeoutMs`, the
client's limit is the real deadline. The `"terminal"` approver does not observe
cancellation.

Then write a tiny watcher that approves or denies. Example PowerShell
sketch (one approval at a time):

```powershell
$watchDir = "$env:USERPROFILE\.strix-gateway\approvals"
while ($true) {
  Get-ChildItem $watchDir -Filter "*.request.json" | ForEach-Object {
    $req = Get-Content $_.FullName | ConvertFrom-Json
    Write-Host "PENDING: $($req.invocation.capabilityId)  actor=$($req.invocation.actorId)"
    $answer = Read-Host "Approve? [y/N]"
    $approved = $answer -in @("y","Y","yes")
    $respPath = $_.FullName -replace ".request.json$", ".response.json"
    @{ approved = $approved; approvedBy = $env:USERNAME } | ConvertTo-Json | Set-Content $respPath
  }
  Start-Sleep -Milliseconds 500
}
```

Operator + audit channels (Slack, PagerDuty, ServiceNow, etc.) replace
the `Read-Host` line — same file-shape on both ends.

Resolution order if multiple approval fields are set (caller-supplied
programmatic config wins):

1. `approval.prompt` is a function ⇒ pass through (caller intent wins)
2. `approval.enabled === false` ⇒ pass through (gate disabled)
3. `approval.autoApprove === true` ⇒ pass through (long form of `type: "auto"`)
4. `approval.type ∈ {"auto","file","terminal"}` ⇒ resolved
5. Unknown `type` ⇒ startup error (fail-fast)

## CLI flags (no config file needed for simple cases)

```sh
strix-mcp-proxy \
  --upstream-command npx \
  --upstream-arg "-y" --upstream-arg "@notionhq/notion-mcp-server" \
  --server-id notion \
  --capabilities @strixgov/capabilities-mcp-common/notion \
  --policy-default DENY \
  --risk-low ALLOW \
  --risk-medium APPROVAL_REQUIRED \
  --risk-critical DENY \
  --storage-path ~/.strix-mcp-proxy/notion
```

Run `strix-mcp-proxy --help` for the full flag list.

## What ships with the proxy

| Feature | Shipped through 0.2.x | Not built (no date committed) |
|---|---|---|
| MCP stdio transport (consumer side) | ✓ | — |
| MCP stdio transport (upstream side) | ✓ | — |
| MCP Streamable HTTP transport, upstream side (proxy reaches a hosted server) | since 0.3.0 | — |
| MCP HTTP transport, consumer side (proxy listens on HTTP) | — | planned |
| Legacy HTTP+SSE upstreams, OAuth for upstreams | — | planned |
| Tool-definition pinning (refuse a tool whose description or schema changed) | since 0.3.0, on by default (`toolPinning: "block"`) | — |
| Hide always-denied tools from `tools/list` | since 0.3.0: opt-in `hideDeniedTools: true` | — |
| Rate limits per capability from config (`rateLimits`) | since 0.3.0 | — |
| Credential scanning of arguments (refuse) and results (report or redact) | since 0.3.0, arguments on by default (`secretScanning.arguments: "block"`) | — |
| Argument rules per tool (`argumentRules`) | since 0.3.0 | — |
| `--validate` config dry run | since 0.3.0 | — |
| Append-only JSONL audit log file (`auditLog`) | since 0.3.0 | — |
| OpenTelemetry export (0.3.1) | in npm 0.3.1 and later | — |
| Upstream OAuth, signed pin file | — | planned |
| Hide personal data in results (`personalData`) | since 0.3.4; off by default | — |
| Second copy of receipts (`receiptWitnessFile`), receipt id sent upstream (`forwardReceiptId`) | since 0.3.4; off by default | — |
| Secrets in unlisted formats | — | planned |
| Companion-pack classification | ✓ | — |
| Heuristic fallback for unknown tools | ✓ | — |
| Fail-closed default policy | ✓ | — |
| Per-capability rules + risk overrides | ✓ | — |
| Approval gate (any approver implementation) | ✓ | — |
| Local-mode signed receipts (in-memory or JSONL) | ✓ | — |
| Connected mode (sync receipts to `strixgov.com`) | ✓ on when both `STRIX_API_KEY` and `STRIX_TENANT_ID` are in the environment, or via `startProxy({ connectedMode })`; `"connectedMode": false` in the config keeps it off whatever the environment holds | — |
| Mode 1 (Observed) | ✓ | — |
| Mode 2 (Approval-Gated) | ✓ (file approvals can require an Ed25519-signed response from a listed approver key, 0.2.3+) | — |
| **Mode 3 (Capability-Enforced) — `execution_authorization_v1` token mint + transport** | — | planned |
| **Posture B reference impl (HTTP outbound enforcement)** | — | planned |

See [`docs/strategy/mcp-mode-ladder-v1.md`](https://github.com/Strixgov/strix/tree/main/docs/strategy/mcp-mode-ladder-v1.md)
for the framing of Mode 1 / 2 / 3 and the exact public claim available
at each enforcement strength.

## The upgrade path to Mode 3

Mode 3 — Capability-Enforced — is the upgrade, not a rewrite. The
proxy already routes every outbound call through a single
`buildUpstreamIface()` seam in `src/proxy.mjs`. A future option
(`mode: "enforced"`, **not implemented in any released version, including
0.2.4**) is intended to wrap that seam with the
`execution_authorization_v1` token mint + transport step per
[`docs/architecture/mcp-mode-3-enforcement-v1.md`](https://github.com/Strixgov/strix/tree/main/docs/architecture/mcp-mode-3-enforcement-v1.md).

Once built, operators would turn on Mode 3 by adding `"mode": "enforced"`
to the config file, and upstream MCP servers that opt in to validation (via
[`@strixgov/mcp-token-validator`](https://www.npmjs.com/package/@strixgov/mcp-token-validator))
would refuse to act on sensitive tools unless the token is present.

The cryptographic primitive is already shipped — see
[`@strixgov/mcp-token-validator`](https://www.npmjs.com/package/@strixgov/mcp-token-validator).
The proxy does not mint these tokens today; what it does is
make sure the *seam* exists so the step can be added without a rewrite.

## Listening to receipts (programmatic embedding)

For embedded use cases (your own MCP host, custom orchestration, etc.)
where you want a callback on every signed decision rather than
polling the JSONL file:

```js
import { startProxy } from "@strixgov/mcp-proxy";

const handle = await startProxy({
  upstream: { command: "npx", args: ["-y", "@notionhq/notion-mcp-server"] },
  serverId: "notion",
  capabilities: notionCapabilities,
  policy: { default: "DENY", riskOverrides: { LOW: "ALLOW" } },
  onReceipt: (r) => {
    console.log(r.decision, r.capabilityId, r.signature);
  },
});
```

For verifying those receipts independently, see the next section.

## Verifying receipts

Every receipt the proxy emits is byte-compatible with
[`@strixgov/verifier`](https://www.npmjs.com/package/@strixgov/verifier)
— a zero-Strix-dependency package. The verifier needs two inputs: the
receipt JSONL file AND the public JWK that signed those receipts. How
you get the JWK depends on whether you set `storagePath` in your config.

### Default (v0.1.4+)

As of v0.1.4, **`storagePath` defaults to `~/.strix-mcp-proxy/<serverId>`
when unset**. Receipts persist as JSONL under that path; the Ed25519
signing key persists at `<storagePath>/keys/{signing-key.pem,
public-jwk.json}` on first start (PKCS8 PEM at `0600` / public JWK at
`0644`) and is reused across restarts. The default partitions per
`serverId` so multiple wrapped upstreams (notion + github + filesystem,
say) each get their own receipts file and signing key.

The verification command is one line:

```sh
# macOS / Linux
npx @strixgov/verifier chain ~/.strix-mcp-proxy/notion/receipts.jsonl \
  --jwks ~/.strix-mcp-proxy/notion/keys/public-jwk.json

# Windows PowerShell
npx '@strixgov/verifier' chain "$env:USERPROFILE\.strix-mcp-proxy\notion\receipts.jsonl" `
  --jwks "$env:USERPROFILE\.strix-mcp-proxy\notion\keys\public-jwk.json"
```

The verifier resolves `signingKeyId` against the JWKS, recomputes the
canonical bytes, verifies the Ed25519 signature, walks the proof chain,
and prints `N/N receipts VERIFIED`. The verifier uses only `node:crypto`;
no Strix-operated service is in the trust path.

> **Do not alias `storagePath` to `~/.strix-gateway`.** That directory
> is owned by the `strix-gateway` CLI's keyring, which uses a multi-kid
> layout (`active` pointer file + `<kid>/` subdirectories). The proxy
> writes a flat single-key layout (`signing-key.pem` + `public-jwk.json`
> at the keys/ root) — sharing the same `keys/` dir collides silently:
> the proxy's flat key files are invisible to the keyring loader, or
> the v0.1 auto-migration clobbers the gateway's active pointer to the
> proxy's kid. The default keeps these stores cleanly separated.

### Explicit ephemeral mode (`storagePath: null`)

If you want the pre-v0.1.4 behavior — fresh Ed25519 keypair in memory
at every startup, never persisted — pass `storagePath: null` explicitly
to `startProxy`. Receipts within a single proxy session remain chain-
coherent (each receipt links to the previous one's `proofChainHash`),
but signatures cannot be verified across restarts.

For a single-session demo, extract the JWK via the programmatic
`startProxy` handle before the proxy exits:

```js
import { startProxy } from "@strixgov/mcp-proxy";
import fs from "node:fs/promises";

const handle = await startProxy({ storagePath: null, /* …your config… */ });
await fs.writeFile(
  "./public-jwks.json",
  JSON.stringify({ keys: [handle.signingKey.publicKeyJwk] }, null, 2),
);
```

Then point the verifier at that JWKS file. **For any operational use,
let `storagePath` default (or set it explicitly) instead** — persistent
keys are strictly better in every dimension that isn't a one-off demo.

## What this proxy is NOT

- **Not an MCP server you call directly.** It's a *wrap* of an
  existing MCP server. You need an upstream.
- **Not a replacement for `@strixgov/mcp-adapter`.** The adapter is
  the library; the proxy is the standalone process. They share the
  same governance core (`@strixgov/tool-gateway`) and produce
  byte-identical receipts.
- **Not an interceptor of HTTP-transport MCP servers.** The
  HTTP upstream (since 0.3.0) lets the proxy *call* a hosted server on the client's
  behalf. It does not intercept a client that connects to the hosted
  URL itself (the Claude Desktop "Add Connector" pattern, e.g.
  `https://mcp.notion.com/mcp`): that traffic never passes through the
  proxy. Stopping it is Posture B in
  [`docs/architecture/mcp-mode-3-enforcement-v1.md`](https://github.com/Strixgov/strix/tree/main/docs/architecture/mcp-mode-3-enforcement-v1.md),
  which is not built.
- **Not Mode 3 today.** Releases through 0.2.5 ship Mode 1 + Mode 2.
  Mode 3 enforcement was first sketched as a 0.2.0 item and has not
  shipped; it is designed for, not implemented, and carries no date.
  Do not describe the proxy as capability-enforced.
- **Not a credential vault.** Upstream tokens (`NOTION_TOKEN`,
  `GITHUB_TOKEN`, etc.) flow through `process.env` or
  `upstream.env` and reach the upstream MCP server as-is. The
  proxy does not store them, and they never appear in signed
  receipts — receipts carry only the `invocationHash` (SHA-256 of
  the canonical-JSON of the args), not the raw args themselves.
  Token persistence is on the roadmap — a stopgap OS-keychain
  integration and a full OAuth credential broker are both tracked.

## Known issues from real-world dogfood

A handful of failure modes that real first-run integrations have hit.
Each one has a one-line fix below.

| Symptom | Root cause | Fix |
|---|---|---|
| Proxy exits at startup with `[strix-proxy] startup failed: Cannot find package '@strixgov/capabilities-mcp-common'` | Companion pack not installed alongside globally-installed proxy. Fixed in `0.1.1+`. | Upgrade: `npm install -g @strixgov/mcp-proxy@latest`. On older versions, install the pack the same way: `npm install -g @strixgov/capabilities-mcp-common`. |
| Proxy starts, lists tools, but every Notion tool call gets `"decision":"DENY"` even for benign reads | Upstream is the modern `@notionhq/notion-mcp-server` (emits `API-*` tool names), but `@strixgov/capabilities-mcp-common` is at `0.1.0` (only knew the older `notion-*` names). Every call falls through to the heuristic MEDIUM classifier and gets gated. | Upgrade the pack: `npm install -g @strixgov/capabilities-mcp-common@latest` — `0.1.1+` covers both naming conventions (38 Notion tools). |
| Proxy starts cleanly, exposes the tools list, but tool invocations silently fail (no `tools/call` in Claude Desktop logs, no receipt written) | Observed on Windows + nvm: the upstream MCP server can stall when `@modelcontextprotocol/sdk` isn't resolvable from the proxy's working directory. Cause is environmental (npx + nvm + the upstream's peer-dep resolution), not a proxy bug, but the symptom is opaque enough to be worth documenting. | Belt-and-braces: `cd <storagePath dir> && npm install @modelcontextprotocol/sdk`, then full-quit + relaunch Claude Desktop. |
| `npx @strixgov/verifier` prints `KEY_NOT_FOUND` for a local-mode receipt | The proxy generates a local signing key (e.g. `signingKeyId: "strix-notion"`) that's not in the public JWKS at `well-known.strixgov.com`. Local mode is intentionally self-rooted. From v0.1.4+ the public JWK is persisted by default at `~/.strix-mcp-proxy/<serverId>/keys/public-jwk.json`. | Point the verifier at the persisted JWK: `npx @strixgov/verifier chain ~/.strix-mcp-proxy/<serverId>/receipts.jsonl --jwks ~/.strix-mcp-proxy/<serverId>/keys/public-jwk.json`. Receipts written under v0.1.0–v0.1.3 with `storagePath` unset (or aliased to `~/.strix-gateway`) are NOT recoverable — their keys were ephemeral. For JWKS-resolvable kids set `STRIX_API_KEY` + `STRIX_TENANT_ID` (connected mode). |
| `strix-gateway verify` prints `kid not in keyring: strix-<serverId>` for every proxy receipt | You're running `strix-gateway` (gateway CLI) against receipts written by `@strixgov/mcp-proxy`. They are separate stores with incompatible key layouts: the gateway uses a multi-kid keyring (`active` pointer + `<kid>/` subdirs); the proxy writes a flat single-key file. If you also pointed the proxy's `storagePath` at `~/.strix-gateway`, the proxy's key was never registered in the keyring. | Use the package-matched verifier: `npx @strixgov/verifier chain ~/.strix-mcp-proxy/<serverId>/receipts.jsonl --jwks ~/.strix-mcp-proxy/<serverId>/keys/public-jwk.json`. Going forward, leave `storagePath` at its v0.1.4 default (or set it to a path you control that is NOT `~/.strix-gateway`). |
| Proxy starts, exposes tools, allows reads, but every write or otherwise `APPROVAL_REQUIRED`-tier call returns `"decision":"DENY"` with `reason:"PROMPT_FAILED"` even though `approval.enabled` is `true` | The gateway's default approver is `terminalApprove`, which needs a TTY on stdin. Under Claude Desktop spawn the proxy's stdio is owned by the MCP protocol — there's no terminal, so the prompt fails closed. Fixed in `0.1.3+` via `approval.type: "file"` / `"auto"`. | Upgrade: `npm install -g @strixgov/mcp-proxy@latest` and set `"approval": { "enabled": true, "type": "file", "requestDir": "~/.strix-gateway/approvals" }` (real approval, headless) or `"approval": { "enabled": true, "type": "auto" }` (demo only — auto-approves everything). See "Approval modes" above. |

## Security posture

See [`SECURITY.md`](./SECURITY.md) for the security-team-facing
posture, including:

- **Credential boundary** — three deployment positions (proxy holds /
  proxy passes through / proxy never sees the credential) with the
  audit-posture trade-off of each.
- **What the proxy stores** — only signed receipts (with
  `invocationHash`, NOT raw args), the gateway signing key, and
  policy config. Never auth credentials. Never raw tool args.
- **Process model** — what happens on crash / mid-approval / disk
  full. Fail-closed at every boundary; the proxy will not start
  without a loadable signing key.
- **Multi-tenant boundary** — single-tenant by design through 0.2.x;
  run one proxy process per tenant for isolation.
- **What the proxy does NOT govern** — out-of-wrapper traffic, the
  agent's internal state, the upstream's own argument handling
  (SQL/command injection inside the upstream is the upstream's
  responsibility).

Report security issues via GitHub Security Advisory on
`github.com/Strixgov/strix`.

## License

Source-available under the [Elastic License 2.0](./LICENSE).

You may use, modify, and self-host the proxy internally — including
in production — provided you do not offer it as a hosted or managed
service to third parties.

If you run the proxy in a commercial product or want hosted approvals,
connected mode, retention, or compliance evidence packs, email
`sales@strixgov.com`.

The trust primitives the proxy depends on
([`@strixgov/verifier`](https://www.npmjs.com/package/@strixgov/verifier),
[`@strixgov/tool-gateway`](https://www.npmjs.com/package/@strixgov/tool-gateway),
[`@strixgov/mcp-token-validator`](https://www.npmjs.com/package/@strixgov/mcp-token-validator))
remain MIT-licensed. Strix is not on the trust path of receipt
verification or token validation — that property is unchanged by
this license boundary.

## Requirements

- Node.js ≥ 18 for this package (`@strixgov/guard`, which configures it, needs ≥ 20)
- An upstream MCP server (stdio transport)

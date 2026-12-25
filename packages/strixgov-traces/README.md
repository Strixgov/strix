# strix-traces

You run an AI agent behind Strix Guard or Strix MCP Proxy. Someone asks: what did it do, who
says so, and can I check? `strix-traces` turns the signed receipts already on your machine into
one folder you can send. The person who gets it can check it without you, without an account and
without a network connection.

It reads receipts. It does not approve, block, sign or change anything.

> **Version 0.1.0, an early release.** MIT licence.

## Install

Needs Node.js 20 or later. Nothing else is installed with it.

```bash
npm install -g @strixgov/traces
strix-traces --version
# or, from a file you were given: npm install -g ./strixgov-traces-0.1.0.tgz
```

## Try it in a minute, with no setup

```bash
strix-traces demo
```

You get three reports from invented data (every one is labelled SYNTHETIC): an original, one
where a refused refund was edited to look approved, and one with its last calls cut off. The
edited one fails. The cut one passes on its own, and `compare` catches it. That last case is a
real limit of any signed list, so it is worth seeing before you rely on this.

## Use it on your own receipts

```bash
strix-traces stores                      # what was found on this machine
strix-traces report --out july-report    # make the report
```

Read `july-report/report.html`, then send the whole `july-report` folder. Send your key
fingerprint, which the command prints, through a **different** channel (a call, for example).

`report` options:

| Option | Meaning |
|---|---|
| `--store <folder>` | Read this store, or every store inside this folder, instead of searching. Repeatable. |
| `--only <server>` | Only this server's receipts. Repeatable. |
| `--out <folder>` | Where to write. A folder that already has files in it is refused. |
| `--title <text>` | Heading on the report. |
| `--keys <public-jwk.json>` | Add a public key that is not beside the receipts. |
| `--telemetry <otlp.json>` | Add OpenTelemetry spans as unsigned context. |

Without `--store` it looks in `~/.strix-guard/receipts` (or `$STRIX_GUARD_HOME/receipts`),
`~/.strix-mcp-proxy` and `~/.strix-gateway`. That variable is the only configuration.

## Check a report someone sent you

The command:

```bash
strix-traces check july-report           # shows the key fingerprint: compare it with the one they told you
strix-traces keys july-report            # just the fingerprints
strix-traces check july-report --jwks their-key.json   # use the key you got separately
```

Or in a browser: `strix-traces checker` writes the offline checking page; open it and choose the
report folder.

Use your own copy of the command or the page. The `check.html` that arrives in the folder is there
for convenience, and the sender could have changed it. `check` warns when that page or
`report.html` is not what it would write itself.

If a check fails, do not rely on the report. Ask for a new one made from the original records, and
ask what happened to these.

## Did anything disappear since last time?

```bash
strix-traces compare june-report july-report
```

It says whether everything from the earlier folder is still there, unchanged. Give the older folder
first; the command warns if the dates say otherwise. Keep the earlier
folder somewhere the operator cannot edit; that is what gives this its value.

## Two tools for wider use

- `strix-traces attest` signs a short statement that you ran the check and what it said
  (`strix-traces attest --help`).
- `strix-traces issuer` lets another system that signs its own approvals show where its
  authorization came from (`strix-traces issuer --help`).

## What a clean report means

It means: these receipts were signed by this key, none was changed, and none is missing between
the first and the last one here.

It does not mean:

- **that this is everything.** Newer receipts can be cut off, and a call that never went through
  the gateway has no receipt. Every report says `completeness: NOT_PROVEN`.
- **that Strix decided or watched these calls.** Your own gateway decided and signed them, with a
  key on your machine. Whoever controls that machine could have written a different history.
- **that a call worked.** "Succeeded" is what the gateway saw the tool answer.
- **who approved a call.** Names and reasons are not covered by the signature, so they are left
  out.

Receipts written with `@strixgov/mcp-adapter` 0.1.3 or earlier can say "succeeded" when the tool
returned an error. Later versions record a failure.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Every record checked out |
| 1 | The input could not be used, or the output folder is not empty |
| 2 | Wrong command or option |
| 3 | A record failed, could not be checked, or records are missing or changed |

## When something goes wrong

| What you see | What it means | What to do |
|---|---|---|
| `no receipts found` | None in the usual places | Make one governed tool call, or use `--store` |
| `has no public key beside it`, `KEY_NOT_FOUND` | The receipts cannot be checked. This is not a failure of the receipts | Add the key with `--keys` |
| `line N cannot be read`, `RECEIPT_UNREADABLE` | A damaged line, often from a crash while writing | Keep the file as it is. The gateway will also refuse to continue from it; restore from backup or start a new store |
| `RECEIPT_SIGNATURE_INVALID`, `CHAIN_BROKEN` | A receipt was changed, or one is missing from the middle | Treat it as an incident. Copy the store before anyone touches it |
| `CALL_WITHOUT_OUTCOME` | An allowed call never recorded what happened | It may or may not have run. Check the target system |
| `KEY_CHANGE_NOT_EXPLAINED` | The signing key changed with no signed hand-over. The report does not pass | Ask the operator why before relying on it |
| `OUTCOME_SIGNED_BY_ANOTHER_KEY` | An outcome was signed by a different key than its call | Treat it as an incident. Someone else may have written it |
| `has no execution-outcomes.jsonl` | The store was copied without its outcomes, or none was ever written | Copy the whole store folder |
| `is not a kind of record this checker knows` | The folder came from a newer version, or was altered | Update `strix-traces`, then check again |
| `already has files in it` | It will not overwrite a report | Choose another `--out` |

`strix-traces` only writes to the folder you name, so a failed run needs no clean-up beyond
deleting that folder.

## Size

A report over 1,000 receipts takes under a second, and over 20,000 a few seconds. In the browser
20,000 can take ten seconds or more, and the page does not respond while it works. The page lists the newest 500 calls per
server; `check --json` has all of them.

## Data and security

See [SECURITY.md](./SECURITY.md) for what is in a report folder, what is left out, and what to
think about before you send one.

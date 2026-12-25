# Security and data handling

## Where data goes

Nowhere by itself. There is no network code, account, telemetry or update check. `check.html`
loads nothing and sends nothing. You decide who gets the folder.

## What is in a report folder

| Included | Left out |
|---|---|
| Tool name, decision, risk level, policy version, time | Tool arguments and results |
| Outcome and error code | The name and role of the agent or approver |
| Receipt ids, hashes, signatures | Approval and refusal reasons |
| Tenant and environment labels, if the gateway set them | Any private key |
| Public keys | Any file from the machine other than the receipt store |

Think about these before sending:

- **Tool and server names can be telling.** So can times and volumes.
- **Hashes of arguments and results are included and are not salted.** Someone who can guess the
  exact arguments can confirm the guess by hashing it. That is easy for short or predictable
  values (a customer number, a yes or no) and impractical for long free text. If that matters,
  do not send the folder outside.
- **A title or telemetry file you add is included as given** (telemetry is reduced to a short
  list of fields first).

This tool makes no claim about HIPAA, SOC 2, FedRAMP or any other framework. Do not put regulated
data in tool names, server names or titles.

Report files are written so that only your own user can read them, where the system supports it.

## Keys

`report`, `check` and `compare` open only public keys, and copy only the four public fields.
The private key that signed the receipts stays with the gateway, on the operator's machine. A
report therefore cannot protect against the person who holds that key. Two things help:

1. Give your fingerprint to the other party early, through a separate channel.
2. Let them keep a report from time to time, and use `compare` on the next one.

`attest keygen` and `issuer keygen` create private keys in a folder you name. Protect them like
any other secret.

## Someone else's report folder

Treat it as untrusted input, the pages in it included. Use your own copy of the checker.

The checker reads only plain files directly inside the pack folder, never a link or a path that
leads out of it, and nothing over 256 MB. It refuses a record kind it does not know. It refuses
public keys that would accept any signature. It shows control and text-direction characters in
names as codes, so a name cannot rewrite your screen. A server name is the sender's label and is
not signed; a report says so.

## Reporting a problem

Write to security@strixgov.com. Send a small invented example, never real customer data.

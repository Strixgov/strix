# Controlled launcher: separate-identity reference topology for the published MCP proxy

Reference code under review. Not a product, not published, not Mode 3 complete. Synthetic destination, dummy credentials, localhost only. Run: `sudo node acceptance.mjs <dir-of-npm-pack-tarballs> <results-dir>` (root is required to create throwaway OS users; they are removed at the end).

## Architecture and trust boundaries

```
 AGENT identity (p2agent)                 TRUSTED PROXY SERVICE (p2proxy)            CREDENTIAL HOLDER (p2exec)         DESTINATION (p2dest)
 MCP client                               proxy-host.mjs                             executor.mjs                       synthetic GitHub-shaped API
   |  stdio                               per connection spawns the PUBLISHED        holds the ONLY executor credential  logs EVERY request itself
   v                                      @strixgov/mcp-proxy 0.2.4 with a           validates execution_authorization_v1
 bridge-client.mjs --unix socket-->        root-owned config (client controls         (published validator 0.1.0):           ^
   (bytes only)                            bytes only, not exe/config/env)            signature, expiry, tenant/env/actor,   | Bearer = executor credential
                                              |  Guard-signed approval gate            EXACT payloadHash, atomic nonce burn   |
                                              v  (approver key pinned)                write-ahead attempt log (fsync)        |
                                           shim.mjs (credential-free upstream)        signs outcome records (test key) ------+
                                              | claim token for exact payload
                                              v                                     OBSERVER (p2obs): read-only credential,
 APPROVER stand-in (p2approver) --signs exact request bytes--> AUTHORIZER (p2auth)     reconciles executor-reported outcomes
   (Guard approveSigned)            registers approval; mints payload-bound token       against destination state
                                    with a TEST key; claim = atomic rename (once)
```
Identities: p2agent (untrusted), p2proxy (trusted service, holds no destination credential and no signing key for tokens), p2exec (sole holder of the destination credential), p2auth (holds the TEST token-signing key), p2approver (holds the approver key), p2dest, p2obs. Sockets and directories are permissioned so each arrow above is the only path; the agent has write/search access to nothing but its own bridge socket.

Trust rules: the executor trusts neither the shim nor the proxy (the token is checked at the executor). The authorizer trusts only the pinned approver public key. The approval relay copies bytes only; it cannot approve (signature over exact request bytes is required). Credentials are never passed to the proxy or the agent.

## What is the "narrow adapter"

The published proxy has no token interface. Instead of modifying it or substituting a proxy, three small reviewable pieces sit around it: `shim.mjs` (its upstream), `authorizer.mjs` (token mint from a signed approval of the exact request) and `executor.mjs` (validates). The authorizer is a TEST-KEY stand-in for the Strix kernel: it is not production custody and not a production minter.

## Results

See `docs/evidence/mcp-phase2-reference-2026-11-22/controlled-launcher/` (matrix.json, receipts, outcomes, observer reconciliations, counters, versions) and the readiness report there.

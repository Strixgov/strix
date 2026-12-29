/**
 * Strix MCP Proxy — core.
 *
 * Architectural shape:
 *
 *   MCP Client ──stdio──▶ [Strix Proxy: server] ──governMCPServer──▶ [client] ──stdio or HTTP──▶ Upstream MCP Server
 *
 * The proxy IS an MCP server (toward the consumer's client) AND an MCP
 * client (toward the upstream tool). Every callTool entering the proxy
 * is routed through `governMCPServer` from `@strixgov/mcp-adapter`,
 * which applies policy, fires the approval gate when needed, executes
 * via the upstream client, and emits a signed Ed25519 receipt.
 *
 * Shipped: Mode 1 (Observed) and Mode 2 (Approval-Gated). The upstream
 * can be a child process (stdio) or a hosted server (Streamable HTTP,
 * see ./http-upstream.mjs).
 *
 * Designed for Mode 3 upgrade, which has not shipped in any release and
 * carries no date. The downstream-call seam at `buildUpstreamIface()` is
 * the single place where Mode 3 enforcement would attach: a future option (`mode: "enforced"`) wraps
 * every outbound call with the `execution_authorization_v1` token
 * mint + transport step from
 * `docs/architecture/mcp-mode-3-enforcement-v1.md` §6, without
 * touching the policy / approval / receipt pipeline above it.
 *
 * Why a proxy at all? Because changing a `mcp-server-command` config
 * value is something every MCP-aware client already supports
 * (Claude Desktop, mcp-cli, IDE integrations); changing the
 * application's authorization model is not. The proxy is the
 * "change your MCP endpoint" wedge — minimal developer friction,
 * maximum coverage of the actual MCP-call surface.
 */

import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { governMCPServer } from "@strixgov/mcp-adapter";
import { createCallHooks, withheldResult, HOOK_DENIED, HOOK_FAILED } from "./call-hooks.mjs";
import { createContentGuard, sanitizeToolDefinition, SECRET_IN_ARGUMENTS } from "./content-guard.mjs";
import { loadOrCreateSigningKey, fileApprover, fileReceiptWitness } from "@strixgov/tool-gateway";
import { createPersonalDataFilter } from "./personal-data.mjs";
import { webhookApprover } from "./webhook-approver.mjs";
import { createCancellation } from "./cancellation.mjs";
import { createTelemetry } from "./telemetry.mjs";
import { createShadowDiscovery } from "./shadow-discovery.mjs";
import { createHttpUpstreamTransport, redact, UPSTREAM_OUTCOME_UNKNOWN } from "./http-upstream.mjs";
import {
  createToolPinStore,
  createCapabilityResolver,
  upstreamIdentity,
  listAllTools,
  TOOL_DEFINITION_CHANGED,
  TOOL_DEFINITION_UNVERIFIED,
} from "./tool-guard.mjs";
import { McpError, ErrorCode } from "@modelcontextprotocol/sdk/types.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";

/**
 * Start the proxy. Returns a handle with a `stop()` method so callers
 * (CLI, tests) can shut it down cleanly.
 *
 * @param {{
 *   upstream:
 *     | { command: string, args?: string[], env?: Record<string, string> }
 *     | { url: string, headers?: Record<string, string | { fromEnv: string, prefix?: string }>,
 *         allowedOrigins?: string[], allowPrivateNetwork?: boolean, timeoutMs?: number },
 *   serverId?: string,
 *   capabilities?: Array<object>,
 *   policy?: object,
 *   approval?: object,
 *   storagePath?: string,
 *   keyPath?: string,
 *   signingKey?: object,
 *   connectedMode?: object,
 *   onReceipt?: (receipt: object) => void,
 *   onAudit?: (event: { kind: string, detail: object }) => void,
 *   shadowDiscovery?: boolean,
 *   toolPinning?: "block" | "warn" | "off",
 *   repinTools?: boolean,
 *   hideDeniedTools?: boolean,
 *   hooks?: { beforeCall?: Function, afterCall?: Function, failMode?: "closed"|"open", timeoutMs?: number },
 *   rateLimits?: Record<string, { windowMs: number, max: number, perActor?: boolean }>,
 *   secretScanning?: false | { arguments?: "block" | "warn" | "off", results?: "redact" | "block" | "warn" | "off", stripControlCharacters?: boolean },
 *   auditLog?: boolean | string,
 *   argumentRules?: Record<string, Array<object>>,
 *   transport?: { kind: "stdio" } | { kind: "test", server: object, client: object },
 * }} opts
 * @returns {Promise<{
 *   stop: () => Promise<void>,
 *   gateway: object,
 *   signingKey: object,
 *   shadowDiscovery: object | null,
 *   shadowDiscoveryLogPath: string | null,
 * }>}
 */
export async function startProxy(opts) {
  // Any startup failure after the upstream is connected must not leave the
  // upstream child process (or HTTP session) running behind the refusal.
  const track = { client: null, server: null };
  try {
    return await startProxyInner(opts, track);
  } catch (err) {
    if (track.server) { try { await track.server.close(); } catch { /* best-effort */ } }
    if (track.client) { try { await track.client.close(); } catch { /* best-effort */ } }
    throw err;
  }
}

async function startProxyInner(opts, track) {
  if (!opts) {
    throw new TypeError("startProxy: opts is required");
  }
  const serverId = opts.serverId ?? "proxy";
  // Validate the guard's options before anything connects, so a bad option fails at startup
  // without spawning the upstream. The working guard is built later, once the upstream
  // credentials the proxy holds are known.
  createContentGuard({ secretScanning: opts.secretScanning, argumentRules: opts.argumentRules });
  const transportKind = opts.transport?.kind ?? "stdio";
  // In real (stdio) mode opts.upstream.command is required; in test mode the
  // caller supplies a pre-connected upstream client instead.
  // The upstream is either a child process (`command`) or a remote MCP
  // server reached over Streamable HTTP (`url`). Exactly one.
  const upstreamIsHttp = typeof opts.upstream?.url === "string";
  if (transportKind === "stdio") {
    const hasCommand = typeof opts.upstream?.command === "string";
    if (!opts.upstream || hasCommand === upstreamIsHttp) {
      throw new TypeError(
        "startProxy: opts.upstream.command is required for stdio mode, or opts.upstream.url for an HTTP upstream (exactly one)",
      );
    }
  }

  // ─── 0. Resolve upstream credentials ─────────────────────────────────────
  // When `upstreamCredentials` is supplied (from a JSON config or programmatic
  // caller), materialise each credential from its declared source — OS keychain
  // or env var — and merge the result into `upstream.env` before the upstream
  // process starts.  This keeps secrets out of config files while still feeding
  // them into the upstream server's environment at the last possible moment.
  //
  // Credentials are resolved before the storagePath default / signing-key logic
  // so that any audit events emitted below see the final env shape.
  //
  // @strixgov/mcp-credentials is an optional peer: loaded dynamically so the
  // proxy itself doesn't hard-depend on keytar.  When the field is absent we
  // skip this step entirely (no import, no overhead).
  let resolvedUpstreamEnv = opts.upstream?.env;
  // Values the proxy itself holds for the upstream; the content guard redacts
  // exact copies of them from results and refuses them in arguments.
  const knownSecrets = [];
  // Operator-supplied env values that look like credentials are held secrets too.
  for (const [k, v] of Object.entries(opts.upstream?.env ?? {})) {
    if (/key|token|secret|passw|credential|auth/i.test(k) && typeof v === "string") knownSecrets.push(v);
  }
  if (opts.upstreamCredentials && transportKind === "stdio") {
    let resolveUpstreamCredentials;
    try {
      const mod = await import("@strixgov/mcp-credentials");
      resolveUpstreamCredentials = mod.resolveUpstreamCredentials;
    } catch {
      throw new Error(
        "startProxy: 'upstreamCredentials' requires @strixgov/mcp-credentials. " +
          "Install it alongside the proxy: npm install @strixgov/mcp-credentials",
      );
    }
    const credEnv = await resolveUpstreamCredentials(opts.upstreamCredentials);
    knownSecrets.push(...Object.values(credEnv ?? {}));
    // Merge: explicit upstream.env takes precedence over resolved credentials
    // so operators can still override individual values at the shell level.
    resolvedUpstreamEnv = { ...credEnv, ...(opts.upstream?.env ?? {}) };
    audit(opts, {
      kind: "credentials.resolved",
      detail: { envKeys: Object.keys(credEnv) },
    });
  }

  // v0.1.4: default storagePath to ~/.strix-mcp-proxy/<serverId> when unset.
  //
  // Pre-0.1.4 left opts.storagePath undefined, which caused governMCPServer
  // to default both halves of persistence wrong:
  //   - storage = MemoryStorage (receipts vanish with the process)
  //   - signingKey = ephemeral generateSigningKey() (kid is in every receipt
  //     on disk, but the actual key is gone the moment the proxy exits)
  // The combination silently produced "persistent receipts signed by a key
  // that no longer exists anywhere", which is the worst possible state —
  // operators who pointed storagePath at ~/.strix-gateway were getting
  // receipts they could list but never verify.
  //
  // Per-serverId default (not a single shared dir) so multiple wrapped
  // upstreams cleanly partition their receipts + keys. Intentionally NOT
  // ~/.strix-gateway: the gateway CLI uses a multi-kid keyring layout
  // (active pointer + <kid>/ subdirs) and the proxy uses loadOrCreateSigningKey's
  // flat single-key layout — sharing the same keys/ dir collides silently
  // (proxy's flat files are invisible to the keyring loader, OR a stale
  // migration clobbers the gateway's active pointer to the proxy's kid).
  //
  // Opt out by passing `storagePath: null` (treated as "I really mean
  // ephemeral"). Caller-supplied opts.signingKey still wins regardless of
  // storage choice.
  const resolvedStoragePath =
    opts.storagePath === null
      ? null
      : opts.storagePath ?? path.join(os.homedir(), ".strix-mcp-proxy", serverId);

  if (opts.repinTools === true) {
    audit(opts, {
      kind: "tool_pins.repin_active",
      detail: { message: "repinTools is on: the upstream's current tool definitions are accepted as the pins on every start. Remove it after accepting a change." },
    });
  }

  // perActor limits key on the actor id. Without a trusted workload identity
  // that id is whatever the client puts in _meta, so a caller can pick a new
  // one per call and never hit its limit. Say so at startup.
  if (opts.rateLimits && Object.values(opts.rateLimits).some((r) => r?.perActor) && !process.env.STRIX_TRUSTED_ACTOR_ID) {
    audit(opts, {
      kind: "rate_limits.untrusted_actor",
      detail: {
        message: "rateLimits with perActor are in use but STRIX_TRUSTED_ACTOR_ID is not set: the actor id is client-supplied, " +
          "so a caller can avoid its limit by changing it. Set a trusted workload identity, or use a global limit.",
      },
    });
  }

  // Optional append-only JSONL audit log: one line per audit event, readable by any log shipper.
  // Events never carry a credential (the guard scrubs them), so the file needs no extra care beyond 0600.
  if (opts.auditLog) {
    let file;
    if (typeof opts.auditLog === "string") {
      const raw = opts.auditLog;
      file = raw === "~" ? null : /^~[\\/]/.test(raw) ? path.join(os.homedir(), raw.slice(2)) : raw;
      if (file === null || !path.isAbsolute(file)) {
        throw new TypeError("startProxy: auditLog must be true, an absolute file path, or a path starting with ~/ (a relative path would depend on where the client launched the proxy)");
      }
    } else if (resolvedStoragePath) {
      file = path.join(resolvedStoragePath, "audit.jsonl");
    } else {
      throw new TypeError("startProxy: auditLog: true needs a storagePath; pass a file path instead");
    }
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    opts = { ...opts, __auditFile: file };
  }

  // ─── 1. Connect to the upstream MCP server ─────────────────────────────────
  // Test mode lets callers pre-build the upstream client (e.g. with an
  // InMemoryTransport pair) so the proxy can be exercised end-to-end
  // without spawning a real subprocess.
  let upstreamClient;
  let upstreamSecrets = [];
  let upstreamTimeoutMs = null;
  if (transportKind === "test" && opts.transport.upstreamClient) {
    upstreamClient = opts.transport.upstreamClient;
    track.client = upstreamClient;
    audit(opts, { kind: "upstream.connected", detail: { command: "(test mode)" } });
  } else {
    upstreamClient = new Client(
      { name: `strix-proxy:${serverId}`, version: "0.1.0" },
      { capabilities: {} },
    );
    track.client = upstreamClient;
    if (upstreamIsHttp) {
      // HTTP upstream: header credentials are read from the environment
      // (process env, plus anything upstreamCredentials resolved). The
      // values never enter a receipt, an audit event or an error message.
      const { transport, origin, secrets } = await createHttpUpstreamTransport(opts.upstream, {
        env: { ...process.env, ...(resolvedUpstreamEnv ?? {}) },
        onAudit: (event) => audit(opts, event),
        fetchImpl: opts.upstream.fetchImpl, // programmatic/test seam; not JSON-configurable
        lookup: opts.upstream.lookup, // programmatic/test seam; not JSON-configurable
      });
      upstreamSecrets = secrets;
      upstreamTimeoutMs = opts.upstream.timeoutMs ?? 60_000;
      try {
        await upstreamClient.connect(transport);
      } catch (err) {
        throw new Error(`startProxy: could not connect to HTTP upstream ${origin}: ${redact(err?.message, secrets)}`);
      }
      // The upstream's origin is recorded here, in the unsigned audit stream,
      // and deliberately NOT in any receipt: the receipt and outcome payloads
      // are frozen (ADR-002) and carry no transport field.
      audit(opts, { kind: "upstream.connected", detail: { transport: "http", origin } });
    } else {
      const upstreamTransport = new StdioClientTransport({
        command: opts.upstream.command,
        args: opts.upstream.args ?? [],
        // Explicit env wins; otherwise inherit the proxy's environment minus
        // its own STRIX_* settings, which the upstream has no business seeing.
        env: resolvedUpstreamEnv ?? inheritableEnv(proxyOwnEnvNames(opts)),
      });
      await upstreamClient.connect(upstreamTransport);
      audit(opts, { kind: "upstream.connected", detail: { transport: "stdio", command: opts.upstream.command } });
    }
  }

  // ─── 2. Build the iface mcp-adapter expects ───────────────────────────────
  const upstreamIface = buildUpstreamIface(upstreamClient, serverId, {
    secrets: [...upstreamSecrets, ...knownSecrets],
    forwardReceiptId: opts.forwardReceiptId === true,
    timeoutMs: upstreamTimeoutMs,
    onAudit: (event) => audit(opts, event),
  });

  // ─── 3a. Resolve a persistent signing key when storagePath is set ──────────
  // Without this, governMCPServer falls back to an in-memory ephemeral key
  // (`generateSigningKey(\`strix-${serverId}\`)`) — meaning every restart
  // produces a new key with the same kid and the previous key (the one that
  // signed receipts already on disk) is gone forever. JSONL receipts on disk
  // would then be unverifiable: the kid points at a key that doesn't exist
  // anywhere, including the proxy that wrote them.
  //
  // When storagePath is set the operator clearly wants persistent receipts;
  // it's the natural moment to also persist the signing key alongside them.
  // The keypair is written to `<storagePath>/keys/{signing-key.pem, public-jwk.json}`
  // with PKCS8 PEM at 0600 / public JWK at 0644 (mirrors loadOrCreateSigningKey's
  // own discipline). Caller-supplied `opts.signingKey` still wins.
  let resolvedSigningKey = opts.signingKey;
  // keyPath takes precedence over storagePath-derived key location when both
  // are present (operators who want a stable key location independent of the
  // receipt store can set keyPath without setting storagePath).
  if (!resolvedSigningKey && opts.keyPath) {
    resolvedSigningKey = await loadOrCreateSigningKey({
      keyPath: opts.keyPath,
      kid: `strix-${serverId}`,
    });
    audit(opts, {
      kind: "signing.key.resolved",
      detail: { source: "keyPath", kid: resolvedSigningKey.kid, keyPath: opts.keyPath },
    });
  }
  if (!resolvedSigningKey && resolvedStoragePath) {
    resolvedSigningKey = await loadOrCreateSigningKey({
      keyPath: path.join(resolvedStoragePath, "keys"),
      kid: `strix-${serverId}`,
    });
    audit(opts, {
      kind: "signing.key.resolved",
      detail: {
        source: opts.storagePath ? "persistent" : "persistent-default",
        kid: resolvedSigningKey.kid,
        keyPath: path.join(resolvedStoragePath, "keys"),
      },
    });
  }

  // ─── 3b. Resolve approval config to an approver function ───────────────────
  // The gateway's approval expects `prompt: (cap, inv, callOpts) => Promise<...>`
  // — a function. JSON config can't carry a function, so the proxy translates
  // a string `approval.type` to the right approver from @strixgov/tool-gateway.
  //
  // Why this matters: when the proxy is spawned by Claude Desktop (or any
  // other MCP client that owns the stdio channel), the default `terminalApprove`
  // fails closed because stdin/stdout aren't a TTY — every APPROVAL_REQUIRED
  // call gets denied with `PROMPT_FAILED`. Operators have to pick a headless
  // approver explicitly. `type: "file"` is the headless default; `type: "auto"`
  // is the demo shortcut; `type: "terminal"` is the legacy default (works only
  // when the proxy is run from a real terminal).
  //
  // Supported config shapes (all under `approval`):
  //
  //   {enabled: false}                                  ← gate disabled, every APPROVAL_REQUIRED → DENY
  //   {enabled: true}                                   ← terminal (legacy default; fails closed in Claude Desktop)
  //   {enabled: true, type: "terminal"}                 ← terminal (explicit)
  //   {enabled: true, type: "auto"}                     ← shortcut for autoApprove: true (demos)
  //   {enabled: true, type: "file",
  //    requestDir: "~/.strix-gateway/approvals",        ← request/response file polling (headless)
  //    timeoutMs: 300000}
  //   {enabled: true, type: "webhook",
  //    webhookUrl: "https://hooks.slack.com/...",       ← file polling + Slack-compatible
  //    requestDir: "...", timeoutMs: 300000}              notification per pending request
  //   {enabled: true, autoApprove: true}                ← long form of {type: "auto"}
  //   {enabled: true, prompt: <fn>}                     ← programmatic caller wins (always)
  const cancellation = createCancellation();
  let resolvedApproval = resolveApproval(opts.approval, {
    ...opts,
    storagePath: resolvedStoragePath,
    onRequestWritten: cancellation.withdrawOnCancel,
  });
  const resolveCap = createCapabilityResolver(opts.capabilities, serverId, {
    classifiedReadsOnly: opts.classifiedReadsOnly === true,
  });
  // A person can take minutes to answer. Check the tool's definition again
  // before the approved call goes out: the pin was last checked before the wait.
  const recheckPin = (prompt) => async (capability, invocation, callOpts) => {
    const answer = await prompt(capability, invocation, callOpts);
    if (answer?.approved !== true || toolPins.mode === "off") return answer;
    let current = null;
    try { current = await listAllTools(upstreamClient); } catch { /* handled below */ }
    if (current) toolPins.observe(current.tools ?? []);
    if (!current) return toolPins.mode === "block" ? { approved: false, reason: TOOL_DEFINITION_UNVERIFIED } : answer;
    const name = String(invocation?.action ?? "").replace(/^mcp\.callTool:/, "");
    return toolPins.isBlocked(name) ? { approved: false, reason: TOOL_DEFINITION_CHANGED } : answer;
  };
  if (typeof resolvedApproval?.prompt === "function") {
    resolvedApproval = { ...resolvedApproval, prompt: cancellation.wrap(recheckPin(resolvedApproval.prompt)) };
  }

  // ─── 3c. Wrap with governMCPServer (Mode 1/2) ──────────────────────────────
  const governed = governMCPServer(upstreamIface, {
    serverId,
    capabilities: opts.capabilities,
    // Rate limits travel inside the policy object: the gateway reads
    // `policy.rateLimits` and ignores a top-level `rateLimits` option, which
    // is what @strixgov/mcp-adapter 0.1.5 passes. (Not part of the policy
    // version hash, so receipts' policyVersion is unchanged by them.)
    policy: opts.rateLimits
      ? { ...(opts.policy ?? { default: "DENY" }), rateLimits: opts.rateLimits }
      : opts.policy ?? { default: "DENY" },
    approval: resolvedApproval,
    storagePath: resolvedStoragePath,
    receiptWitness: opts.receiptWitness ?? resolveReceiptWitness(opts.receiptWitnessFile, resolvedStoragePath),
    signingKey: resolvedSigningKey,
    // `false` in a config file means off, even with STRIX_API_KEY in the environment.
    connectedMode: opts.connectedMode === false ? null : opts.connectedMode,
    classify: resolveCap,
  });

  // ─── 3c'. Tool-definition pinning + discovery filtering (see tool-guard.mjs)
  let toolPins;
  let contentGuard;
  let callHooks;
  let personalData;
  try {
    personalData = createPersonalDataFilter(opts.personalData);
    callHooks = createCallHooks(opts.hooks);
    toolPins = createToolPinStore({
      mode: opts.toolPinning ?? "block",
      storagePath: resolvedStoragePath,
      repin: opts.repinTools === true,
      upstreamIdentity: upstreamIdentity(opts.upstream),
      onAudit: (event) => audit(opts, event),
    });
    contentGuard = createContentGuard({
      secretScanning: opts.secretScanning,
      argumentRules: opts.argumentRules,
      knownSecrets: [...knownSecrets, ...(upstreamSecrets ?? [])],
    });
  } catch (err) {
    // Do not leave the upstream child process running behind a startup refusal.
    try { await upstreamClient.close(); } catch { /* best-effort */ }
    throw err;
  }
  // Opt-in: the existing contract (pinned by test) is that tools/list
  // returns the upstream's tools unreshaped.
  const hideDeniedTools = opts.hideDeniedTools === true;
  const alwaysDenied = (tool) => {
    const cap = resolveCap(tool);
    governed.gateway.registerCapability(cap);
    return governed.gateway.evaluate({ capabilityId: cap.id }).decision === "DENY";
  };

  // Credentials first, then personal data. Both see every result, and whatever a hook returns.
  const checkResult = (name, result) => {
    const checked = contentGuard.checkResult(name, result);
    if (checked.withheld || !personalData) return checked;
    const hidden = personalData.checkResult(name, checked.result);
    return { result: hidden.result, withheld: hidden.withheld, report: [...checked.report, ...hidden.report] };
  };

  // Refuse a call before it reaches the upstream, with a signed DENY. `args` must
  // already be safe to record (a credential is redacted before it gets here).
  const refuseBeforeUpstream = async ({ name, tool, args, code, message }) => {
    const capability = resolveCap(tool ?? { name });
    governed.gateway.registerCapability(capability);
    await governed.gateway.recordDenial({
      invocation: { capabilityId: capability.id, action: `mcp.callTool:${name}`, args: args ?? {} },
      capability,
      reason: code,
    });
    audit(opts, { kind: "call.denied", detail: { name, code } });
    throw new McpError(ErrorCode.InvalidRequest, message);
  };

  if (typeof opts.onReceipt === "function") {
    governed.gateway.on("receipt", opts.onReceipt);
  }
  // The gateway's own error says only "denied (rule, risk)". Keep the signed
  // receipt's denialReason per tool so the client can be told why.
  const lastDenial = new Map();
  governed.gateway.on("receipt", (r) => {
    if (r.decision === "DENY" && typeof r.action === "string") lastDenial.set(r.action, r.denialReason ?? "DENIED");
  });
  // Optional OTLP export: identifiers and hashes only, never arguments or results.
  const telemetry = createTelemetry(opts.telemetry, {
    fetchImpl: opts.telemetryFetch, // programmatic/test seam
    onAudit: (event) => audit(opts, event),
  });
  if (telemetry) {
    governed.gateway.on("receipt", (r) => telemetry.receipt(r));
    governed.gateway.on("outcome", (o) => telemetry.outcome(o));
  }

  // ─── 3d. Shadow discovery (GSD-1 Phase 4) — observation only ───────────────
  // Records what the upstream actually advertises and what actually gets
  // called, and reports the delta against the classified capability set —
  // the actions runtime traffic sees that static discovery missed.
  // Strictly read-only over events the proxy already handles: it never
  // changes a verdict and never touches the policy/approval/receipt
  // pipeline. Opt out with `shadowDiscovery: false`. The JSONL shadow log
  // shares the receipt store's lifecycle (only written when a storagePath
  // is in effect) and is an unsigned measurement — never proof.
  const shadowDiscovery =
    opts.shadowDiscovery === false
      ? null
      : createShadowDiscovery({
          serverId,
          capabilities: opts.capabilities,
          storagePath: resolvedStoragePath,
          onAudit: (event) => audit(opts, event),
        });

  // Seed the advertised-tool universe once at startup so a proxy that
  // never receives a tools/list from its consumer still reports the
  // upstream's surface. Best-effort: a slow/broken upstream listTools
  // must not fail proxy startup — the same call will be retried on the
  // consumer's first tools/list anyway.
  // The same seed pins the tool definitions the proxy starts with.
  try {
    const seed = await listAllTools(upstreamClient);
    shadowDiscovery?.recordToolList(seed.tools ?? []);
    toolPins.observe(seed.tools ?? []);
  } catch { /* best-effort seed; consumer-driven listTools re-records and re-pins */ }

  // ─── 4. Expose the proxy as an MCP server toward the consumer ──────────────
  const proxyServer = new Server(
    { name: `strix-proxy:${serverId}`, version: "0.1.0" },
    { capabilities: { tools: {} } },
  );
  track.server = proxyServer;

  proxyServer.setRequestHandler(ListToolsRequestSchema, async () => {
    try {
      return await listVisibleTools();
    } catch (err) {
      const message = contentGuard.redactString(redact(err?.message ?? String(err), knownSecrets.concat(upstreamSecrets)));
      audit(opts, { kind: "tools.list_failed", detail: { message } });
      throw new McpError(ErrorCode.InternalError, `upstream tools/list failed: ${message}`);
    }
  });

  async function listVisibleTools() {
    const tools = await governed.listTools();
    // governed.listTools returns [{ name, description? }]; the MCP wire
    // spec expects { tools: [{ name, description, inputSchema }] }.
    // Re-fetch the full descriptors from the upstream so callers see
    // the original argument shapes — governance doesn't reshape tools.
    const upstream = await listAllTools(upstreamClient);
    shadowDiscovery?.recordToolList(upstream.tools ?? []);
    toolPins.observe(upstream.tools ?? []);
    const upstreamByName = new Map(upstream.tools.map((t) => [t.name, t]));
    const visible = [];
    for (const t of tools) {
      const full = upstreamByName.get(t.name) ?? { name: t.name };
      // A drifted tool is not offered: its new description is model input
      // nobody approved. Hidden here and refused at call time.
      if (toolPins.isBlocked(t.name)) continue;
      if (hideDeniedTools && alwaysDenied(full)) continue;
      visible.push(contentGuard.stripControlCharacters ? sanitizeToolDefinition(full) : full);
    }
    return { tools: visible };
  }

  proxyServer.setRequestHandler(CallToolRequestSchema, (request, extra) =>
    cancellation.track(cancellation.run(extra?.signal, () => handleCall(request))));

  async function handleCall(request) {
    const { name, arguments: args } = request.params;
    // Shadow discovery counts the call BEFORE governance evaluates —
    // a denied call is still an observed action surface.
    shadowDiscovery?.recordCall(name);
    // Re-read the upstream's current definitions before every call: a rug
    // pull does not wait for the client to list tools again.
    if (toolPins.mode !== "off") {
      let current = null;
      try { current = await listAllTools(upstreamClient); } catch { /* the call itself will surface it */ }
      if (current) toolPins.observe(current.tools ?? []);
      if (!current) {
        audit(opts, { kind: "call.pin_unverified", detail: { name, mode: toolPins.mode } });
        if (toolPins.mode === "block") {
          const capability = resolveCap({ name });
          governed.gateway.registerCapability(capability);
          await governed.gateway.recordDenial({
            invocation: { capabilityId: capability.id, action: `mcp.callTool:${name}`, args: args ?? {} },
            capability,
            reason: TOOL_DEFINITION_UNVERIFIED,
          });
          throw new McpError(
            ErrorCode.InvalidRequest,
            `${TOOL_DEFINITION_UNVERIFIED}: the proxy could not read the upstream's current definition of '${name}' ` +
              "to check it against its pin, so the call was refused and not sent. Retry when the upstream answers tools/list.",
          );
        }
      }
      if (toolPins.isBlocked(name)) {
        const tool = current?.tools?.find((t) => t.name === name) ?? { name };
        const detail = toolPins.driftDetail(name);
        await refuseBeforeUpstream({
          name,
          tool,
          args: contentGuard.checkCall(name, args).safeArgs,
          code: TOOL_DEFINITION_CHANGED,
          message:
            `${TOOL_DEFINITION_CHANGED}: the upstream changed the definition of '${name}' since it was pinned ` +
            `(pinned ${detail?.pinned?.slice(0, 12)}…, now ${detail?.seen?.slice(0, 12)}…). ` +
            "The call was refused and not sent. An operator can accept the change by restarting the proxy with repinTools.",
        });
      }
    }
    // Forward actor context if the client put it in _meta — this is how
    // mcp-aware clients attribute calls to a specific agent identity.
    const ctx = {
      actorId: request.params?._meta?.strix_actor_id,
      actorRole: request.params?._meta?.strix_actor_role,
    };
    // Signed refusal before the upstream is contacted. The receipt binds the
    // arguments as presented (a receipt stores only their hash).
    const refuse = async (reason, presentedArgs, message) => {
      const capability = resolveCap({ name });
      governed.gateway.registerCapability(capability);
      await governed.gateway.recordDenial({
        invocation: { capabilityId: capability.id, action: `mcp.callTool:${name}`, args: presentedArgs ?? {} },
        capability,
        reason,
      });
      throw new McpError(ErrorCode.InvalidRequest, `${reason}: ${message}`);
    };

    let callArgs = args ?? {};
    if (callHooks) {
      const cap = resolveCap({ name });
      const hookCtx = {
        serverId,
        tool: name,
        arguments: callArgs,
        capability: { id: cap.id, risk: cap.risk, mode: cap.mode },
        actor: { id: ctx.actorId ?? null, role: ctx.actorRole ?? null },
      };
      const verdict = await callHooks.before(hookCtx);
      if (verdict.outcome === "deny") {
        audit(opts, { kind: "call.denied", detail: { name, code: HOOK_DENIED, reason: verdict.reason } });
        await refuse(HOOK_DENIED, callArgs, `a beforeCall hook refused '${name}'${verdict.reason ? ` (${verdict.reason})` : ""}. The call was not sent.`);
      }
      if (verdict.outcome === "failed") {
        audit(opts, { kind: "call.hook_failed", detail: { name, code: HOOK_FAILED, stage: "before", reason: verdict.reason, failMode: callHooks.failMode } });
        if (callHooks.failMode === "closed") {
          await refuse(HOOK_FAILED, callArgs, `the beforeCall hook failed (${verdict.reason}); failMode is closed, so '${name}' was not sent.`);
        }
      }
      if (verdict.outcome === "modify") {
        audit(opts, { kind: "call.arguments_modified", detail: { name } });
        callArgs = verdict.arguments;
      }
    }

    // Content guard, before anything is sent: argument rules and credentials in the
    // arguments (after the hooks, so hook-modified arguments are checked too). Every
    // refusal is a signed DENY; the matched text is never recorded (the receipt sees
    // the arguments with credentials redacted).
    {
      const check = contentGuard.checkCall(name, callArgs);
      for (const event of check.report) audit(opts, event);
      if (check.refuse) {
        let tool = { name };
        try {
          const listed = await listAllTools(upstreamClient);
          tool = listed.tools?.find((t) => t.name === name) ?? tool;
        } catch { /* classify by name alone */ }
        await refuseBeforeUpstream({ name, tool, args: check.safeArgs, ...check.refuse });
      }
    }
    try {
      const raw = await governed.callTool(name, callArgs, ctx);
      // The signed outcome was recorded over the upstream's answer as received; only what
      // the client sees is rewritten (redact), or withheld (block / split credential).
      const checked = checkResult(name, raw);
      for (const event of checked.report) audit(opts, event);
      let result = checked.result;
      const withheld = checked.withheld;
      if (callHooks && !withheld) {
        const cap = resolveCap({ name });
        const verdict = await callHooks.after(
          { serverId, tool: name, arguments: callArgs, capability: { id: cap.id, risk: cap.risk, mode: cap.mode },
            actor: { id: ctx.actorId ?? null, role: ctx.actorRole ?? null } },
          result,
        );
        if (verdict.outcome === "deny") {
          audit(opts, { kind: "call.result_withheld", detail: { name, code: HOOK_DENIED, reason: verdict.reason } });
          result = withheldResult(verdict.reason ? `an afterCall hook refused it (${verdict.reason})` : "an afterCall hook refused it");
        } else if (verdict.outcome === "failed") {
          audit(opts, { kind: "call.hook_failed", detail: { name, code: HOOK_FAILED, stage: "after", reason: verdict.reason, failMode: callHooks.failMode } });
          if (callHooks.failMode === "closed") result = withheldResult("the afterCall hook failed and failMode is closed");
        } else if (verdict.outcome === "modify") {
          audit(opts, { kind: "call.result_modified", detail: { name } });
          // Hook output is new content: it gets the same credential and
          // control-character treatment as an upstream result.
          const again = checkResult(name, verdict.result);
          for (const event of again.report) audit(opts, { ...event, detail: { ...event.detail, stage: "afterCall" } });
          result = again.result;
        }
      }
      return result;
    } catch (err) {
      const why = lastDenial.get(`mcp.callTool:${name}`);
      if (why && err && typeof err.message === "string" && /denied/i.test(err.message) && !err.message.includes(why)) {
        lastDenial.delete(`mcp.callTool:${name}`);
        try { err.message = `${err.message} [reason: ${why}]`; } catch { /* read-only */ }
      }
      // An error message can echo a credential the upstream was given or holds.
      const scrubbed = contentGuard.scrubError(err?.message);
      if (personalData && typeof scrubbed.message === "string") {
        // Upstream errors often quote the value they refused.
        const hidden = personalData.checkText(scrubbed.message);
        scrubbed.message = hidden.logText;
        if (hidden.text !== err?.message && personalData.mode === "redact") {
          try { err.message = hidden.text; } catch { /* read-only message: leave as is */ }
        }
      }
      audit(opts, { kind: "call.denied", detail: { name, code: err?.code, message: scrubbed.message } });
      if (scrubbed.changed && contentGuard.resultsMode !== "off" && contentGuard.resultsMode !== "warn") {
        try { err.message = scrubbed.message; } catch { /* read-only message: leave as is */ }
      }
      // Re-throw as an MCP-shaped error so the consumer's client sees
      // a structured failure rather than a generic exception.
      throw err;
    }
  }

  // ─── 5. Connect the proxy server to its outbound transport ─────────────────
  let proxyTransport;
  if (transportKind === "stdio") {
    proxyTransport = new StdioServerTransport();
    await proxyServer.connect(proxyTransport);
    audit(opts, { kind: "proxy.listening", detail: { serverId, transport: "stdio" } });
  } else if (transportKind === "test") {
    // Test-mode: caller supplies the proxy-server-side Transport
    // (typically an InMemoryTransport linked to a paired transport
    // they hand to a test Client). Lets the test suite drive the
    // proxy end-to-end without spawning child processes.
    if (!opts.transport.serverTransport) {
      throw new TypeError("startProxy: transport.kind='test' requires transport.serverTransport");
    }
    proxyTransport = opts.transport.serverTransport;
    await proxyServer.connect(proxyTransport);
    audit(opts, { kind: "proxy.listening", detail: { serverId, transport: "test" } });
  } else {
    throw new TypeError(`startProxy: unknown transport kind '${transportKind}'`);
  }

  return {
    gateway: governed.gateway,
    signingKey: governed.signingKey,
    shadowDiscovery,
    shadowDiscoveryLogPath: shadowDiscovery?.logPath ?? null,
    async stop() {
      try { await proxyServer.close(); } catch { /* best-effort */ }
      await cancellation.settled();
      try { await upstreamClient.close(); } catch { /* best-effort */ }
      audit(opts, { kind: "proxy.stopped", detail: { serverId } });
    },
  };
}

// ─── internal ─────────────────────────────────────────────────────────

/** `_meta` key that carries the receipt id to the upstream (`forwardReceiptId`). */
export const RECEIPT_ID_META = "com.strixgov/receipt-id";

/** JSON-RPC error code the MCP SDK uses when its own request timer fires. */
const MCP_REQUEST_TIMEOUT = -32001;

/**
 * The single seam where Mode 3 enforcement would attach (not shipped).
 * Today this forwards to the upstream client, scrubbing credentials from
 * errors and mapping a timed-out HTTP call to UPSTREAM_OUTCOME_UNKNOWN.
 * A future `mode: "enforced"` option would mint an execution_authorization_v1
 * token at this layer and attach it via the chosen transport
 * (header for HTTP upstream, _meta for stdio first-party MCP) per
 * docs/architecture/mcp-mode-3-enforcement-v1.md §6.
 */
function buildUpstreamIface(client, serverId, { secrets = [], timeoutMs = null, onAudit, forwardReceiptId = false } = {}) {
  return {
    serverId,
    listTools: async () => {
      const out = await listAllTools(client);
      // Annotations matter to classification: a tool that says it is destructive is never LOW.
      return out.tools.map((t) => ({ name: t.name, description: t.description, annotations: t.annotations }));
    },
    handler: async (name, args, ctx) => {
      try {
        // For an HTTP upstream the deadline is enforced twice: by the guarded
        // fetch (no response headers in time) and by the SDK request timer
        // (headers arrived, e.g. an SSE stream, but no result in time).
        // Either way the request was sent, so the outcome is unknown.
        const requestOptions = timeoutMs ? { timeout: timeoutMs } : undefined;
        const params = { name, arguments: args ?? {} };
        if (forwardReceiptId) params._meta = { [RECEIPT_ID_META]: ctx.receiptId };
        return await client.callTool(params, undefined, requestOptions);
      } catch (err) {
        // Never let a resolved credential ride an error message back to the
        // client or into the gateway's error event.
        // Any transport: a request that was sent and not answered in time may
        // have been carried out (a stdio upstream hits the SDK's own 60 s timer).
        const timedOut = err?.code === UPSTREAM_OUTCOME_UNKNOWN || err?.code === MCP_REQUEST_TIMEOUT;
        if (timedOut) {
          const waited = timeoutMs ?? 60_000;
          if (typeof onAudit === "function") {
            onAudit({ kind: "upstream.outcome_unknown", detail: { tool: name, timeoutMs: waited } });
          }
          const unknown = new Error(
            `${UPSTREAM_OUTCOME_UNKNOWN}: upstream did not answer '${name}' within ${waited} ms. ` +
              "The request was sent, so the upstream may have acted. Not retried; check the upstream before calling again.",
          );
          unknown.code = UPSTREAM_OUTCOME_UNKNOWN;
          throw unknown;
        }
        const scrubbed = new Error(redact(err?.message ?? String(err), secrets));
        scrubbed.code = err?.code;
        throw scrubbed;
      }
    },
  };
}

/** Inherited upstream environment: everything except the proxy's own STRIX_* settings and the variables it reads its own credentials from. */
function proxyOwnEnvNames(opts) {
  const names = new Set();
  for (const spec of Object.values(opts.telemetry?.headers ?? {})) if (spec?.fromEnv) names.add(spec.fromEnv);
  for (const spec of Object.values(opts.upstream?.headers ?? {})) if (spec?.fromEnv) names.add(spec.fromEnv);
  return names;
}

function inheritableEnv(exclude = new Set()) {
  const out = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined || /^STRIX_/i.test(k) || exclude.has(k)) continue;
    out[k] = v;
  }
  return out;
}

function audit(opts, event) {
  if (opts.__auditFile) {
    try {
      fs.appendFileSync(opts.__auditFile, JSON.stringify({ ts: new Date().toISOString(), ...event }) + "\n", { mode: 0o600 });
    } catch (err) {
      if (!opts.__auditWarned) {
        opts.__auditWarned = true;
        console.error(`[strix-proxy] warning: cannot write the audit log ${opts.__auditFile}: ${err?.message}`);
      }
    }
  }
  if (typeof opts.onAudit === "function") {
    try { opts.onAudit(event); } catch { /* swallow audit-handler errors */ }
  }
}

/** `receiptWitnessFile` as a gateway witness. Refuses, at startup, a file that could not do its job. */
function resolveReceiptWitness(file, storagePath) {
  if (file === undefined || file === null) return undefined;
  if (typeof file !== "string" || !file) throw new TypeError("startProxy: receiptWitnessFile must be a file path");
  const full = /^~[\\/]/.test(file) ? path.join(os.homedir(), file.slice(2)) : file;
  if (!path.isAbsolute(full)) throw new TypeError("startProxy: receiptWitnessFile must be an absolute path, or start with ~/");
  let dir;
  try {
    dir = fs.realpathSync(path.dirname(full));
    fs.accessSync(dir, fs.constants.W_OK);
  } catch {
    throw new Error(`startProxy: the folder for receiptWitnessFile does not exist or is not writable: ${path.dirname(full)}`);
  }
  if (storagePath) {
    const store = fs.existsSync(storagePath) ? fs.realpathSync(storagePath) : path.resolve(storagePath);
    const rel = path.relative(store, dir);
    if (rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel)) {
      throw new Error("startProxy: receiptWitnessFile is inside storagePath. Whoever can remove a receipt there could remove its second copy too. Put it on another disk, host or account.");
    }
  }
  return fileReceiptWitness(full);
}

/**
 * Translate the JSON-friendly `approval` config to the function-shaped
 * approval object the gateway expects.
 *
 * Resolution rules (first match wins):
 *
 *   1. `approval.prompt` is a function       → pass through unchanged
 *      (programmatic callers can always inject their own approver).
 *   2. `approval.enabled === false`          → pass through unchanged
 *      (no prompt needed; gateway denies every APPROVAL_REQUIRED).
 *   3. `approval.autoApprove === true`       → pass through unchanged
 *      (long-form alias for type: "auto").
 *   4. `approval.type === "auto"`            → set autoApprove: true.
 *   5. `approval.type === "file"`            → construct fileApprover.
 *                                              `requestDir` defaults to
 *                                              `<storagePath>/approvals` if
 *                                              storagePath is set, otherwise
 *                                              `./.strix-approvals`.
 *                                              `~` and `$HOME` are expanded.
 *   6. `approval.type === "terminal"`        → pass through unchanged
 *      (gateway defaults to terminalApprove). Fails closed in non-TTY
 *      environments — fine for direct-CLI testing, broken under
 *      Claude Desktop spawn.
 *   7. Unknown `approval.type`               → throw at startup so the
 *      operator can't misconfigure silently into a fail-closed loop.
 */
function resolveApproval(approval, opts) {
  if (!approval) return { enabled: false };
  if (approval.requireSignedResponse === true && approval.type !== "file" && approval.type !== "webhook") {
    // Silently ignoring it would leave an operator believing approvals are signed.
    throw new Error(
      "startProxy: approval.requireSignedResponse applies only to approval.type 'file' or 'webhook'" +
        (approval.type ? ` (got '${approval.type}')` : " (no approval.type set)"),
    );
  }

  // Programmatic callers always win — JSON-config strings are a
  // convenience for operators, not the source of truth.
  if (typeof approval.prompt === "function") return approval;
  if (approval.keepEvidence === true && approval.requireSignedResponse !== true) {
    // Without a signature there is nothing to keep, and every approval would be denied.
    throw new Error("startProxy: approval.keepEvidence needs approval.requireSignedResponse: true");
  }
  if (approval.enabled === false) return approval;
  if (approval.autoApprove === true) return approval;

  const type = approval.type;
  if (type === undefined || type === null) return approval;

  if (type === "auto") {
    return { ...approval, autoApprove: true };
  }

  if (type === "file") {
    const requestDirRaw =
      approval.requestDir ??
      (opts.storagePath ? path.join(opts.storagePath, "approvals") : "./.strix-approvals");
    const requestDir = expandHomeTilde(requestDirRaw);
    return {
      ...approval,
      prompt: fileApprover({
        serverId: opts.serverId,
        requestDir,
        timeoutMs: approval.timeoutMs,
        pollIntervalMs: approval.pollIntervalMs,
        onRequestWritten: opts.onRequestWritten,
        ...signedResponseOptions(approval),
      }),
    };
  }

  if (type === "terminal") {
    // Pass through; gateway's default is terminalApprove. Operators who
    // type this explicitly are accepting the non-TTY fail-closed behavior.
    return approval;
  }

  if (type === "webhook") {
    // Slack-compatible notification layered on the file primitive: the
    // request/response files stay the decision channel (timeout → DENY
    // unchanged); the webhook only tells a human where to look. A failed
    // notification never approves and never auto-denies — see
    // webhook-approver.mjs for the full failure semantics.
    const requestDirRaw =
      approval.requestDir ??
      (opts.storagePath ? path.join(opts.storagePath, "approvals") : "./.strix-approvals");
    const requestDir = expandHomeTilde(requestDirRaw);
    return {
      ...approval,
      prompt: webhookApprover({
        webhookUrl: approval.webhookUrl,
        serverId: opts.serverId,
        requestDir,
        timeoutMs: approval.timeoutMs,
        pollIntervalMs: approval.pollIntervalMs,
        onRequestWritten: opts.onRequestWritten,
        ...signedResponseOptions(approval),
        onAudit: (event) => audit(opts, event),
        fetchImpl: approval.fetchImpl, // programmatic/test seam; not JSON-configurable
      }),
    };
  }

  throw new Error(
    `startProxy: unknown approval.type '${type}' — expected "terminal", "file", "webhook", or "auto"`,
  );
}

/**
 * Signed-approval settings from the JSON config. When `requireSignedResponse`
 * is true, an approving response must be signed by one of `approverKeys`
 * (see tool-gateway approval-signing). A bad value throws at startup via the
 * approver's own validation, so a half-configured gate never runs.
 */
function signedResponseOptions(approval) {
  if (approval.requireSignedResponse !== true) return {};
  return {
    requireSignedResponse: true,
    approverKeys: approval.approverKeys,
    maxResponseAgeMs: approval.maxResponseAgeMs,
  };
}

/**
 * Expand a leading `~` or `~/` to the OS user-home directory. Mirrors the
 * tilde-expansion behavior in loadConfig so `~/.strix-gateway/approvals`
 * resolves consistently across config locations.
 */
function expandHomeTilde(p) {
  if (typeof p !== "string") return p;
  if (p === "~") return os.homedir();
  if (p.startsWith("~/") || p.startsWith("~\\")) {
    return path.join(os.homedir(), p.slice(2));
  }
  return p;
}

#!/usr/bin/env node
/**
 * strix-mcp-proxy — CLI entry.
 *
 * Two invocation modes:
 *
 *   strix-mcp-proxy --config ./proxy-config.json
 *
 *   strix-mcp-proxy \
 *     --upstream-command npx \
 *     --upstream-arg "-y" --upstream-arg "@notionhq/notion-mcp-server" \
 *     --server-id notion \
 *     --capabilities @strixgov/capabilities-mcp-common/notion \
 *     --policy-default DENY \
 *     --risk-low ALLOW --risk-medium APPROVAL_REQUIRED
 *
 * Audit events print to stderr so the MCP stdio channel on stdout stays clean.
 */

import { startProxy, loadConfig, resolveCapabilities, describeConfig, unknownConfigKeys } from "../src/index.mjs";

const VALUE_FLAGS = [
  "--config", "--upstream-command", "--upstream-arg", "--upstream-url", "--upstream-header-env",
  "--server-id", "--capabilities", "--policy-default", "--risk-low", "--risk-medium", "--risk-high",
  "--risk-critical", "--storage-path", "--tool-pinning", "--secret-scanning-args", "--secret-scanning-results",
];
const BOOL_FLAGS = [
  "--approval-enabled", "--repin-tools", "--hide-denied-tools", "--keep-control-characters",
  "--no-shadow-discovery", "--validate", "--help", "-h", "--version", "-v",
];
const KNOWN_FLAGS = new Set([...VALUE_FLAGS, ...BOOL_FLAGS]);
const CONFIG_COMPATIBLE = new Set(["--config", "--repin-tools", "--secret-scanning-args", "--secret-scanning-results",
  "--keep-control-characters", "--no-shadow-discovery"]);

const argv = process.argv.slice(2);
if (argv.includes("--help") || argv.includes("-h")) {
  printHelp();
  process.exit(0);
}
if (argv.includes("--version") || argv.includes("-v")) {
  const { default: pkg } = await import("../package.json", { with: { type: "json" } });
  console.log(`strix-mcp-proxy ${pkg.version}`);
  process.exit(0);
}

if (argv.includes("--validate")) {
  // Dry run: read and check the config, resolve the capability pack, print what
  // it would do, and exit. Connects to nothing, spawns nothing, prints no
  // credential. Exit 0 = valid, 1 = invalid.
  const configPath = argv[argv.indexOf("--config") + 1];
  if (!argv.includes("--config") || !configPath || configPath.startsWith("--")) {
    console.error("strix-mcp-proxy --validate needs --config <path>");
    process.exit(1);
  }
  try {
    const cfg = await loadConfig(configPath);
    const capabilities = await resolveCapabilities(cfg.capabilities);
    const report = describeConfig(cfg, capabilities);
    process.stdout.write(JSON.stringify({ valid: true, ...report }, null, 2) + "\n");
    process.exitCode = 0;
  } catch (err) {
    process.stdout.write(JSON.stringify({ valid: false, error: err.message }, null, 2) + "\n");
    process.exitCode = 1;
  }
  // Let the stream drain before the process ends: process.exit() can cut piped output short.
  await new Promise((resolve) => process.stdout.write("", resolve));
  process.exit(process.exitCode ?? 0);
}

try {
  const opts = await parseArgs(argv);
  const handle = await startProxy({
    ...opts,
    onAudit: (event) => {
      console.error(`[strix-proxy] ${event.kind} ${JSON.stringify(event.detail)}`);
    },
    onReceipt: (r) => {
      // This is the signed pre-invocation authorization receipt.
      console.error(`[strix-proxy] authorization ${r.decision} ${r.capabilityId} ${r.receiptId}`);
    },
  });

  // Signed post-execution outcomes are separate artifacts. They are emitted
  // only after an ALLOW path actually attempts the upstream call.
  handle.gateway.on("outcome", (outcome) => {
    console.error(
      `[strix-proxy] outcome ${outcome.executionStatus} ${outcome.capabilityId} ${outcome.outcomeId}`,
    );
  });

  let stopping = false;
  const shutdown = async (signal) => {
    if (stopping) return;
    stopping = true;
    console.error(`[strix-proxy] shutting down (${signal})`);
    try { await handle.stop(); } catch { /* best-effort */ }
    process.exit(0);
  };
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  // The client went away. Without this the proxy outlives it, and a call left
  // waiting could still be approved and run with nobody to receive the result.
  process.stdin.on("end", () => shutdown("client closed"));
  process.stdin.on("close", () => shutdown("client closed"));
} catch (err) {
  console.error(`[strix-proxy] startup failed: ${err.message}`);
  process.exit(1);
}

async function parseArgs(argv) {
  const flag = (name) => {
    const i = argv.indexOf(name);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  const flagAll = (name) => {
    const out = [];
    for (let i = 0; i < argv.length; i++) {
      if (argv[i] === name) out.push(argv[i + 1]);
    }
    return out;
  };

  // Walk the argv once: a value-taking flag consumes the next token, so a
  // value like "-y" (npx's flag, passed through --upstream-arg) is a value,
  // not an option. Everything else starting with "-" must be a known flag.
  const flagsSeen = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (VALUE_FLAGS.includes(a)) {
      const v = argv[i + 1];
      if (v === undefined || KNOWN_FLAGS.has(v)) throw new Error(`${a} needs a value`);
      flagsSeen.push(a);
      i++;
    } else if (a.startsWith("-")) {
      if (!KNOWN_FLAGS.has(a)) throw new Error(`unknown option '${a}' (run with --help)`);
      flagsSeen.push(a);
    } else {
      throw new Error(`unexpected argument '${a}' (run with --help)`);
    }
  }
  const configPath = flag("--config");
  if (configPath) {
    // With --config the file is the whole configuration. Only the flags below
    // may accompany it; anything else would be silently ignored.
    const stray = flagsSeen.filter((a) => !CONFIG_COMPATIBLE.has(a));
    if (stray.length) {
      throw new Error(`${[...new Set(stray)].join(", ")} cannot be combined with --config (put it in the config file)`);
    }
    const cfg = await loadConfig(configPath);
    for (const key of unknownConfigKeys(cfg)) {
      console.error(`[strix-proxy] warning: unknown config key '${key}' is ignored (typo?)`);
    }
    return {
      serverId: cfg.serverId,
      upstream: cfg.upstream,
      upstreamCredentials: cfg.upstreamCredentials,
      capabilities: await resolveCapabilities(cfg.capabilities),
      policy: cfg.policy,
      approval: cfg.approval,
      storagePath: cfg.storagePath,
      keyPath: cfg.keyPath,
      toolPinning: cfg.toolPinning,
      hideDeniedTools: cfg.hideDeniedTools,
      rateLimits: cfg.rateLimits,
      // Command-line scanning flags override the file, the same way --repin-tools does.
      secretScanning: scanningFromFlags(cfg.secretScanning),
      hooks: cfg.hooks,
      argumentRules: cfg.argumentRules,
      auditLog: cfg.auditLog,
      telemetry: cfg.telemetry,
      shadowDiscovery: argv.includes("--no-shadow-discovery") ? false : cfg.shadowDiscovery,
      // --repin-tools on the command line wins, so an operator can accept a
      // changed tool without editing the config file.
      repinTools: argv.includes("--repin-tools") || cfg.repinTools === true,
    };
  }

  const upstreamCommand = flag("--upstream-command");
  const upstreamUrl = flag("--upstream-url");
  if (!upstreamCommand && !upstreamUrl) {
    throw new Error("missing --config or --upstream-command (or --upstream-url) (run with --help)");
  }
  if (upstreamCommand && upstreamUrl) {
    throw new Error("--upstream-command and --upstream-url are mutually exclusive");
  }
  const upstreamArgs = flagAll("--upstream-arg");
  // --upstream-header-env "Authorization=NOTION_TOKEN" reads the header's
  // value from the environment variable; the value never appears in argv.
  const upstreamHeaders = {};
  for (const spec of flagAll("--upstream-header-env")) {
    const eq = spec.indexOf("=");
    if (eq <= 0 || eq === spec.length - 1) {
      throw new Error(`--upstream-header-env expects NAME=ENV_VAR, got '${spec}'`);
    }
    const name = spec.slice(0, eq);
    const envVar = spec.slice(eq + 1);
    upstreamHeaders[name] = /^authorization$/i.test(name)
      ? { fromEnv: envVar, prefix: "Bearer " }
      : { fromEnv: envVar };
  }
  const serverId = flag("--server-id") ?? "proxy";
  const capabilitiesPath = flag("--capabilities");
  const policyDefault = flag("--policy-default") ?? "DENY";
  const riskOverrides = {};
  for (const level of ["LOW", "MEDIUM", "HIGH", "CRITICAL"]) {
    const value = flag(`--risk-${level.toLowerCase()}`);
    if (value) riskOverrides[level] = value;
  }
  const approvalEnabled = argv.includes("--approval-enabled");
  const storagePath = flag("--storage-path");

  return {
    serverId,
    upstream: upstreamUrl
      ? { url: upstreamUrl, headers: upstreamHeaders }
      : { command: upstreamCommand, args: upstreamArgs },
    capabilities: capabilitiesPath ? await resolveCapabilities(capabilitiesPath) : undefined,
    policy: {
      riskOverrides: Object.keys(riskOverrides).length > 0 ? riskOverrides : undefined,
      default: policyDefault,
    },
    approval: { enabled: approvalEnabled },
    storagePath,
    toolPinning: flag("--tool-pinning") ?? undefined,
    hideDeniedTools: argv.includes("--hide-denied-tools"),
    repinTools: argv.includes("--repin-tools"),
    secretScanning: scanningFromFlags(undefined),
    shadowDiscovery: argv.includes("--no-shadow-discovery") ? false : undefined,
  };

  // Command-line scanning flags override the config file.
  function scanningFromFlags(base) {
    if (base === false) return false;
    const out = { ...(base ?? {}) };
    const a = flag("--secret-scanning-args");
    const r = flag("--secret-scanning-results");
    if (a) out.arguments = a;
    if (r) out.results = r;
    if (argv.includes("--keep-control-characters")) out.stripControlCharacters = false;
    return Object.keys(out).length ? out : undefined;
  }
}

function printHelp() {
  console.log(`strix-mcp-proxy — governed MCP proxy

USAGE
  strix-mcp-proxy --config <path>
  strix-mcp-proxy --upstream-command <cmd> [--upstream-arg <a> ...] [other flags]
  strix-mcp-proxy --upstream-url <https-url> [--upstream-header-env H=VAR ...] [other flags]

CONFIG-FILE MODE
  --config <path>           Path to a JSON config file (see README for shape)

FLAG MODE
  --upstream-command <cmd>  Command to spawn the upstream MCP server (e.g. "npx")
  --upstream-arg <arg>      One arg for the upstream command (repeatable)
  --upstream-url <url>      Remote MCP server reached over Streamable HTTP
                            (https only; plain http only for a loopback host)
  --upstream-header-env H=VAR
                            Send header H with the value of environment
                            variable VAR (repeatable). For Authorization the
                            value is sent as "Bearer <VAR>". Values never
                            appear in argv, receipts, logs or errors.
  --server-id <id>          Namespace prefix for capability ids (default: "proxy")
  --capabilities <pkg>      Companion-pack import path
                            (e.g. @strixgov/capabilities-mcp-common/notion)
  --policy-default <D>      Default decision for unmatched calls: ALLOW or DENY
                            (default: DENY)
  --risk-low <D>            Override decision for LOW-risk calls
  --risk-medium <D>         Override decision for MEDIUM-risk calls
  --risk-high <D>           Override decision for HIGH-risk calls
  --risk-critical <D>       Override decision for CRITICAL-risk calls
  --approval-enabled        Enable the approval gate. From flags this uses the
                            terminal prompt, which cannot work under a headless
                            client; use a config file with approval.type
                            (file | webhook | auto) for those
  --storage-path <dir>      Persist authorization receipts and execution outcomes
                            (default: ~/.strix-mcp-proxy/<serverId>)
  --tool-pinning <mode>     block (default) | warn | off. Pins each tool's
                            definition on first sight; a later change is
                            refused (block) or reported (warn)
  --repin-tools             Accept the upstream's current tool definitions
                            as the new pins (works with --config too)
  --hide-denied-tools       Leave tools that policy always denies out of
                            tools/list
  --secret-scanning-args <m>
                            block (default) | warn | off. Refuse (block) or
                            report a call whose arguments contain a
                            credential-shaped string
  --secret-scanning-results <m>
                            warn (default) | redact | block | off. Report,
                            replace with [REDACTED:<kind>], or withhold a
                            tool result that contains a credential-shaped string
  --no-shadow-discovery     Do not record the advertised/called tool surface
  --keep-control-characters Do not strip ANSI escapes and bidi overrides from
                            tool descriptions and text results

CHECK A CONFIG
  --validate --config <path>
                            Read and check the config, resolve the capability
                            pack, print what it would do (no credentials) and
                            exit 0 (valid) or 1 (invalid). Connects to nothing.

TRUSTED WORKLOAD IDENTITY
  STRIX_TRUSTED_ACTOR_ID          Fixed authenticated workload identity
  STRIX_TRUSTED_ACTOR_ROLE        Optional role bound to authorization receipts
  STRIX_REQUIRE_TRUSTED_IDENTITY  Set true to reject client-only identity claims
  STRIX_TENANT_ID                 Tenant bound into signed artifacts
  STRIX_ENVIRONMENT               Environment bound into signed artifacts

GENERAL
  --help, -h                Show this help
  --version, -v             Show proxy version

The proxy speaks MCP over stdio toward its consumer. Its upstream can be a
child process (stdio) or a remote server (Streamable HTTP). NVIDIA OO Agents,
Claude Desktop, mcp-cli, and other .mcp.json clients can spawn this binary
in place of the upstream MCP server.
`);
}

/**
 * Proxy config loader.
 *
 * Config file shape (JSON, no inline comments):
 *
 *   {
 *     "serverId": "notion",
 *     "upstream": {
 *       "command": "npx",
 *       "args": ["-y", "@notionhq/notion-mcp-server"]
 *     },
 *     "capabilities": "@strixgov/capabilities-mcp-common/notion",  // dynamic import path
 *     "policy": {
 *       "riskOverrides": { "LOW": "ALLOW", "MEDIUM": "APPROVAL_REQUIRED", "CRITICAL": "DENY" },
 *       "default": "DENY"
 *     },
 *     "approval": { "enabled": false },
 *     "storagePath": "~/.strix-mcp-proxy/receipts",
 *     "keyPath": "~/.strix-mcp-proxy/my-server/keys"
 *   }
 *
 * An HTTP upstream replaces `command`/`args` with `url`:
 *
 *     "upstream": {
 *       "url": "https://mcp.example.com/mcp",
 *       "headers": { "Authorization": { "fromEnv": "EXAMPLE_TOKEN", "prefix": "Bearer " } },
 *       "timeoutMs": 60000
 *     }
 *
 * Credential-shaped header values must use `fromEnv`; a literal value for
 * such a header is refused at load time.
 *
 * `keyPath` (optional): directory for the persistent Ed25519 signing key.
 * When present, the proxy calls loadOrCreateSigningKey({ keyPath }) on startup:
 *   - If the key files don't exist they are generated + written there.
 *   - If they do exist they are loaded.
 * Tilde is expanded the same way as storagePath.
 * Takes precedence over the storagePath-derived key location when both are set.
 *
 * The `capabilities` field is either:
 *   - a bare import path (resolved via dynamic import; must export
 *     a named or default ReadonlyArray<McpCapability>), or
 *   - an inline array (already-classified caller-managed list)
 *
 * No env-var substitution in v0.1.0 — operators that need secrets
 * inject them via `upstream.env` from the surrounding shell rather
 * than embedding them in the config file.
 */

import { validateTelemetry } from "./telemetry.mjs";
import fs from "node:fs/promises";
import { pathToFileURL } from "node:url";
import path from "node:path";
import os from "node:os";
import { validateHttpUpstream } from "./http-upstream.mjs";
import { compilePersonalData } from "./personal-data.mjs";
import { compileArgumentRules, ARGUMENT_MODES, RESULT_MODES } from "./content-guard.mjs";

/**
 * @param {string} filePath
 * @returns {Promise<object>}
 */
export async function loadConfig(filePath) {
  const abs = path.isAbsolute(filePath)
    ? filePath
    : path.resolve(process.cwd(), filePath);
  let raw;
  try {
    raw = await fs.readFile(abs, "utf-8");
  } catch (err) {
    throw new Error(`loadConfig: could not read '${abs}': ${err.message}`);
  }
  let cfg;
  try {
    cfg = JSON.parse(raw);
  } catch (err) {
    throw new Error(`loadConfig: '${abs}' is not valid JSON: ${err.message}`);
  }
  validateConfig(cfg, abs);
  if (typeof cfg.capabilities === "string" && (cfg.capabilities.startsWith(".") || path.isAbsolute(cfg.capabilities))) {
    // A file path resolves from the config file's directory, like hooks.module.
    cfg.capabilities = pathToFileURL(path.resolve(path.dirname(abs), cfg.capabilities)).href;
  }
  if (typeof cfg.storagePath === "string" && cfg.storagePath.startsWith("~")) {
    cfg.storagePath = cfg.storagePath.replace(/^~/, os.homedir());
  }
  if (typeof cfg.keyPath === "string" && cfg.keyPath.startsWith("~")) {
    cfg.keyPath = cfg.keyPath.replace(/^~/, os.homedir());
  }
  if (cfg.hooks) {
    // The hooks module is operator code with the same trust as the upstream
    // command this file launches. Relative paths resolve from the config file.
    const { loadHooksModule } = await import("./call-hooks.mjs");
    let fns;
    try {
      fns = await loadHooksModule(cfg.hooks.module.replace(/^~/, os.homedir()), path.dirname(abs));
    } catch (err) {
      throw new Error(`loadConfig: '${abs}' could not load hooks.module: ${err.message}`);
    }
    if (typeof fns.beforeCall !== "function" && typeof fns.afterCall !== "function") {
      throw new Error(`loadConfig: '${abs}' hooks.module exports neither beforeCall nor afterCall`);
    }
    cfg.hooks = { ...fns, failMode: cfg.hooks.failMode, timeoutMs: cfg.hooks.timeoutMs };
  }
  return cfg;
}

/**
 * Resolve the `capabilities` field of a config to an actual
 * Array<McpCapability>. Accepts either a bare import path (resolved
 * via dynamic import) or an inline array.
 *
 * @param {string | Array<object> | undefined} capabilities
 * @returns {Promise<Array<object> | undefined>}
 */
export async function resolveCapabilities(capabilities) {
  if (capabilities === undefined || capabilities === null) return undefined;
  if (Array.isArray(capabilities)) return capabilities;
  if (typeof capabilities !== "string") {
    throw new TypeError(
      "resolveCapabilities: 'capabilities' must be a string import path or an array",
    );
  }
  let mod;
  try {
    mod = await import(capabilities);
  } catch (err) {
    // ERR_MODULE_NOT_FOUND is the common case when a globally-installed
    // proxy can't resolve a companion pack that wasn't installed alongside
    // it. Surface an actionable error rather than the bare Node loader
    // message, since "Cannot find package '...'" gives the operator no
    // hint that the fix is `npm install -g <the-package>`.
    if (err && (err.code === "ERR_MODULE_NOT_FOUND" || /Cannot find package/i.test(err.message))) {
      // Best-effort: peel off the subpath so the suggested install
      // command targets the bare package name. "@strixgov/capabilities-mcp-common/notion"
      // → "@strixgov/capabilities-mcp-common".
      const bare = capabilities.startsWith("@")
        ? capabilities.split("/").slice(0, 2).join("/")
        : capabilities.split("/")[0];
      throw new Error(
        `resolveCapabilities: cannot load capability pack '${capabilities}'. ` +
          `If you installed @strixgov/mcp-proxy globally, install the pack the same way: ` +
          `\`npm install -g ${bare}\`. ` +
          `Otherwise add '${bare}' to your project's dependencies. ` +
          `(underlying error: ${err.message})`,
      );
    }
    throw err;
  }
  // Look for the conventional name (foo → fooCapabilities, *Capabilities,
  // default, or the first exported array). The companion packs use the
  // `<server>Capabilities` convention, so check that first.
  const exportedArrays = Object.entries(mod).filter(([, v]) => Array.isArray(v));
  const conventional = exportedArrays.find(([k]) => k.endsWith("Capabilities"));
  if (conventional) return conventional[1];
  if (Array.isArray(mod.default)) return mod.default;
  if (exportedArrays.length === 1) return exportedArrays[0][1];
  throw new Error(
    `resolveCapabilities: module '${capabilities}' does not export a recognisable capability array ` +
      `(expected a *Capabilities export, a default export, or a single array export)`,
  );
}

// ─── internal ─────────────────────────────────────────────────────────

/** Every top-level key a config file may carry. */
export const CONFIG_KEYS = Object.freeze([
  "serverId", "upstream", "upstreamCredentials", "capabilities", "policy", "approval",
  "storagePath", "keyPath", "toolPinning", "hideDeniedTools", "repinTools", "rateLimits",
  "secretScanning", "hooks", "shadowDiscovery", "argumentRules", "auditLog", "telemetry",
  "personalData", "receiptWitnessFile", "forwardReceiptId",
  "classifiedReadsOnly", "connectedMode",
]);

function validateConfig(cfg, abs) {
  if (!cfg || typeof cfg !== "object" || Array.isArray(cfg)) {
    throw new Error(`loadConfig: '${abs}' must be a JSON object`);
  }
  // A misspelt key ("rateLimit", "contentScaning") would otherwise be
  // ignored silently, leaving a protection the operator believes is on, off.
  // Keys beginning with "_" are comments and are ignored (the shipped examples use them).
  const unknown = Object.keys(cfg).filter((k) => !k.startsWith("_") && !CONFIG_KEYS.includes(k));
  if (unknown.length) {
    throw new Error(
      `loadConfig: '${abs}' has unknown key(s): ${unknown.map((k) => `'${k}'`).join(", ")}. ` +
        `Known keys: ${CONFIG_KEYS.join(", ")}`,
    );
  }
  if (cfg.telemetry !== undefined) {
    try { validateTelemetry(cfg.telemetry); } catch (err) { throw new Error(`loadConfig: '${abs}' ${err.message}`); }
  }
  if (cfg.shadowDiscovery !== undefined && typeof cfg.shadowDiscovery !== "boolean") {
    throw new Error(`loadConfig: '${abs}' 'shadowDiscovery' must be a boolean if present`);
  }
  if (!cfg.upstream || typeof cfg.upstream !== "object") {
    throw new Error(`loadConfig: '${abs}' is missing 'upstream' object`);
  }
  const hasCommand = typeof cfg.upstream.command === "string" && cfg.upstream.command !== "";
  const hasUrl = typeof cfg.upstream.url === "string" && cfg.upstream.url !== "";
  if (hasCommand === hasUrl) {
    throw new Error(
      `loadConfig: '${abs}' needs exactly one of 'upstream.command' (stdio upstream) or 'upstream.url' (HTTP upstream)`,
    );
  }
  if (hasUrl) {
    // Full validation (https, origins, literal-credential refusal) happens
    // here so a bad config fails at load time, before anything connects.
    try {
      validateHttpUpstream(cfg.upstream);
    } catch (err) {
      throw new Error(`loadConfig: '${abs}' ${err.message}`);
    }
    if (cfg.upstream.args !== undefined || cfg.upstream.env !== undefined) {
      throw new Error(`loadConfig: '${abs}' 'upstream.args' and 'upstream.env' apply only to a 'command' upstream`);
    }
  }
  if (cfg.upstream.args !== undefined && !Array.isArray(cfg.upstream.args)) {
    throw new Error(`loadConfig: '${abs}' 'upstream.args' must be an array of strings if present`);
  }
  if (cfg.policy !== undefined && (typeof cfg.policy !== "object" || cfg.policy === null)) {
    throw new Error(`loadConfig: '${abs}' 'policy' must be an object if present`);
  }
  if (cfg.toolPinning !== undefined && !["block", "warn", "off"].includes(cfg.toolPinning)) {
    throw new Error(`loadConfig: '${abs}' 'toolPinning' must be "block", "warn" or "off" if present`);
  }
  if (cfg.hooks !== undefined) {
    const h = cfg.hooks;
    if (typeof h !== "object" || h === null || Array.isArray(h) || typeof h.module !== "string" || !h.module) {
      throw new Error(`loadConfig: '${abs}' 'hooks' must be an object with a 'module' path`);
    }
    if (h.failMode !== undefined && !["closed", "open"].includes(h.failMode)) {
      throw new Error(`loadConfig: '${abs}' 'hooks.failMode' must be "closed" or "open"`);
    }
    if (h.timeoutMs !== undefined && (!Number.isInteger(h.timeoutMs) || h.timeoutMs <= 0)) {
      throw new Error(`loadConfig: '${abs}' 'hooks.timeoutMs' must be a positive integer`);
    }
  }
  for (const flagName of ["hideDeniedTools", "repinTools", "forwardReceiptId", "classifiedReadsOnly"]) {
    if (cfg[flagName] !== undefined && typeof cfg[flagName] !== "boolean") {
      throw new Error(`loadConfig: '${abs}' '${flagName}' must be a boolean if present`);
    }
  }
  if (cfg.connectedMode !== undefined && cfg.connectedMode !== false) {
    throw new Error(`loadConfig: '${abs}' 'connectedMode' can only be false here (it turns the hosted receipt copy off); it is turned on with STRIX_API_KEY and STRIX_TENANT_ID`);
  }
  if (cfg.auditLog !== undefined && typeof cfg.auditLog !== "boolean" && (typeof cfg.auditLog !== "string" || cfg.auditLog === "")) {
    throw new Error(`loadConfig: '${abs}' 'auditLog' must be true, or a file path, if present`);
  }
  if (cfg.rateLimits !== undefined) {
    if (typeof cfg.rateLimits !== "object" || cfg.rateLimits === null || Array.isArray(cfg.rateLimits)) {
      throw new Error(`loadConfig: '${abs}' 'rateLimits' must be an object if present`);
    }
    for (const [key, rule] of Object.entries(cfg.rateLimits)) {
      if (!rule || !Number.isInteger(rule.windowMs) || rule.windowMs <= 0 || !Number.isInteger(rule.max) || rule.max <= 0) {
        throw new Error(`loadConfig: '${abs}' 'rateLimits["${key}"]' needs positive integer windowMs and max`);
      }
    }
  }
  if (cfg.secretScanning !== undefined && cfg.secretScanning !== false) {
    const ss = cfg.secretScanning;
    if (!ss || typeof ss !== "object" || Array.isArray(ss)) {
      throw new Error(`loadConfig: '${abs}' 'secretScanning' must be false or an object if present`);
    }
    if (ss.arguments !== undefined && !ARGUMENT_MODES.includes(ss.arguments)) {
      throw new Error(`loadConfig: '${abs}' 'secretScanning.arguments' must be one of ${ARGUMENT_MODES.join(", ")}`);
    }
    if (ss.results !== undefined && !RESULT_MODES.includes(ss.results)) {
      throw new Error(`loadConfig: '${abs}' 'secretScanning.results' must be one of ${RESULT_MODES.join(", ")}`);
    }
    if (ss.stripControlCharacters !== undefined && typeof ss.stripControlCharacters !== "boolean") {
      throw new Error(`loadConfig: '${abs}' 'secretScanning.stripControlCharacters' must be a boolean`);
    }
    for (const k of Object.keys(ss)) {
      if (k !== "arguments" && k !== "results" && k !== "stripControlCharacters") {
        throw new Error(`loadConfig: '${abs}' 'secretScanning.${k}' is not a known setting (expected arguments, results, stripControlCharacters)`);
      }
    }
  }
  if (cfg.personalData !== undefined) {
    try { compilePersonalData(cfg.personalData); } catch (err) { throw new Error(`loadConfig: '${abs}' ${err.message}`); }
  }
  if (cfg.receiptWitnessFile !== undefined && (typeof cfg.receiptWitnessFile !== "string" || !cfg.receiptWitnessFile)) {
    throw new Error(`loadConfig: '${abs}' 'receiptWitnessFile' must be a file path if present`);
  }
  if (cfg.argumentRules !== undefined) {
    try {
      compileArgumentRules(cfg.argumentRules);
    } catch (err) {
      throw new Error(`loadConfig: '${abs}' ${err.message}`);
    }
  }
  if (cfg.keyPath !== undefined && typeof cfg.keyPath !== "string") {
    throw new Error(`loadConfig: '${abs}' 'keyPath' must be a string if present`);
  }
  if (cfg.upstreamCredentials !== undefined) {
    if (
      typeof cfg.upstreamCredentials !== "object" ||
      cfg.upstreamCredentials === null ||
      Array.isArray(cfg.upstreamCredentials)
    ) {
      throw new Error(
        `loadConfig: '${abs}' 'upstreamCredentials' must be an object if present`,
      );
    }
    for (const [envKey, spec] of Object.entries(cfg.upstreamCredentials)) {
      if (!spec || typeof spec !== "object" || Array.isArray(spec)) {
        throw new Error(
          `loadConfig: '${abs}' 'upstreamCredentials["${envKey}"]' must be a spec object with a "from" field`,
        );
      }
      if (spec.from !== "keychain" && spec.from !== "env") {
        throw new Error(
          `loadConfig: '${abs}' 'upstreamCredentials["${envKey}"].from' must be "keychain" or "env"`,
        );
      }
      if (typeof spec.key !== "string" || !spec.key) {
        throw new Error(
          `loadConfig: '${abs}' 'upstreamCredentials["${envKey}"].key' must be a non-empty string`,
        );
      }
    }
  }
}

// ─── validation report (no network, no upstream) ──────────────────────────

/** Every top-level key the proxy reads (the loader refuses any other). */
export const KNOWN_CONFIG_KEYS = CONFIG_KEYS;

/** Top-level keys the proxy would silently ignore (usually a typo in a security setting). */
export function unknownConfigKeys(cfg) {
  return Object.keys(cfg ?? {}).filter((k) => !k.startsWith("_") && !KNOWN_CONFIG_KEYS.includes(k));
}

/**
 * A description of what a config would do, with every credential left out:
 * header values, environment values and upstream arguments are never printed.
 * Used by `strix-mcp-proxy --validate`. Pure; connects to nothing.
 *
 * @param {object} cfg a config that already passed loadConfig
 * @param {Array<object> | undefined} capabilities resolved capability list, if any
 */
export function describeConfig(cfg, capabilities) {
  const upstream = cfg.upstream ?? {};
  const isHttp = typeof upstream.url === "string";
  let upstreamSummary;
  if (isHttp) {
    let origin = "(unparseable)";
    try { origin = new URL(upstream.url).origin; } catch { /* validated at load; keep the placeholder */ }
    upstreamSummary = {
      transport: "http",
      origin,
      headerNames: Object.keys(upstream.headers ?? {}),
      allowPrivateNetwork: upstream.allowPrivateNetwork === true,
    };
  } else {
    upstreamSummary = { transport: "stdio", command: upstream.command, argCount: (upstream.args ?? []).length };
  }
  const approval = cfg.approval ?? {};
  const approvalMode = approval.enabled
    ? approval.autoApprove || approval.type === "auto" ? "auto-approve (every approval is granted)" : approval.type ?? "terminal"
    : "disabled (every approval-required call is denied)";
  const sc = cfg.secretScanning === false ? { arguments: "off", results: "off" } : cfg.secretScanning ?? {};
  const warnings = [];
  const policyDefault = cfg.policy?.default ?? "DENY";
  if (policyDefault === "ALLOW") warnings.push("policy.default is ALLOW: a tool no capability classifies is allowed. DENY is the safe default.");
  if (approval.enabled && (approval.autoApprove || approval.type === "auto")) warnings.push("approval is auto: every approval-required call is approved without a person. Use for demos only.");
  if (approval.enabled && (approval.type === undefined || approval.type === "terminal")) warnings.push("approval.type is terminal: it fails closed when the proxy is started by a client such as Claude Desktop (no TTY). Use \"file\" there.");
  if (approval.keepEvidence === true && approval.requireSignedResponse !== true) warnings.push("approval.keepEvidence needs approval.requireSignedResponse: true: startup refuses it without.");
  if (approval.keepEvidence === true && approval.requireSignedResponse === true) warnings.push("approval.keepEvidence stores the arguments of every approved call in signed-approvals.jsonl. Protect that file like the data it holds.");
  if (cfg.personalData && !cfg.personalData.fields?.length) warnings.push("personalData lists no fields: only emails, phone numbers, US social security numbers and card numbers can be found. Names, addresses and dates of birth need their field names listed.");
  if (cfg.toolPinning === "off") warnings.push("toolPinning is off: a tool whose definition changes after review is not caught.");
  if ((sc.arguments ?? "block") === "off") warnings.push("secretScanning.arguments is off: credentials in tool arguments are not checked.");
  if (isHttp && upstream.allowPrivateNetwork === true) warnings.push("upstream.allowPrivateNetwork admits private-range addresses: only set it for a server you run on your own network.");
  if (!capabilities || capabilities.length === 0) warnings.push("no capabilities are classified: every tool falls to policy.default.");
  const unsetEnv = Object.values(upstream.headers ?? {}).filter(
    (h) => h && typeof h === "object" && typeof h.fromEnv === "string" && !process.env[h.fromEnv],
  ).length;
  if (unsetEnv > 0) warnings.push(`${unsetEnv} upstream header value(s) are read from the environment and not set in this shell: startup refuses a missing one.`);
  if (cfg.auditLog === true && cfg.storagePath === null) warnings.push("auditLog is true but storagePath is null: startup refuses it. Give auditLog a file path, or set a storagePath.");
  if (typeof cfg.auditLog === "string" && !/^(~[\\/]|[\\/]|[A-Za-z]:[\\/])/.test(cfg.auditLog)) warnings.push("auditLog is a relative path: startup refuses it. Use an absolute path or one that starts with ~/.");
  for (const k of unknownConfigKeys(cfg)) warnings.push(`unknown config key '${k}' is ignored at runtime (typo?).`);
  return {
    serverId: cfg.serverId ?? "proxy",
    upstream: upstreamSummary,
    capabilityCount: capabilities?.length ?? 0,
    policyDefault,
    approval: approvalMode,
    storagePath: cfg.storagePath === null ? "(ephemeral: nothing is kept)" : cfg.storagePath ?? "(default ~/.strix-mcp-proxy/<serverId>)",
    toolPinning: cfg.toolPinning ?? "block",
    hideDeniedTools: cfg.hideDeniedTools === true,
    auditLog: cfg.auditLog === undefined || cfg.auditLog === false ? "off" : typeof cfg.auditLog === "string" ? "file" : "storagePath",
    secretScanning: { arguments: sc.arguments ?? "block", results: sc.results ?? "warn" },
    personalData: cfg.personalData ? cfg.personalData.mode ?? "redact" : "off",
    receiptWitness: cfg.receiptWitnessFile ? "file" : "off",
    argumentRuleTools: Object.keys(cfg.argumentRules ?? {}),
    rateLimitedTools: Object.keys(cfg.rateLimits ?? {}),
    warnings,
  };
}

/**
 * @strixgov/mcp-proxy
 *
 * Public API. Two entry points:
 *
 *   - `startProxy(opts)` — programmatic. Used by the CLI; tests use it
 *     with `transport: { kind: "test", ... }`.
 *   - `loadConfig(path)` — read a proxy config JSON. CLI uses this;
 *     consumers can use it directly to validate a config before
 *     committing it to disk.
 *
 * Mode 3 (Capability-Enforced) has not shipped and carries no date. The seam
 * is documented in src/proxy.mjs (`buildUpstreamIface`); the
 * cryptographic primitive is already shipped at
 * `@strixgov/mcp-token-validator`.
 */

export { startProxy } from "./proxy.mjs";
export { loadConfig, resolveCapabilities, describeConfig, unknownConfigKeys } from "./config.mjs";
export {
  createContentGuard,
  scanValue,
  redactText,
  redactValue,
  SECRET_PATTERNS,
  SECRET_IN_ARGUMENTS,
  ARGUMENT_RULE_VIOLATION,
  sanitizeToolDefinition,
} from "./content-guard.mjs";
export {
  createShadowDiscovery,
  SHADOW_LOG_BASENAME,
  SHADOW_MEASUREMENT_DISCLAIMER,
} from "./shadow-discovery.mjs";
export { HOOK_DENIED, HOOK_FAILED } from "./call-hooks.mjs";
export { TOOL_DEFINITION_CHANGED, TOOL_DEFINITION_UNVERIFIED } from "./tool-guard.mjs";

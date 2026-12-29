/**
 * Guard Coverage Audit — separates "the proxy is installed" from "the
 * route is covered".
 *
 * Guard governs calls that pass through the proxy. A second client
 * config that still launches the same MCP server directly is a route
 * the proxy never sees. This audit READS the client configs Guard knows
 * about and reports, per server, whether each entry is proxied or
 * direct. It never modifies a config and never executes a server.
 *
 * Honesty rules (pinned by test):
 *  - Overall status is never "complete". The best it can say is
 *    COVERAGE_ESTABLISHED_FOR_KNOWN_CONFIGS: nothing direct was found in
 *    the places Guard looked. Other clients, direct APIs, other
 *    credentials and unknown configs are outside the audit.
 *  - A config that exists but cannot be read or parsed is
 *    NOT_ESTABLISHED, never treated as covered.
 *  - A direct entry for a server that is also proxied elsewhere is
 *    COVERAGE_INCOMPLETE, and names both configs.
 *  - Claude Code keeps servers in ~/.claude.json too (local and user scope).
 *    A local server replaces the `.mcp.json` server of the same name, so a
 *    wrapped project config alone does not cover the route.
 *  - A proxied entry pinned below MIN_PROXY_VERSION is COVERAGE_INCOMPLETE:
 *    `init` updates one client config, and that proxy ignores settings Guard
 *    relies on, so another client can stay exposed.
 */
import fs from "node:fs/promises";
import path from "node:path";
import { claudeCodeProjectDirs, knownClientConfigs, sameProjectKey } from "./paths.mjs";
import { isAlreadyWrapped, pinnedProxyVersion, versionAtLeast, MIN_PROXY_VERSION } from "./init.mjs";
import { isRemote } from "./remote.mjs";

export const COVERAGE_SCHEMA = "strix-guard-coverage/v1";

const CANNOT_ESTABLISH =
  "A configuration audit cannot prove no other execution path exists (other clients, direct APIs, other credentials, Claude Code plugins, claude.ai connectors and managed settings, unexamined integrations). Stronger assurance needs credential custody and resource-side authorization.";

/** Stable identity for "the same upstream server", independent of the entry name. */
export function upstreamFingerprint(command, args = []) {
  return [command ?? "", ...args].map(String).join("\u0000").toLowerCase();
}

/** The setting that lets more than listed reads through without a person, or null. */
function runsUnasked(cfg) {
  if (cfg.approval?.autoApprove === true || cfg.approval?.type === "auto") return "approvals are automatic";
  if (cfg.policy?.default === "ALLOW") return "the default is ALLOW";
  const level = ["MEDIUM", "HIGH", "CRITICAL"].find((r) => cfg.policy?.riskOverrides?.[r] === "ALLOW");
  if (level) return `${level} risk is ALLOW`;
  // Skipped only while this Guard itself pins an older proxy; check-release refuses to publish that.
  if (cfg.policy?.riskOverrides?.LOW === "ALLOW" && cfg.classifiedReadsOnly !== true) {
    return "a write named like a read passes: classifiedReadsOnly is not on; run init";
  }
  return null;
}

/** Local- and user-scope servers in Claude Code's state file, for this project. */
function claudeStateServers(state, opts) {
  const key = sameProjectKey(opts.platform);
  const here = new Set(claudeCodeProjectDirs(opts.cwd).map(key));
  const out = Object.entries(state?.mcpServers ?? {}).map(([id, entry]) => [id, entry, { scope: "user" }]);
  for (const [dir, project] of Object.entries(state?.projects ?? {})) {
    if (!here.has(key(dir))) continue;
    for (const [id, entry] of Object.entries(project?.mcpServers ?? {})) out.push([id, entry, { scope: "local", project: dir }]);
  }
  return out;
}

/** The upstream a proxied entry points at, read from its Guard proxy config. */
async function proxiedUpstream(entry) {
  const args = entry?.args ?? [];
  const i = args.indexOf("--config");
  if (i < 0 || !args[i + 1]) return null;
  try {
    const cfg = JSON.parse(await fs.readFile(args[i + 1], "utf8"));
    if (cfg?.upstream?.url) {
      return { command: cfg.upstream.url, args: [], signedApprovals: cfg.approval?.requireSignedResponse === true, unasked: runsUnasked(cfg) };
    }
    if (cfg?.upstream?.command) {
      return {
        command: cfg.upstream.command,
        args: cfg.upstream.args ?? [],
        signedApprovals: cfg.approval?.requireSignedResponse === true,
        unasked: runsUnasked(cfg),
      };
    }
  } catch {
    /* proxy config unreadable: upstream unknown, reported as such */
  }
  return null;
}

/**
 * @param {{cwd?:string, homeDir?:string, platform?:string, env?:object, configs?:{path:string,kind:string}[]}} opts
 */
export async function auditCoverage(opts = {}) {
  const known = knownClientConfigs(opts);
  const knownPaths = new Set(known.map((c) => path.resolve(c.path)));
  const configs = [];
  const seen = new Set();
  const add = (c) => {
    const k = path.resolve(c.path);
    if (!seen.has(k)) { seen.add(k); configs.push(c); }
  };
  // The config Guard just wrapped is always audited, wherever it lives.
  for (const p of opts.wrapped ?? []) add({ path: p, kind: "wrapped" });
  // Siblings the operator names are audited too.
  for (const p of opts.extraConfigs ?? []) add({ path: p, kind: "named" });
  for (const c of opts.configs ?? known) add(c);
  // Guard cannot discover siblings outside the known locations. If it
  // wrapped a config out there and was not told about any sibling, say so.
  const wrappedOutside = (opts.wrapped ?? []).some((p) => !knownPaths.has(path.resolve(p)));
  const scopeLimited = wrappedOutside && (opts.extraConfigs ?? []).length === 0;
  const entries = [];
  const notEstablished = [];
  const checked = [];

  for (const c of configs) {
    let raw;
    try {
      raw = await fs.readFile(c.path, "utf8");
    } catch (err) {
      if (err?.code === "ENOENT") {
        checked.push({ ...c, status: "ABSENT" });
        continue;
      }
      checked.push({ ...c, status: "NOT_ESTABLISHED", reason: `unreadable: ${err?.code ?? "error"}` });
      notEstablished.push({ path: c.path, kind: c.kind, reason: `unreadable: ${err?.code ?? "error"}` });
      continue;
    }
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      checked.push({ ...c, status: "NOT_ESTABLISHED", reason: "not valid JSON" });
      notEstablished.push({ path: c.path, kind: c.kind, reason: "not valid JSON" });
      continue;
    }
    const servers =
      c.kind === "claude-code-state"
        ? claudeStateServers(parsed, opts)
        : parsed?.mcpServers && typeof parsed.mcpServers === "object"
          ? Object.entries(parsed.mcpServers).map(([id, entry]) => [id, entry, {}])
          : null;
    if (!servers || (c.kind === "claude-code-state" && servers.length === 0)) {
      checked.push({ ...c, status: "NO_SERVERS" });
      continue;
    }
    checked.push({ ...c, status: "READ", servers: servers.length });
    for (const [serverId, entry, where] of servers) {
      if (isRemote(entry)) {
        entries.push({ configPath: c.path, kind: c.kind, ...where, serverId, route: "DIRECT", fingerprint: upstreamFingerprint(entry.url) });
        continue;
      }
      if (!entry || typeof entry.command !== "string") {
        entries.push({ configPath: c.path, kind: c.kind, ...where, serverId, route: "UNKNOWN", reason: "no command (unsupported entry)" });
        continue;
      }
      if (isAlreadyWrapped(entry)) {
        const up = await proxiedUpstream(entry);
        if (!up) {
          // Naming the proxy is not covering the route: with no readable
          // proxy config that points at an upstream, the route is not established.
          entries.push({
            configPath: c.path, kind: c.kind, ...where, serverId, route: "UNKNOWN",
            reason: "it launches the proxy but its proxy config could not be read or names no upstream",
          });
          continue;
        }
        entries.push({
          configPath: c.path, kind: c.kind, ...where, serverId, route: "PROXIED",
          fingerprint: upstreamFingerprint(up.command, up.args),
          ...(up.unasked ? { unasked: up.unasked } : {}),
          approvals: up.signedApprovals ? "SIGNED" : "UNAUTHENTICATED_FILE",
          proxyVersion: pinnedProxyVersion(entry),
        });
      } else {
        entries.push({
          configPath: c.path, kind: c.kind, ...where, serverId, route: "DIRECT",
          fingerprint: upstreamFingerprint(entry.command, entry.args),
        });
      }
    }
  }

  const proxied = entries.filter((e) => e.route === "PROXIED");
  const direct = entries.filter((e) => e.route === "DIRECT");
  const findings = [];
  for (const d of direct) {
    const sameServer = proxied.filter(
      (p) => (p.fingerprint && p.fingerprint === d.fingerprint) || p.serverId === d.serverId,
    );
    findings.push({
      code: "DIRECT_ROUTE_PRESENT",
      serverId: d.serverId,
      configPath: d.configPath,
      alsoProxiedIn: sameServer.map((p) => p.configPath),
      message: sameServer.length
        ? `Server "${d.serverId}" is reached directly from ${d.configPath} although it is proxied in ${sameServer[0].configPath}. Calls through this entry bypass Guard.`
        : `Server "${d.serverId}" in ${d.configPath} is reached directly. Calls through this entry are not governed by Guard.`,
      ...(d.scope ? { scope: d.scope } : {}),
    });
  }
  // Say which Claude Code scope it is and how to remove it: `init` wraps .mcp.json, not this file.
  for (const f of findings.filter((x) => x.scope)) {
    f.message +=
      f.scope === "local"
        ? ` It is a local-scope server, which Claude Code uses instead of the project's server of the same name.`
        : " It is a user-scope server, which Claude Code loads in every project.";
    f.message += ` To remove it: claude mcp remove "${f.serverId}" -s ${f.scope}. If you still need it, put it in .mcp.json and run init.`;
  }
  for (const e of proxied.filter((x) => x.proxyVersion && !versionAtLeast(x.proxyVersion, MIN_PROXY_VERSION))) {
    findings.push({
      code: "PROXY_OUTDATED",
      serverId: e.serverId,
      configPath: e.configPath,
      message: `Server "${e.serverId}" in ${e.configPath} still launches proxy ${e.proxyVersion}, which can run some writes without asking. Run: strix-guard init --config "${e.configPath}", then restart that client.`,
    });
  }
  for (const e of entries.filter((x) => x.route === "UNKNOWN")) {
    findings.push({ code: "ROUTE_NOT_ESTABLISHED", serverId: e.serverId, configPath: e.configPath, message: `Server "${e.serverId}" in ${e.configPath}: ${e.reason}.` });
  }
  for (const e of proxied.filter((x) => x.unasked)) {
    findings.push({ code: "RUNS_WITHOUT_APPROVAL", serverId: e.serverId, configPath: e.configPath, message: `Server "${e.serverId}" in ${e.configPath} goes through the proxy, but its proxy config lets calls run without asking (${e.unasked}).` });
  }
  for (const n of notEstablished) {
    findings.push({ code: "CONFIG_NOT_ESTABLISHED", configPath: n.path, message: `${n.path} could not be audited (${n.reason}); not treated as covered.` });
  }

  const nothingRead = !checked.some((c) => c.status === "READ");
  if (nothingRead && !scopeLimited) {
    findings.push({
      code: "SIBLINGS_NOT_EXAMINED",
      message: "No client config could be read, so nothing was audited. Pass --audit-config <path> for each config to check.",
    });
  }
  if (scopeLimited) {
    findings.push({
      code: "SIBLINGS_NOT_EXAMINED",
      message: "The wrapped config is outside Guard's known client-config locations, and no other config was named. Sibling configs elsewhere were NOT examined. Name them with --audit-config <path>.",
    });
  }
  const status = findings.some((f) => f.code !== "SIBLINGS_NOT_EXAMINED")
    ? "COVERAGE_INCOMPLETE"
    : scopeLimited || nothingRead
      ? "COVERAGE_SCOPE_LIMITED"
      : "COVERAGE_ESTABLISHED_FOR_KNOWN_CONFIGS";
  return {
    schema: COVERAGE_SCHEMA,
    status,
    auditedAt: new Date().toISOString(),
    configsChecked: checked,
    entries,
    findings,
    limits: CANNOT_ESTABLISH,
  };
}

/** Human-readable lines for a report (warnings first). */
export function formatCoverage(report) {
  const lines = [];
  if (report.status === "COVERAGE_INCOMPLETE") {
    lines.push("[strix-guard] WARNING: coverage incomplete — some routes are not governed by Guard, or use an old proxy:");
    for (const f of report.findings) lines.push(`  - ${f.message}`);
    lines.push("  Guard did NOT modify these configs. To govern or update a route, re-run: strix-guard init --config <path>");
  } else if (report.status === "COVERAGE_SCOPE_LIMITED") {
    lines.push("[strix-guard] NOTE: coverage NOT established beyond the config just wrapped:");
    for (const f of report.findings) lines.push(`  - ${f.message}`);
  } else {
    lines.push("[strix-guard] No direct routes or known-outdated proxies found in the configs audited.");
    lines.push("  This is not proof of complete protection.");
  }
  lines.push(`  Limits: ${report.limits}`);
  return lines;
}

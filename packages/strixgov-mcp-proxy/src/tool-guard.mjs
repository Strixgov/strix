/**
 * Tool-definition pinning ("rug-pull" protection) and discovery filtering.
 *
 * Pinning: the first time the proxy sees a tool, it records a SHA-256 over
 * the tool's name, description, input schema and annotations. If a later
 * `tools/list` from the upstream returns a different definition for the
 * same name, the tool is "drifted". In `block` mode (the default) a drifted
 * tool is hidden from the client's `tools/list` and every call to it is
 * refused with a signed DENY receipt (reason TOOL_DEFINITION_CHANGED) before
 * the upstream is contacted. In `warn` mode the drift is reported in the
 * audit stream and the call proceeds. `off` disables pinning.
 *
 * Why: an MCP server can serve a harmless description when a person reviews
 * it and a different one later. The description is model input, so a changed
 * description is a changed instruction even if the tool's code is the same.
 * OWASP's MCP guidance recommends this control; none of the ten gateways we
 * surveyed on 2026-11-29 documents it.
 *
 * Accepting a change is a deliberate operator act: start the proxy with
 * `repinTools: true` (CLI `--repin-tools`), or edit/delete the pin file.
 * The pin file (`<storagePath>/tool-pins.json`) is an unsigned local record,
 * not proof; with no storagePath the pins live only for the process.
 *
 * Discovery filtering: tools whose calls policy would always DENY are left
 * out of `tools/list` when `hideDeniedTools: true` (opt-in; the default keeps
 * the existing contract that the list is passed through unreshaped). The policy engine
 * decides on capability and risk only, never on arguments, so "always
 * denied" is an exact answer, not a guess. Hiding is not the control — the
 * call is still refused if a client calls the tool by name.
 */

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { canonicalJSON } from "@strixgov/tool-gateway";
import { classifyMcpTool } from "@strixgov/mcp-adapter";

export const TOOL_PINS_BASENAME = "tool-pins.json";
export const TOOL_DEFINITION_CHANGED = "TOOL_DEFINITION_CHANGED";
/** Block mode refuses a call when the current definition could not be read to check it. */
export const TOOL_DEFINITION_UNVERIFIED = "TOOL_DEFINITION_UNVERIFIED";
export const PIN_MODES = Object.freeze(["block", "warn", "off"]);

const MAX_TOOL_PAGES = 50;

/** Every tool the upstream lists, following nextCursor; a tool on page 2 is a tool. */
export async function listAllTools(client) {
  const tools = [];
  let cursor;
  for (let page = 0; page < MAX_TOOL_PAGES; page++) {
    const out = await client.listTools(cursor ? { cursor } : undefined);
    tools.push(...(out.tools ?? []));
    cursor = out.nextCursor;
    if (!cursor) return { tools };
  }
  throw new Error(`upstream tools/list did not end within ${MAX_TOOL_PAGES} pages`);
}

/** SHA-256 over the parts of a tool definition a model reads. */
export function toolDefinitionHash(tool) {
  const material = {
    name: tool?.name ?? null,
    description: tool?.description ?? null,
    inputSchema: tool?.inputSchema ?? null,
    annotations: tool?.annotations ?? null,
    // Also model-visible: a title, output schema or icon set can carry an
    // injected instruction as well as a description can.
    title: tool?.title ?? null,
    outputSchema: tool?.outputSchema ?? null,
    icons: tool?.icons ?? null,
    execution: tool?.execution ?? null,
  };
  return crypto.createHash("sha256").update(canonicalJSON(stripUndefined(material))).digest("hex");
}

function stripUndefined(value) {
  if (Array.isArray(value)) return value.map(stripUndefined);
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) if (v !== undefined) out[k] = stripUndefined(v);
    return out;
  }
  return value;
}

/**
 * Fingerprint of the upstream a pin file belongs to: the command and its
 * arguments, or the URL. A pin file recorded for one upstream must not be
 * silently reused for another (a changed launch command can mean a
 * different server under the same serverId).
 */
export function upstreamIdentity(upstream) {
  if (!upstream) return null;
  const material = typeof upstream.url === "string"
    ? { url: upstream.url }
    : typeof upstream.command === "string"
      ? { command: upstream.command, args: Array.isArray(upstream.args) ? upstream.args : [] }
      : null;
  if (!material) return null;
  return crypto.createHash("sha256").update(canonicalJSON(material)).digest("hex");
}

/**
 * @param {{ mode?: "block"|"warn"|"off", storagePath?: string|null, repin?: boolean,
 *           upstreamIdentity?: string|null, onAudit?: (e: object) => void }} opts
 */
export function createToolPinStore(opts = {}) {
  const mode = opts.mode ?? "block";
  if (!PIN_MODES.includes(mode)) {
    throw new Error(`toolPinning must be one of ${PIN_MODES.join(", ")}; got '${mode}'`);
  }
  const audit = (event) => {
    try { opts.onAudit?.(event); } catch { /* audit handlers cannot break pinning */ }
  };
  const filePath = opts.storagePath ? path.join(opts.storagePath, TOOL_PINS_BASENAME) : null;
  /** @type {Map<string, string>} */
  const pins = new Map();
  /** @type {Map<string, { pinned: string, seen: string }>} */
  const drifted = new Map();

  if (filePath && !opts.repin && mode !== "off") {
    let raw = null;
    try { raw = fs.readFileSync(filePath, "utf-8"); } catch { /* first run */ }
    if (raw !== null) {
      let parsed;
      try { parsed = JSON.parse(raw); } catch {
        throw new Error(`tool pin file ${filePath} is not valid JSON; fix or delete it (or start with repinTools)`);
      }
      const recorded = typeof parsed?.upstream === "string" ? parsed.upstream : null;
      if (recorded && opts.upstreamIdentity && recorded !== opts.upstreamIdentity) {
        throw new Error(
          `tool pin file ${filePath} was recorded for a different upstream (its command, arguments or URL changed). ` +
            "Review the new upstream, then start once with repinTools (--repin-tools) to accept it.",
        );
      }
      for (const [name, hash] of Object.entries(parsed?.pins ?? {})) {
        if (typeof hash === "string" && /^[0-9a-f]{64}$/.test(hash)) pins.set(name, hash);
      }
    }
  }
  if (opts.repin) audit({ kind: "tools.repinned", detail: { mode } });
  // A pin file written before upstream binding existed (0.2.5) is adopted for
  // the current upstream and rewritten with its fingerprint on first observe.
  let needsWrite = Boolean(filePath && opts.upstreamIdentity);

  function persist() {
    if (!filePath) return;
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const tmp = `${filePath}.${process.pid}.tmp`;
    fs.writeFileSync(
      tmp,
      JSON.stringify(
        {
          note: "Unsigned local record of tool-definition hashes pinned by @strixgov/mcp-proxy. Not proof.",
          ...(opts.upstreamIdentity ? { upstream: opts.upstreamIdentity } : {}),
          pins: Object.fromEntries([...pins.entries()].sort(([a], [b]) => a.localeCompare(b))),
        },
        null,
        2,
      ) + "\n",
    );
    fs.renameSync(tmp, filePath);
  }

  return {
    mode,
    filePath,
    /** Record a tools/list. Returns the names that are drifted after this observation. */
    observe(tools) {
      if (mode === "off") return new Set();
      let added = false;
      for (const tool of tools ?? []) {
        if (!tool || typeof tool.name !== "string") continue;
        const hash = toolDefinitionHash(tool);
        const pinned = pins.get(tool.name);
        if (pinned === undefined) {
          pins.set(tool.name, hash);
          added = true;
          continue;
        }
        if (pinned === hash) {
          if (drifted.delete(tool.name)) {
            audit({ kind: "tools.definition_restored", detail: { tool: tool.name } });
          }
          continue;
        }
        const previous = drifted.get(tool.name);
        if (!previous || previous.seen !== hash) {
          drifted.set(tool.name, { pinned, seen: hash });
          audit({
            kind: "tools.definition_changed",
            detail: { tool: tool.name, pinnedHash: pinned, seenHash: hash, mode },
          });
        }
      }
      if (added || needsWrite) {
        needsWrite = false;
        try { persist(); } catch (err) {
          audit({ kind: "tools.pin_persist_failed", detail: { message: err?.message } });
        }
      }
      return new Set(drifted.keys());
    },
    /** True when calls to this tool must be refused. */
    isBlocked(name) {
      return mode === "block" && drifted.has(name);
    },
    isDrifted(name) {
      return drifted.has(name);
    },
    driftDetail(name) {
      return drifted.get(name) ?? null;
    },
  };
}

/**
 * Resolve the capability for a tool: pack id, then bare name, then the name
 * heuristic. Real calls, previews and denial receipts all use this one
 * function (it is passed to @strixgov/mcp-adapter as `classify`).
 *
 * `classifiedReadsOnly`: LOW is kept only for a tool the capability list names
 * with mode READ. A guess from the name (`search_and_replace` starts with
 * "search") and a LOW tool that writes both become MEDIUM. So does a listed
 * read whose server declares `readOnlyHint: false`: the list goes by name, and
 * another server can use the same name for something else.
 */
export function createCapabilityResolver(capabilities, serverId, { classifiedReadsOnly = false } = {}) {
  const byFullId = new Map();
  const byName = new Map();
  for (const cap of Array.isArray(capabilities) ? capabilities : []) {
    byFullId.set(cap.id, cap);
    const bare = cap.id.replace(/^mcp\.[^.]+\./, "");
    byName.set(bare, cap);
    if (typeof cap.name === "string" && cap.name !== bare) byName.set(cap.name, cap);
  }
  const RANK = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };
  return (tool) => {
    const listed = byFullId.get(`mcp.${serverId}.${tool.name}`) ?? byName.get(tool.name);
    let cap = listed ?? classifyMcpTool({ ...tool, serverId });
    if (classifiedReadsOnly && cap.risk === "LOW" && !(listed && cap.mode === "READ" && tool.annotations?.readOnlyHint !== false)) {
      cap = { ...cap, risk: "MEDIUM", mode: listed ? cap.mode : "EXECUTE" };
    }
    // A tool that says it is destructive is never classified below HIGH.
    // Escalate only: an annotation is the upstream's own claim, so it can
    // make the policy stricter but never relax a classification. The
    // annotations are part of the pinned definition, so they cannot change
    // after first sight without a refusal.
    if (tool.annotations?.destructiveHint === true && (RANK[cap.risk] ?? 0) < RANK.HIGH) {
      return { ...cap, risk: "HIGH", mode: cap.mode === "READ" ? "WRITE" : cap.mode };
    }
    return cap;
  };
}

/**
 * Path resolution for Strix Guard — the guard home directory and the
 * MCP client-config auto-detection order.
 *
 * Guard home (override with STRIX_GUARD_HOME, used by tests):
 *   ~/.strix-guard/
 *     servers/<id>.json   per-server @strixgov/mcp-proxy config
 *     approvals/          request/response files (the decision channel)
 *     receipts/<id>/      signed receipts per wrapped server
 *     state.json          local-only activation state (never sent anywhere)
 *
 * Client-config detection order (first existing wins; --config overrides):
 *   1. ./.mcp.json                         Claude Code project config
 *   2. Claude Desktop per-OS config
 *   3. ~/.cursor/mcp.json                  Cursor
 */
import os from "node:os";
import path from "node:path";
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";

export function guardHome(env = process.env) {
  return env.STRIX_GUARD_HOME && env.STRIX_GUARD_HOME.length > 0
    ? env.STRIX_GUARD_HOME
    : path.join(os.homedir(), ".strix-guard");
}

export function guardPaths(home = guardHome()) {
  return {
    home,
    serversDir: path.join(home, "servers"),
    approvalsDir: path.join(home, "approvals"),
    receiptsDir: path.join(home, "receipts"),
    backupsDir: path.join(home, "backups"),
    statePath: path.join(home, "state.json"),
    coveragePath: path.join(home, "coverage.json"),
  };
}

export function claudeDesktopConfigPath(platform = process.platform, env = process.env, homeDir = os.homedir()) {
  if (platform === "darwin") {
    return path.join(homeDir, "Library", "Application Support", "Claude", "claude_desktop_config.json");
  }
  if (platform === "win32") {
    const appData = env.APPDATA ?? path.join(homeDir, "AppData", "Roaming");
    return path.join(appData, "Claude", "claude_desktop_config.json");
  }
  return path.join(homeDir, ".config", "Claude", "claude_desktop_config.json");
}

/**
 * Claude Code's own state file. It holds the servers added with
 * `claude mcp add` in local scope (per project) and user scope (every
 * project). A local server replaces a `.mcp.json` server of the same name.
 */
export function claudeCodeStatePath(env = process.env, homeDir = os.homedir()) {
  return path.join(env.CLAUDE_CONFIG_DIR || homeDir, ".claude.json");
}

const real = (p) => {
  try {
    return realpathSync(p);
  } catch {
    return path.resolve(p);
  }
};

/**
 * The folders Claude Code may file this project under: the folder itself, any
 * folder above it, and for a git worktree the main checkout it belongs to.
 */
export function claudeCodeProjectDirs(cwd = process.cwd()) {
  const dirs = new Set();
  const climb = (start) => {
    for (let d = start; ; d = path.dirname(d)) {
      dirs.add(d);
      const git = path.join(d, ".git");
      try {
        if (statSync(git).isFile()) {
          const link = readFileSync(git, "utf8").match(/^gitdir:\s*(.+?)\s*$/m)?.[1];
          const main = link && path.resolve(d, link).match(/^(.*)[\\/]\.git[\\/]worktrees[\\/][^\\/]+$/)?.[1];
          if (main) dirs.add(real(main));
        }
      } catch {
        /* no .git here */
      }
      if (path.dirname(d) === d) break;
    }
  };
  climb(path.resolve(cwd));
  climb(real(cwd));
  return [...dirs];
}

/** Compare project folders the way Claude Code writes them (forward slashes; no case on Windows). */
export function sameProjectKey(platform = process.platform) {
  return (p) => {
    const k = String(p).replace(/\\/g, "/").replace(/(.)\/+$/, "$1");
    return platform === "win32" ? k.toLowerCase() : k;
  };
}

/**
 * Every client config location Guard KNOWS about, in detection order.
 * This is a list of known places, not a claim that no other client or
 * config exists on the machine.
 */
export function knownClientConfigs({ cwd = process.cwd(), homeDir = os.homedir(), platform = process.platform, env = process.env } = {}) {
  return [
    { path: path.join(cwd, ".mcp.json"), kind: "claude-code" },
    { path: claudeCodeStatePath(env, homeDir), kind: "claude-code-state" },
    { path: claudeDesktopConfigPath(platform, env, homeDir), kind: "claude-desktop" },
    { path: path.join(homeDir, ".cursor", "mcp.json"), kind: "cursor" },
    { path: path.join(cwd, ".cursor", "mcp.json"), kind: "cursor-project" },
  ];
}

/**
 * Detect the MCP client config to wrap. Returns { path, kind } or null.
 * `explicit` (from --config) short-circuits detection but must exist.
 */
export function detectClientConfig({ explicit, cwd = process.cwd() } = {}) {
  if (explicit) {
    return existsSync(explicit) ? { path: explicit, kind: "explicit" } : null;
  }
  const candidates = [
    { path: path.join(cwd, ".mcp.json"), kind: "claude-code" },
    { path: claudeDesktopConfigPath(), kind: "claude-desktop" },
    { path: path.join(os.homedir(), ".cursor", "mcp.json"), kind: "cursor" },
  ];
  for (const c of candidates) {
    if (existsSync(c.path)) return c;
  }
  return null;
}

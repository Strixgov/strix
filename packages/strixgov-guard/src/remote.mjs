/**
 * Remote (streamable HTTP) servers: opt-in with `init --remote`.
 *
 * The proxy connects to the server itself and does not run a browser sign-in,
 * so wrapping a server that needs one would break it. Header values stay on the
 * client's entry, as env variables: the client expands `${VAR}`, and Guard's
 * proxy config never holds the token.
 */
const REF = /\$\{/;
const HEADER_ENV = "STRIX_GUARD_HEADER_";
const HTTP_TYPES = new Set([undefined, "http", "streamable-http", "streamableHttp"]);
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

export const isRemote = (entry) => typeof entry?.url === "string" && entry.url.length > 0 && typeof entry.command !== "string";

/** Why this remote entry cannot be wrapped, or null. */
export function cannotWrapRemote(entry, remote) {
  if (!remote) return "NOT GOVERNED: remote server. To put it behind Guard: init --remote (not for servers you sign in to through a browser)";
  if (!HTTP_TYPES.has(entry.type)) return `NOT GOVERNED: remote transport "${entry.type}" is not supported (streamable HTTP only)`;
  if (REF.test(entry.url)) return "NOT GOVERNED: its URL uses ${...}, which only the client can expand";
  let u;
  try { u = new URL(entry.url); } catch { return "NOT GOVERNED: its URL is not valid"; }
  if (u.username || u.password) return "NOT GOVERNED: its URL carries a username or password; use a header instead";
  if (u.protocol !== "https:" && !(u.protocol === "http:" && LOOPBACK.has(u.hostname))) return "NOT GOVERNED: its URL is not https";
  if (Object.values(entry.headers ?? {}).some((v) => typeof v !== "string")) return "NOT GOVERNED: a header value is not text";
  return null;
}

/** The proxy-config `upstream` block, and the env that stays on the client entry. */
export function splitRemote(entry) {
  const headers = {};
  const env = { ...(entry.env ?? {}) };
  Object.entries(entry.headers ?? {}).forEach(([name, value], i) => {
    const prefix = value.match(/^(?:Bearer|Basic|Token)\s+(?=\S)/i)?.[0];
    const fromEnv = `${HEADER_ENV}${i + 1}`;
    headers[name] = { fromEnv, ...(prefix ? { prefix } : {}) };
    env[fromEnv] = prefix ? value.slice(prefix.length) : value;
  });
  return {
    upstream: { url: entry.url, ...(Object.keys(headers).length ? { headers } : {}) },
    env: Object.keys(env).length ? env : undefined,
  };
}

/** The original entry, from the wrapped entry and its proxy config: { restored } or { reason }. */
export function restoreRemote(entry, proxyConfig) {
  const { command: _c, args: _a, env: held, ...rest } = entry;
  const env = { ...(held ?? {}) };
  const headers = {};
  for (const [name, spec] of Object.entries(proxyConfig.upstream.headers ?? {})) {
    if (typeof spec === "string") { headers[name] = spec; continue; }
    const v = env[spec?.fromEnv];
    if (typeof v !== "string") return { reason: `the value of its "${name}" header is no longer in the client config` };
    headers[name] = (spec.prefix ?? "") + v;
    if (spec.fromEnv.startsWith(HEADER_ENV)) delete env[spec.fromEnv];
  }
  const type = proxyConfig._strixGuard?.type;
  return { restored: {
    ...(type ? { type } : {}), url: proxyConfig.upstream.url,
    ...(Object.keys(headers).length ? { headers } : {}),
    ...(Object.keys(env).length ? { env } : {}), ...rest,
  } };
}

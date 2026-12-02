/**
 * HTTP upstream transport for the Strix MCP proxy (Side U of
 * docs/strategy/specs/mcp-proxy-http-transport-scope-v1.md).
 *
 *   MCP Client ──stdio──▶ [Strix Proxy] ──Streamable HTTP──▶ hosted MCP server
 *
 * The proxy still speaks stdio to its client. Only the leg to the upstream
 * changes. Everything above the transport (policy, approval gate, signed
 * receipts and outcomes) is untouched, so a call to an HTTP upstream is
 * governed exactly like a call to a stdio upstream.
 *
 * What this module adds is the set of refusals an outbound HTTP leg needs
 * that a child process never did:
 *
 *   - The URL must be https. Plain http is accepted only for a loopback
 *     host (tests and local servers), never for a remote one.
 *   - A URL carrying a username or password is refused: the credential
 *     would ride every request line and every error message.
 *   - Every request is checked against an origin allow-list (default: the
 *     upstream URL's own origin). The MCP SDK can be told by a server to
 *     use another endpoint; this is where that stops.
 *   - Redirects are refused, all of them. `fetch` is called with
 *     `redirect: "manual"` and any 3xx is an error. A redirect is how a
 *     request with an Authorization header ends up somewhere it was never
 *     meant to go.
 *   - The host name is resolved before every request, and the request is
 *     refused if any address is private, link-local, loopback (unless the
 *     URL itself names a loopback host), or a cloud metadata address.
 *     `allowPrivateNetwork: true` admits RFC 1918 / ULA ranges for an
 *     upstream inside your own network; metadata and link-local addresses
 *     are refused even then.
 *   - Header values that carry credentials come from environment variables
 *     named in the config, never from the config file itself. Literal
 *     values for credential-shaped header names are refused at startup.
 *   - Resolved secret values are scrubbed from every error message that
 *     leaves this module.
 *   - A POST response body larger than `maxResponseBytes` (default 8 MiB)
 *     is cut off and reported as UPSTREAM_RESPONSE_TOO_LARGE. The upstream
 *     has already acted by then; only the result is discarded.
 *   - A POST that does not answer within `timeoutMs` is aborted and
 *     reported as UPSTREAM_OUTCOME_UNKNOWN: the request was sent, so the
 *     server may have acted. Nothing here retries a call.
 *
 * DNS rebinding: when no fetch is injected, the connection is made by
 * src/pinned-fetch.mjs, whose lookup runs the same address check on the
 * addresses the socket will actually use, so an answer that changes
 * between the pre-check and the connect is refused at the connect. An
 * injected `fetchImpl` (programmatic/test seam) bypasses that and gets the
 * pre-check only.
 */

import dns from "node:dns/promises";
import net from "node:net";
import fs from "node:fs";
import { createPinnedFetch } from "./pinned-fetch.mjs";

/** errorCode / audit code for a request sent but not answered in time. */
export const UPSTREAM_OUTCOME_UNKNOWN = "UPSTREAM_OUTCOME_UNKNOWN";

const DEFAULT_TIMEOUT_MS = 60_000;
const DEFAULT_MAX_RESPONSE_BYTES = 8 * 1024 * 1024;

/** errorCode / audit code for a response body larger than maxResponseBytes. */
export const UPSTREAM_RESPONSE_TOO_LARGE = "UPSTREAM_RESPONSE_TOO_LARGE";

/** Header names whose values must never be written literally in a config. */
const SENSITIVE_HEADER = /^(authorization|proxy-authorization|cookie)$|token|secret|key|password|credential|auth/i;

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

export class UpstreamHttpError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "UpstreamHttpError";
    this.code = code;
  }
}

/**
 * Validate an `upstream.url` config block and return its normalized form.
 * Throws UpstreamHttpError on any refusal. Pure: no network, no env reads.
 *
 * @param {object} upstream
 */
export function validateHttpUpstream(upstream) {
  if (!upstream || typeof upstream.url !== "string" || !upstream.url) {
    throw new UpstreamHttpError("INVALID_URL", "upstream.url must be a non-empty string");
  }
  let url;
  try {
    url = new URL(upstream.url);
  } catch {
    throw new UpstreamHttpError("INVALID_URL", "upstream.url is not a valid URL");
  }
  if (url.username || url.password) {
    throw new UpstreamHttpError(
      "CREDENTIAL_IN_URL",
      "upstream.url must not carry a username or password; put the credential in a header sourced from an environment variable",
    );
  }
  const loopback = isLoopbackHost(url.hostname);
  if (url.protocol === "http:") {
    if (!loopback) {
      throw new UpstreamHttpError(
        "INSECURE_URL",
        "upstream.url must be https (plain http is accepted only for a loopback host)",
      );
    }
  } else if (url.protocol !== "https:") {
    throw new UpstreamHttpError("INSECURE_URL", `upstream.url protocol '${url.protocol}' is not supported`);
  }

  const allowedOrigins = new Set([url.origin]);
  if (upstream.allowedOrigins !== undefined) {
    if (!Array.isArray(upstream.allowedOrigins)) {
      throw new UpstreamHttpError("INVALID_CONFIG", "upstream.allowedOrigins must be an array of origins");
    }
    for (const o of upstream.allowedOrigins) {
      let parsed;
      try {
        parsed = new URL(o);
      } catch {
        throw new UpstreamHttpError("INVALID_CONFIG", `upstream.allowedOrigins entry is not a URL`);
      }
      if (parsed.origin !== o.replace(/\/$/, "")) {
        throw new UpstreamHttpError(
          "INVALID_CONFIG",
          "upstream.allowedOrigins entries must be bare origins (scheme://host[:port]), with no path",
        );
      }
      if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopbackHost(parsed.hostname))) {
        throw new UpstreamHttpError("INSECURE_URL", "upstream.allowedOrigins entries must be https");
      }
      allowedOrigins.add(parsed.origin);
    }
  }

  const headers = upstream.headers ?? {};
  if (typeof headers !== "object" || Array.isArray(headers) || headers === null) {
    throw new UpstreamHttpError("INVALID_CONFIG", "upstream.headers must be an object");
  }
  for (const [name, spec] of Object.entries(headers)) {
    if (typeof spec === "string") {
      if (SENSITIVE_HEADER.test(name)) {
        throw new UpstreamHttpError(
          "LITERAL_CREDENTIAL",
          `upstream.headers["${name}"] looks like a credential; give it as { "fromEnv": "VAR_NAME" } instead of a literal value`,
        );
      }
      continue;
    }
    if (!spec || typeof spec !== "object" || typeof spec.fromEnv !== "string" || !spec.fromEnv) {
      throw new UpstreamHttpError(
        "INVALID_CONFIG",
        `upstream.headers["${name}"] must be a string or { "fromEnv": "VAR_NAME", "prefix"?: string }`,
      );
    }
    if (spec.prefix !== undefined && typeof spec.prefix !== "string") {
      throw new UpstreamHttpError("INVALID_CONFIG", `upstream.headers["${name}"].prefix must be a string`);
    }
  }

  const timeoutMs = upstream.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
    throw new UpstreamHttpError("INVALID_CONFIG", "upstream.timeoutMs must be a positive integer");
  }
  const maxResponseBytes = upstream.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  if (!Number.isInteger(maxResponseBytes) || maxResponseBytes <= 0) {
    throw new UpstreamHttpError("INVALID_CONFIG", "upstream.maxResponseBytes must be a positive integer");
  }
  if (upstream.caFile !== undefined && (typeof upstream.caFile !== "string" || !upstream.caFile)) {
    throw new UpstreamHttpError("INVALID_CONFIG", "upstream.caFile must be a path to a PEM file");
  }
  if (upstream.caFile !== undefined && url.protocol !== "https:") {
    throw new UpstreamHttpError("INVALID_CONFIG", "upstream.caFile applies only to an https upstream");
  }
  if (upstream.allowPrivateNetwork !== undefined && typeof upstream.allowPrivateNetwork !== "boolean") {
    throw new UpstreamHttpError("INVALID_CONFIG", "upstream.allowPrivateNetwork must be a boolean");
  }

  return {
    url,
    loopback,
    allowedOrigins,
    headers,
    timeoutMs,
    maxResponseBytes,
    allowPrivateNetwork: upstream.allowPrivateNetwork === true,
    caFile: upstream.caFile ?? null,
  };
}

/**
 * Resolve header values from the environment. Missing variables are a
 * startup error, not a silent empty header.
 *
 * @returns {{ headers: Record<string,string>, secrets: string[] }}
 */
export function resolveHeaders(headerSpec, env = process.env) {
  const headers = {};
  const secrets = [];
  for (const [name, spec] of Object.entries(headerSpec)) {
    if (typeof spec === "string") {
      headers[name] = spec;
      continue;
    }
    const value = env[spec.fromEnv];
    if (typeof value !== "string" || value === "") {
      throw new UpstreamHttpError(
        "MISSING_CREDENTIAL",
        `upstream.headers["${name}"] reads environment variable ${spec.fromEnv}, which is not set`,
      );
    }
    headers[name] = (spec.prefix ?? "") + value;
    secrets.push(value);
  }
  return { headers, secrets };
}

/** Replace every occurrence of a known secret in `text`. */
export function redact(text, secrets) {
  let out = String(text ?? "");
  for (const s of secrets) {
    if (s && s.length >= 4) out = out.split(s).join("[REDACTED]");
  }
  return out;
}

/**
 * Classify one IP address. Returns null when it is an ordinary public
 * address, otherwise the reason it is refused.
 *
 * @param {string} address
 * @returns {null | "loopback" | "private" | "link-local" | "metadata" | "unspecified" | "reserved"}
 */
export function classifyAddress(address) {
  let a = String(address).toLowerCase();
  if (a.startsWith("[") && a.endsWith("]")) a = a.slice(1, -1);
  const zone = a.indexOf("%");
  if (zone >= 0) a = a.slice(0, zone);

  if (net.isIPv4(a)) return classifyIPv4(a);
  if (net.isIPv6(a)) {
    const g = expandIPv6(a);
    if (!g) return "reserved";
    const v4 = (hi, lo) => `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
    const allZero = (from, to) => g.slice(from, to).every((x) => x === 0);
    if (allZero(0, 8)) return "unspecified";
    if (allZero(0, 7) && g[7] === 1) return "loopback";
    // IPv4-mapped (::ffff:a.b.c.d, also written ::ffff:7f00:1) and
    // IPv4-compatible (::a.b.c.d): the embedded IPv4 address decides.
    if (allZero(0, 5) && (g[5] === 0xffff || g[5] === 0)) return classifyIPv4(v4(g[6], g[7]));
    // IPv4-translated ::ffff:0:a.b.c.d
    if (allZero(0, 4) && g[4] === 0xffff && g[5] === 0) return classifyIPv4(v4(g[6], g[7]));
    if (g[0] === 0x2001 && g[1] === 0x0db8) return "reserved"; // documentation
    if ((g[0] & 0xffc0) === 0xfec0) return "private"; // deprecated site-local
    // NAT64 well-known prefix 64:ff9b::/96 reaches the embedded IPv4 address.
    if (g[0] === 0x64 && g[1] === 0xff9b && allZero(2, 6)) return classifyIPv4(v4(g[6], g[7]));
    // Local-use NAT64 64:ff9b:1::/48 is a private translation range.
    if (g[0] === 0x64 && g[1] === 0xff9b && g[2] === 1) return "private";
    // 6to4 2002::/16 carries an IPv4 address in bits 16-47.
    if (g[0] === 0x2002) return classifyIPv4(v4(g[1], g[2]));
    // Teredo 2001:0::/32: client IPv4 is the last 32 bits, inverted.
    if (g[0] === 0x2001 && g[1] === 0) return classifyIPv4(v4(g[6] ^ 0xffff, g[7] ^ 0xffff)) ?? "reserved";
    if (g[0] === 0xfd00 && g[1] === 0x0ec2 && allZero(2, 7) && g[7] === 0x254) return "metadata";
    if ((g[0] & 0xffc0) === 0xfe80) return "link-local";
    if ((g[0] & 0xfe00) === 0xfc00) return "private";
    if ((g[0] & 0xff00) === 0xff00) return "reserved";
    return null;
  }
  return "reserved";
}

function classifyIPv4(a) {
  const [p, q] = a.split(".").map(Number);
  if (a === "169.254.169.254" || a === "100.100.100.200" || a === "168.63.129.16") return "metadata";
  if (p === 0) return "unspecified";
  if (p === 127) return "loopback";
  if (p === 10) return "private";
  if (p === 172 && q >= 16 && q <= 31) return "private";
  if (p === 192 && q === 168) return "private";
  if (p === 100 && q >= 64 && q <= 127) return "private"; // CGNAT
  if (p === 169 && q === 254) return "link-local";
  if (p === 198 && (q === 18 || q === 19)) return "reserved"; // benchmarking
  if (p === 192 && q === 0 && Number(a.split(".")[2]) === 0) return "reserved"; // IETF protocol assignments
  const r = a.split(".").map(Number);
  if (p === 192 && q === 0 && r[2] === 2) return "reserved"; // TEST-NET-1
  if (p === 192 && q === 88 && r[2] === 99) return "reserved"; // 6to4 relay anycast
  if (p === 198 && q === 51 && r[2] === 100) return "reserved"; // TEST-NET-2
  if (p === 203 && q === 0 && r[2] === 113) return "reserved"; // TEST-NET-3
  if (p >= 224) return "reserved"; // multicast, reserved, broadcast
  return null;
}

/** Expand an IPv6 literal to eight 16-bit groups; null if it cannot be parsed. */
function expandIPv6(a) {
  let s = a;
  const dotted = s.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) {
    const parts = dotted[1].split(".").map(Number);
    s = s.slice(0, -dotted[1].length) + ((parts[0] << 8) | parts[1]).toString(16) + ":" + ((parts[2] << 8) | parts[3]).toString(16);
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  if (fill < 0) return null;
  const groups = [...head, ...Array(fill).fill("0"), ...tail].map((x) => parseInt(x, 16));
  if (groups.length !== 8 || groups.some((x) => !Number.isInteger(x) || x < 0 || x > 0xffff)) return null;
  return groups;
}

/**
 * Decide whether the addresses a host resolves to may be contacted.
 * Throws UpstreamHttpError(ADDRESS_REFUSED) naming the first bad address.
 */
export function assertAddressesAllowed(addresses, { loopbackUrl, allowPrivateNetwork }) {
  if (!addresses.length) {
    throw new UpstreamHttpError("ADDRESS_REFUSED", "upstream host resolved to no addresses");
  }
  for (const address of addresses) {
    const kind = classifyAddress(address);
    if (kind === null) continue;
    if (kind === "loopback" && loopbackUrl) continue;
    if (kind === "private" && allowPrivateNetwork) continue;
    throw new UpstreamHttpError(
      "ADDRESS_REFUSED",
      `upstream host resolves to a ${kind} address (${address}); refused`,
    );
  }
}

function isLoopbackHost(hostname) {
  return LOOPBACK_HOSTS.has(hostname.toLowerCase());
}

/**
 * Build the guarded fetch the SDK transport uses for every request.
 *
 * @param {ReturnType<typeof validateHttpUpstream>} cfg
 * @param {{ headers: Record<string,string>, secrets: string[], fetchImpl?: typeof fetch,
 *           lookup?: (host: string) => Promise<string[]>, onAudit?: (e: object) => void }} deps
 */
export function createGuardedFetch(cfg, deps) {
  const lookup = deps.lookup ?? defaultLookup;
  // Without an injected fetch, connect through createPinnedFetch: the same
  // address check runs inside the socket's own DNS lookup, so the address
  // that passed the check is the address that is connected to (closes DNS
  // rebinding between check and connect). The pre-check below still runs so
  // a refusal is reported with its code before any socket is opened.
  const fetchImpl =
    deps.fetchImpl ??
    createPinnedFetch({
      resolve: lookup,
      ca: loadCa(cfg),
      checkAddresses: (addresses, hostname) =>
        assertAddressesAllowed(addresses, {
          loopbackUrl: isLoopbackHost(hostname),
          allowPrivateNetwork: cfg.allowPrivateNetwork,
        }),
    });
  const secrets = deps.secrets ?? [];
  const audit = (event) => {
    try { deps.onAudit?.(event); } catch { /* audit handlers cannot break requests */ }
  };

  return async function guardedFetch(input, init = {}) {
    const target = new URL(typeof input === "string" || input instanceof URL ? String(input) : input.url);
    if (!cfg.allowedOrigins.has(target.origin)) {
      audit({ kind: "upstream.http.refused", detail: { code: "ORIGIN_NOT_ALLOWED", origin: target.origin } });
      throw new UpstreamHttpError(
        "ORIGIN_NOT_ALLOWED",
        `request to origin ${target.origin} is not in the upstream allow-list; refused`,
      );
    }
    if (target.username || target.password) {
      throw new UpstreamHttpError("CREDENTIAL_IN_URL", "request URL carries userinfo; refused");
    }

    const host = target.hostname.replace(/^\[|\]$/g, "");
    const addresses = net.isIP(host) ? [host] : await lookup(host);
    try {
      assertAddressesAllowed(addresses, {
        loopbackUrl: isLoopbackHost(target.hostname),
        allowPrivateNetwork: cfg.allowPrivateNetwork,
      });
    } catch (err) {
      audit({ kind: "upstream.http.refused", detail: { code: err.code, host } });
      throw err;
    }

    const headers = new Headers(init.headers ?? {});
    for (const [k, v] of Object.entries(deps.headers ?? {})) headers.set(k, v);

    const method = (init.method ?? "GET").toUpperCase();
    // Only a POST carries a JSON-RPC request that can cause an effect, so
    // only a POST gets the hard timeout. The long-lived GET stream the SDK
    // may open for server-initiated messages must not be killed by it.
    let timeoutController = null;
    let timer = null;
    let signal = init.signal;
    if (method === "POST") {
      timeoutController = new AbortController();
      timer = setTimeout(() => timeoutController.abort(new Error("upstream timeout")), cfg.timeoutMs);
      signal = init.signal ? AbortSignal.any([init.signal, timeoutController.signal]) : timeoutController.signal;
    }

    let response;
    try {
      response = await fetchImpl(target, { ...init, headers, signal, redirect: "manual" });
    } catch (err) {
      if (timeoutController?.signal.aborted) {
        audit({ kind: "upstream.http.timeout", detail: { code: UPSTREAM_OUTCOME_UNKNOWN, timeoutMs: cfg.timeoutMs } });
        throw new UpstreamHttpError(
          UPSTREAM_OUTCOME_UNKNOWN,
          `upstream did not answer within ${cfg.timeoutMs} ms; the request was sent, so the upstream may have acted. Not retried.`,
        );
      }
      if (method === "POST" && err?.requestSent === true) {
        // The request was written in full and the connection then failed
        // before an answer: the upstream may have acted. Same rule as a timeout.
        audit({ kind: "upstream.http.dropped", detail: { code: UPSTREAM_OUTCOME_UNKNOWN } });
        throw new UpstreamHttpError(
          UPSTREAM_OUTCOME_UNKNOWN,
          "upstream connection failed after the request was sent; the upstream may have acted. Not retried.",
        );
      }
      if (err instanceof UpstreamHttpError) {
        audit({ kind: "upstream.http.refused", detail: { code: err.code, host, at: "connect" } });
        throw err;
      }
      throw new UpstreamHttpError("REQUEST_FAILED", redact(err?.message ?? String(err), secrets));
    } finally {
      if (timer) clearTimeout(timer);
    }

    if (response.status >= 300 && response.status < 400) {
      audit({ kind: "upstream.http.refused", detail: { code: "REDIRECT_REFUSED", status: response.status } });
      try { await response.body?.cancel(); } catch { /* drained */ }
      throw new UpstreamHttpError(
        "REDIRECT_REFUSED",
        `upstream answered with a ${response.status} redirect; redirects are refused`,
      );
    }
    if (method === "POST") return capResponse(response, cfg.maxResponseBytes, audit);
    return response;
  };
}

/**
 * Bound a POST response body. A declared Content-Length over the cap is
 * refused before reading; otherwise the stream is counted and errors as
 * soon as it passes the cap, so an oversized body is never buffered whole.
 */
function capResponse(response, maxBytes, audit) {
  const tooLarge = () =>
    new UpstreamHttpError(
      UPSTREAM_RESPONSE_TOO_LARGE,
      `upstream response exceeded ${maxBytes} bytes and was discarded; the upstream may already have acted`,
    );
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    audit({ kind: "upstream.http.refused", detail: { code: UPSTREAM_RESPONSE_TOO_LARGE, declared } });
    try { response.body?.cancel(); } catch { /* drained */ }
    throw tooLarge();
  }
  if (!response.body) return response;
  let seen = 0;
  const counted = response.body.pipeThrough(
    new TransformStream({
      transform(chunk, controller) {
        seen += chunk.byteLength;
        if (seen > maxBytes) {
          audit({ kind: "upstream.http.refused", detail: { code: UPSTREAM_RESPONSE_TOO_LARGE } });
          controller.error(tooLarge());
          return;
        }
        controller.enqueue(chunk);
      },
    }),
  );
  return new Response(counted, { status: response.status, statusText: response.statusText, headers: response.headers });
}

function loadCa(cfg) {
  if (!cfg.caFile) return undefined;
  try {
    return fs.readFileSync(cfg.caFile);
  } catch (err) {
    throw new UpstreamHttpError("INVALID_CONFIG", `upstream.caFile could not be read: ${err?.code ?? "error"}`);
  }
}

async function defaultLookup(host) {
  const results = await dns.lookup(host, { all: true, verbatim: true });
  return results.map((r) => r.address);
}

/**
 * Build a connected-ready Streamable HTTP client transport for the
 * configured upstream. The SDK is imported lazily so a stdio-only
 * deployment never loads it.
 */
export async function createHttpUpstreamTransport(upstream, { env, onAudit, fetchImpl, lookup } = {}) {
  const cfg = validateHttpUpstream(upstream);
  const { headers, secrets } = resolveHeaders(cfg.headers, env ?? process.env);
  const guardedFetch = createGuardedFetch(cfg, { headers, secrets, fetchImpl, lookup, onAudit });
  const { StreamableHTTPClientTransport } = await import(
    "@modelcontextprotocol/sdk/client/streamableHttp.js"
  );
  const transport = new StreamableHTTPClientTransport(cfg.url, {
    fetch: guardedFetch,
    // No stream resumption retries: a reconnect never re-sends a call, but
    // keeping the transport's behaviour to "one attempt" makes the no-retry
    // claim trivially true rather than true-by-analysis.
    reconnectionOptions: {
      initialReconnectionDelay: 1000,
      maxReconnectionDelay: 1000,
      reconnectionDelayGrowFactor: 1,
      maxRetries: 0,
    },
  });
  return { transport, origin: cfg.url.origin, secrets };
}

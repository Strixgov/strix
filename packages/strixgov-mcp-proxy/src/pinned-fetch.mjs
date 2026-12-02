/**
 * A minimal fetch over node:http / node:https whose DNS resolution runs the
 * address check inside the connection's own lookup.
 *
 * Why not global fetch: with global fetch the proxy could check a host's
 * addresses, then fetch would resolve the host again to connect. A host
 * whose DNS answer changes between the two (DNS rebinding) could pass the
 * check with a public address and be connected to a private one. Here the
 * `lookup` the socket uses is the one that checks, so the address that was
 * checked is the address that is connected to.
 *
 * Supports exactly what the MCP Streamable HTTP client transport needs:
 * method, headers, a string/Uint8Array body, an AbortSignal, a streamed
 * response body. Never follows redirects (node:http does not).
 *
 * A rejected promise carries `err.requestSent`: true when the request had
 * been written in full before the connection failed. Node's "finish" means
 * handed to the OS, not received, so true means "may have arrived".
 */

import http from "node:http";
import https from "node:https";
import dns from "node:dns";
import net from "node:net";
import { Readable } from "node:stream";

/**
 * @param {{ checkAddresses: (addresses: string[], hostname: string) => void,
 *           resolve?: (hostname: string) => Promise<string[]>,
 *           ca?: string | Buffer }} opts
 *   checkAddresses throws to refuse; it sees every address the host resolved to.
 */
export function createPinnedFetch({ checkAddresses, resolve, ca }) {
  const resolveAll =
    resolve ??
    (async (hostname) => (await dns.promises.lookup(hostname, { all: true, verbatim: true })).map((r) => r.address));

  function lookup(hostname, options, callback) {
    resolveAll(hostname).then(
      (addresses) => {
        try {
          checkAddresses(addresses, hostname);
        } catch (err) {
          callback(err);
          return;
        }
        const entries = addresses.map((address) => ({ address, family: net.isIPv6(address) ? 6 : 4 }));
        if (options && options.all) callback(null, entries);
        else callback(null, entries[0].address, entries[0].family);
      },
      (err) => callback(err),
    );
  }

  return function pinnedFetch(input, init = {}) {
    const url = new URL(typeof input === "string" || input instanceof URL ? String(input) : input.url);
    const isHttps = url.protocol === "https:";
    const transport = isHttps ? https : http;
    const headers = {};
    new Headers(init.headers ?? {}).forEach((value, key) => {
      headers[key] = value;
    });
    let body = init.body ?? null;
    if (body !== null && typeof body !== "string" && !(body instanceof Uint8Array)) {
      return Promise.reject(new TypeError("pinnedFetch: body must be a string or Uint8Array"));
    }
    if (body !== null) headers["content-length"] = String(Buffer.byteLength(body));

    return new Promise((resolvePromise, reject) => {
      const req = transport.request(
        url,
        {
          method: (init.method ?? "GET").toUpperCase(),
          headers,
          lookup,
          signal: init.signal,
          ...(isHttps && ca ? { ca } : {}),
        },
        (res) => {
          const responseHeaders = new Headers();
          for (const [key, value] of Object.entries(res.headers)) {
            if (value === undefined) continue;
            for (const v of Array.isArray(value) ? value : [value]) responseHeaders.append(key, v);
          }
          const noBody = res.statusCode === 204 || res.statusCode === 304 || req.method === "HEAD";
          if (noBody) res.resume();
          let response;
          try {
            // Response accepts 200-599 only; a server answering with anything
            // else (1xx leftovers, 600+) must be a rejected call, not a crash.
            response = new Response(noBody ? null : Readable.toWeb(res), {
              status: res.statusCode,
              statusText: res.statusMessage,
              headers: responseHeaders,
            });
          } catch (cause) {
            res.destroy();
            const err = new Error(`upstream answered with an unusable HTTP status ${res.statusCode}`, { cause });
            // The request was written and answered: its outcome is not "never sent".
            err.requestSent = true;
            reject(err);
            return;
          }
          resolvePromise(response);
        },
      );
      let sent = false;
      req.on("finish", () => {
        sent = true;
      });
      req.on("error", (err) => {
        // Record whether the request had been written in full, so a caller
        // can tell "never sent" (refused, DNS, TLS) from "sent, no answer".
        if (err && typeof err === "object") err.requestSent = sent;
        reject(err);
      });
      if (body !== null) req.write(body);
      req.end();
    });
  };
}

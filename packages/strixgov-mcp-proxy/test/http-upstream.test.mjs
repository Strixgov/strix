/**
 * Unit tests for the HTTP upstream guard (src/http-upstream.mjs).
 *
 * Every refusal test counts calls to an injected fetch, so "refused"
 * means "no request left the process", not merely "an error was thrown".
 */

import test from "node:test";
import assert from "node:assert/strict";

import {
  validateHttpUpstream,
  resolveHeaders,
  redact,
  classifyAddress,
  assertAddressesAllowed,
  createGuardedFetch,
  UPSTREAM_OUTCOME_UNKNOWN,
} from "../src/http-upstream.mjs";

function countingFetch(responder = () => new Response("{}", { status: 200 })) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push({ url: String(url), init });
    return responder(url, init);
  };
  fn.calls = calls;
  return fn;
}

const PUBLIC_LOOKUP = async () => ["93.184.216.34"];

// ─── URL validation ──────────────────────────────────────────────────────

test("validate: https URL is accepted and its origin is the default allow-list", () => {
  const cfg = validateHttpUpstream({ url: "https://mcp.example.com/mcp" });
  assert.deepEqual([...cfg.allowedOrigins], ["https://mcp.example.com"]);
  assert.equal(cfg.timeoutMs, 60_000);
  assert.equal(cfg.allowPrivateNetwork, false);
});

test("validate: plain http to a remote host is refused", () => {
  assert.throws(() => validateHttpUpstream({ url: "http://mcp.example.com/mcp" }), { code: "INSECURE_URL" });
});

test("validate: plain http to a loopback host is accepted", () => {
  for (const url of ["http://127.0.0.1:4000/mcp", "http://localhost:4000/mcp", "http://[::1]:4000/mcp"]) {
    assert.equal(validateHttpUpstream({ url }).loopback, true, url);
  }
});

test("validate: non-http schemes are refused", () => {
  for (const url of ["file:///etc/passwd", "ftp://example.com/", "ws://example.com/"]) {
    assert.throws(() => validateHttpUpstream({ url }), { code: "INSECURE_URL" }, url);
  }
});

test("validate: a URL carrying userinfo is refused", () => {
  assert.throws(
    () => validateHttpUpstream({ url: "https://user:hunter2@mcp.example.com/mcp" }),
    { code: "CREDENTIAL_IN_URL" },
  );
});

test("validate: a literal value for a credential-shaped header is refused", () => {
  for (const name of ["Authorization", "X-Api-Key", "Cookie", "X-Auth-Token", "x-secret"]) {
    assert.throws(
      () => validateHttpUpstream({ url: "https://mcp.example.com/mcp", headers: { [name]: "abc" } }),
      { code: "LITERAL_CREDENTIAL" },
      name,
    );
  }
});

test("validate: a literal value for an ordinary header is accepted", () => {
  validateHttpUpstream({ url: "https://mcp.example.com/mcp", headers: { "X-Client": "strix" } });
});

test("validate: allowedOrigins must be bare https origins", () => {
  assert.throws(
    () => validateHttpUpstream({ url: "https://a.example.com/mcp", allowedOrigins: ["https://b.example.com/path"] }),
    { code: "INVALID_CONFIG" },
  );
  assert.throws(
    () => validateHttpUpstream({ url: "https://a.example.com/mcp", allowedOrigins: ["http://b.example.com"] }),
    { code: "INSECURE_URL" },
  );
  const cfg = validateHttpUpstream({ url: "https://a.example.com/mcp", allowedOrigins: ["https://b.example.com"] });
  assert.ok(cfg.allowedOrigins.has("https://b.example.com"));
});

test("validate: bad timeoutMs and allowPrivateNetwork are refused", () => {
  assert.throws(() => validateHttpUpstream({ url: "https://x.example.com", timeoutMs: 0 }), { code: "INVALID_CONFIG" });
  assert.throws(() => validateHttpUpstream({ url: "https://x.example.com", timeoutMs: 1.5 }), { code: "INVALID_CONFIG" });
  assert.throws(() => validateHttpUpstream({ url: "https://x.example.com", allowPrivateNetwork: "yes" }), { code: "INVALID_CONFIG" });
});

// ─── Header resolution + redaction ───────────────────────────────────────

test("headers: fromEnv resolves with prefix and reports the secret for redaction", () => {
  const { headers, secrets } = resolveHeaders(
    { Authorization: { fromEnv: "TOK", prefix: "Bearer " }, "X-Client": "strix" },
    { TOK: "s3cr3t-value" },
  );
  assert.deepEqual(headers, { Authorization: "Bearer s3cr3t-value", "X-Client": "strix" });
  assert.deepEqual(secrets, ["s3cr3t-value"]);
});

test("headers: a missing environment variable is a startup error, not an empty header", () => {
  assert.throws(() => resolveHeaders({ Authorization: { fromEnv: "NOPE" } }, {}), { code: "MISSING_CREDENTIAL" });
});

test("redact: every occurrence of a secret is replaced", () => {
  assert.equal(redact("a s3cr3t b s3cr3t", ["s3cr3t"]), "a [REDACTED] b [REDACTED]");
});

// ─── Address classification ──────────────────────────────────────────────

test("classify: public addresses pass, everything else is named", () => {
  const cases = {
    "93.184.216.34": null,
    "2606:2800:220:1:248:1893:25c8:1946": null,
    "127.0.0.1": "loopback",
    "::1": "loopback",
    "10.1.2.3": "private",
    "172.16.0.1": "private",
    "172.31.255.255": "private",
    "192.168.1.1": "private",
    "100.64.0.1": "private",
    "fd12::1": "private",
    "169.254.169.254": "metadata",
    "fd00:ec2::254": "metadata",
    "169.254.1.1": "link-local",
    "fe80::1": "link-local",
    "0.0.0.0": "unspecified",
    "::ffff:10.0.0.1": "private",
    "::ffff:169.254.169.254": "metadata",
    "224.0.0.1": "reserved",
  };
  for (const [addr, want] of Object.entries(cases)) {
    assert.equal(classifyAddress(addr), want, addr);
  }
});

test("addresses: allowPrivateNetwork admits private ranges but never metadata or link-local", () => {
  assertAddressesAllowed(["10.0.0.5"], { loopbackUrl: false, allowPrivateNetwork: true });
  assert.throws(
    () => assertAddressesAllowed(["169.254.169.254"], { loopbackUrl: false, allowPrivateNetwork: true }),
    { code: "ADDRESS_REFUSED" },
  );
  assert.throws(
    () => assertAddressesAllowed(["fe80::1"], { loopbackUrl: false, allowPrivateNetwork: true }),
    { code: "ADDRESS_REFUSED" },
  );
});

test("addresses: a host with one public and one private answer is refused", () => {
  assert.throws(
    () => assertAddressesAllowed(["93.184.216.34", "10.0.0.5"], { loopbackUrl: false, allowPrivateNetwork: false }),
    { code: "ADDRESS_REFUSED" },
  );
});

test("addresses: loopback is refused for a non-loopback URL", () => {
  assert.throws(
    () => assertAddressesAllowed(["127.0.0.1"], { loopbackUrl: false, allowPrivateNetwork: true }),
    { code: "ADDRESS_REFUSED" },
  );
});

// ─── Guarded fetch ───────────────────────────────────────────────────────

function guarded(upstream, deps = {}) {
  const cfg = validateHttpUpstream(upstream);
  const fetchImpl = deps.fetchImpl ?? countingFetch();
  const audits = [];
  const fn = createGuardedFetch(cfg, {
    headers: deps.headers ?? {},
    secrets: deps.secrets ?? [],
    fetchImpl,
    lookup: deps.lookup ?? PUBLIC_LOOKUP,
    onAudit: (e) => audits.push(e),
  });
  return { fn, fetchImpl, audits };
}

test("fetch: a request to an origin outside the allow-list never leaves the process", async () => {
  const { fn, fetchImpl, audits } = guarded({ url: "https://mcp.example.com/mcp" });
  await assert.rejects(fn("https://evil.example.net/mcp", { method: "POST" }), { code: "ORIGIN_NOT_ALLOWED" });
  assert.equal(fetchImpl.calls.length, 0);
  assert.equal(audits[0].detail.code, "ORIGIN_NOT_ALLOWED");
});

test("fetch: a host resolving to a metadata address never leaves the process", async () => {
  const { fn, fetchImpl } = guarded(
    { url: "https://mcp.example.com/mcp" },
    { lookup: async () => ["169.254.169.254"] },
  );
  await assert.rejects(fn("https://mcp.example.com/mcp", { method: "POST" }), { code: "ADDRESS_REFUSED" });
  assert.equal(fetchImpl.calls.length, 0);
});

test("fetch: a host resolving to a private address is refused unless allowPrivateNetwork", async () => {
  const lookup = async () => ["10.0.0.7"];
  const a = guarded({ url: "https://internal.example.com/mcp" }, { lookup });
  await assert.rejects(a.fn("https://internal.example.com/mcp", { method: "POST" }), { code: "ADDRESS_REFUSED" });
  assert.equal(a.fetchImpl.calls.length, 0);

  const b = guarded({ url: "https://internal.example.com/mcp", allowPrivateNetwork: true }, { lookup });
  await b.fn("https://internal.example.com/mcp", { method: "POST" });
  assert.equal(b.fetchImpl.calls.length, 1);
});

test("fetch: redirects are disabled and any 3xx is refused", async () => {
  const fetchImpl = countingFetch(() => new Response(null, { status: 302, headers: { location: "https://evil.example.net/" } }));
  const { fn, audits } = guarded({ url: "https://mcp.example.com/mcp" }, { fetchImpl });
  await assert.rejects(fn("https://mcp.example.com/mcp", { method: "POST" }), { code: "REDIRECT_REFUSED" });
  assert.equal(fetchImpl.calls.length, 1, "exactly one request: the redirect is not followed");
  assert.equal(fetchImpl.calls[0].init.redirect, "manual");
  assert.equal(audits.at(-1).detail.code, "REDIRECT_REFUSED");
});

test("fetch: configured headers are attached and override caller headers", async () => {
  const fetchImpl = countingFetch();
  const { fn } = guarded(
    { url: "https://mcp.example.com/mcp" },
    { fetchImpl, headers: { Authorization: "Bearer real" } },
  );
  await fn("https://mcp.example.com/mcp", { method: "POST", headers: { Authorization: "Bearer forged", "content-type": "application/json" } });
  const h = fetchImpl.calls[0].init.headers;
  assert.equal(h.get("authorization"), "Bearer real");
  assert.equal(h.get("content-type"), "application/json");
});

test("fetch: a POST that does not answer in time is UPSTREAM_OUTCOME_UNKNOWN and is not retried", async () => {
  const fetchImpl = async (url, init) => {
    fetchImpl.count = (fetchImpl.count ?? 0) + 1;
    return await new Promise((_, reject) => {
      init.signal.addEventListener("abort", () => reject(new Error("aborted")));
    });
  };
  const { fn, audits } = guarded({ url: "https://mcp.example.com/mcp", timeoutMs: 30 }, { fetchImpl });
  await assert.rejects(fn("https://mcp.example.com/mcp", { method: "POST" }), { code: UPSTREAM_OUTCOME_UNKNOWN });
  assert.equal(fetchImpl.count, 1);
  assert.equal(audits.at(-1).kind, "upstream.http.timeout");
});

test("fetch: a GET (server event stream) is not given the POST timeout", async () => {
  const fetchImpl = countingFetch();
  const { fn } = guarded({ url: "https://mcp.example.com/mcp", timeoutMs: 30 }, { fetchImpl });
  await fn("https://mcp.example.com/mcp", { method: "GET" });
  assert.equal(fetchImpl.calls[0].init.signal, undefined);
});

test("fetch: a network error message is scrubbed of the credential", async () => {
  const fetchImpl = async () => { throw new Error("connect failed sending Bearer s3cr3t-token"); };
  const { fn } = guarded(
    { url: "https://mcp.example.com/mcp" },
    { fetchImpl, secrets: ["s3cr3t-token"] },
  );
  await assert.rejects(fn("https://mcp.example.com/mcp", { method: "POST" }), (err) => {
    assert.equal(err.code, "REQUEST_FAILED");
    assert.ok(!err.message.includes("s3cr3t-token"), err.message);
    assert.ok(err.message.includes("[REDACTED]"));
    return true;
  });
});

// ─── Response size cap ───────────────────────────────────────────────────

test("cap: a POST response declaring a Content-Length over the cap is refused before reading", async () => {
  const fetchImpl = countingFetch(() => new Response("x".repeat(10), { status: 200, headers: { "content-length": "999999" } }));
  const { fn } = guarded({ url: "https://mcp.example.com/mcp", maxResponseBytes: 100 }, { fetchImpl });
  await assert.rejects(fn("https://mcp.example.com/mcp", { method: "POST" }), { code: "UPSTREAM_RESPONSE_TOO_LARGE" });
});

test("cap: an undeclared oversized POST body errors while streaming, without buffering it whole", async () => {
  const chunk = new Uint8Array(64);
  let pulled = 0;
  const body = new ReadableStream({
    pull(controller) {
      pulled += 1;
      if (pulled > 1000) { controller.close(); return; }
      controller.enqueue(chunk);
    },
  });
  const fetchImpl = countingFetch(() => new Response(body, { status: 200 }));
  const { fn } = guarded({ url: "https://mcp.example.com/mcp", maxResponseBytes: 256 }, { fetchImpl });
  const res = await fn("https://mcp.example.com/mcp", { method: "POST" });
  await assert.rejects(res.text(), { code: "UPSTREAM_RESPONSE_TOO_LARGE" });
  assert.ok(pulled < 50, `stream should stop early, pulled ${pulled} chunks`);
});

test("cap: a body within the cap passes unchanged", async () => {
  const fetchImpl = countingFetch(() => new Response('{"ok":true}', { status: 200, headers: { "content-type": "application/json" } }));
  const { fn } = guarded({ url: "https://mcp.example.com/mcp", maxResponseBytes: 100 }, { fetchImpl });
  const res = await fn("https://mcp.example.com/mcp", { method: "POST" });
  assert.equal(await res.text(), '{"ok":true}');
  assert.equal(res.headers.get("content-type"), "application/json");
});

test("cap: maxResponseBytes must be a positive integer", () => {
  assert.throws(() => validateHttpUpstream({ url: "https://x.example.com", maxResponseBytes: 0 }), { code: "INVALID_CONFIG" });
});

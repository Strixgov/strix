/**
 * The connection-level address check (src/pinned-fetch.mjs, wired in by
 * createGuardedFetch when no fetch is injected).
 *
 * Covers what the injected-fetch unit tests cannot: DNS rebinding between
 * the pre-check and the connect, a custom CA, and the difference between a
 * request that was never sent and one whose connection dropped after it was
 * sent. Uses real sockets on 127.0.0.1. Server-side counters prove "refused"
 * means no connection was opened, not just that an error was thrown.
 */

import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import https from "node:https";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

import {
  validateHttpUpstream,
  createGuardedFetch,
  UPSTREAM_OUTCOME_UNKNOWN,
} from "../src/http-upstream.mjs";

function makeCert() {
  try {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "strix-pinned-fetch-"));
    const key = path.join(dir, "key.pem");
    const cert = path.join(dir, "cert.pem");
    execFileSync(
      "openssl",
      ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
        "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
      { stdio: "ignore" },
    );
    return { key: fs.readFileSync(key), cert: fs.readFileSync(cert), certPath: cert };
  } catch {
    return null;
  }
}

const TLS = makeCert();

function listen(server) {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
}

function countConnections(server) {
  const counter = { n: 0 };
  server.on("connection", () => { counter.n += 1; });
  return counter;
}

test("DNS rebinding: an address that changes between check and connect is refused at connect, no socket opened", { skip: TLS ? false : "openssl not available" }, async () => {
  const server = https.createServer({ key: TLS.key, cert: TLS.cert }, (_req, res) => res.end("{}"));
  const conns = countConnections(server);
  const port = await listen(server);
  try {
    let calls = 0;
    // First resolution (the pre-check) says public; every later one says loopback.
    const lookup = async () => (++calls === 1 ? ["93.184.216.34"] : ["127.0.0.1"]);
    const cfg = validateHttpUpstream({ url: `https://rebind.example:${port}/mcp` });
    const guarded = createGuardedFetch(cfg, { headers: {}, secrets: [], lookup });
    await assert.rejects(
      guarded(`https://rebind.example:${port}/mcp`, { method: "POST", body: "{}" }),
      (err) => err.code === "ADDRESS_REFUSED" && /loopback/.test(err.message),
    );
    assert.ok(calls >= 2, "the connect-time lookup ran");
    assert.equal(conns.n, 0, "no TCP connection reached the server");
  } finally {
    server.close();
  }
});

test("caFile: a self-signed upstream is refused without it and reached with it", { skip: TLS ? false : "openssl not available" }, async () => {
  const server = https.createServer({ key: TLS.key, cert: TLS.cert }, (_req, res) => {
    res.setHeader("content-type", "application/json");
    res.end('{"ok":true}');
  });
  const port = await listen(server);
  const lookup = async () => ["127.0.0.1"];
  try {
    const url = `https://localhost:${port}/mcp`;
    const without = createGuardedFetch(validateHttpUpstream({ url }), { headers: {}, secrets: [], lookup });
    await assert.rejects(without(url, { method: "GET" }), (err) => err.code === "REQUEST_FAILED");

    const withCa = createGuardedFetch(validateHttpUpstream({ url, caFile: TLS.certPath }), {
      headers: {}, secrets: [], lookup,
    });
    const res = await withCa(url, { method: "GET" });
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { ok: true });
  } finally {
    server.close();
  }
});

test("caFile: rejected for a plain-http upstream and when unreadable", () => {
  assert.throws(
    () => validateHttpUpstream({ url: "http://127.0.0.1:9/mcp", caFile: "/x.pem" }),
    (err) => err.code === "INVALID_CONFIG",
  );
  const cfg = validateHttpUpstream({ url: "https://localhost:9/mcp", caFile: "/no/such/ca.pem" });
  assert.throws(() => createGuardedFetch(cfg, { headers: {}, secrets: [] }), (err) => err.code === "INVALID_CONFIG");
});

test("a connection that drops after a POST was sent is UPSTREAM_OUTCOME_UNKNOWN, not a plain failure", async () => {
  let received = 0;
  const server = http.createServer((req, _res) => {
    req.resume();
    req.on("end", () => {
      received += 1;
      req.socket.destroy();
    });
  });
  const port = await listen(server);
  try {
    const url = `http://127.0.0.1:${port}/mcp`;
    const guarded = createGuardedFetch(validateHttpUpstream({ url }), { headers: {}, secrets: [] });
    await assert.rejects(
      guarded(url, { method: "POST", body: '{"jsonrpc":"2.0","id":1,"method":"tools/call"}', headers: { "content-type": "application/json" } }),
      (err) => err.code === UPSTREAM_OUTCOME_UNKNOWN,
    );
    assert.equal(received, 1, "the upstream did receive the request");
  } finally {
    server.close();
  }
});

test("a refused connection is REQUEST_FAILED: nothing was sent, so the outcome is known", async () => {
  const server = http.createServer();
  const port = await listen(server);
  server.close();
  await new Promise((r) => setTimeout(r, 50));
  const url = `http://127.0.0.1:${port}/mcp`;
  const guarded = createGuardedFetch(validateHttpUpstream({ url }), { headers: {}, secrets: [] });
  await assert.rejects(guarded(url, { method: "POST", body: "{}" }), (err) => err.code === "REQUEST_FAILED");
});

test("an upstream answering with an out-of-range HTTP status is a rejected call, not a process crash", async () => {
  const { createServer } = await import("node:net");
  let received = 0;
  const server = createServer((sock) => {
    sock.once("data", () => {
      received += 1;
      sock.end("HTTP/1.1 799 Weird\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
    });
  });
  const port = await listen(server);
  try {
    const url = `http://127.0.0.1:${port}/mcp`;
    const guarded = createGuardedFetch(validateHttpUpstream({ url }), { headers: {}, secrets: [] });
    await assert.rejects(
      guarded(url, { method: "POST", body: "{}", headers: { "content-type": "application/json" } }),
      // The request was answered, so the outcome is unknown rather than "never sent".
      (err) => err.code === UPSTREAM_OUTCOME_UNKNOWN,
    );
    assert.equal(received, 1);
  } finally {
    server.close();
  }
});

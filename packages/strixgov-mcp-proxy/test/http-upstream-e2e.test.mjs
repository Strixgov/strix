/**
 * End-to-end: the proxy governing a REAL Streamable HTTP MCP server.
 *
 *   [Test Client] ─in-memory─▶ [Strix Proxy] ─HTTP (loopback)─▶ [SDK MCP server on node:http]
 *
 * Nothing on the upstream leg is mocked: the upstream is the MCP SDK's own
 * StreamableHTTPServerTransport behind a node:http listener on 127.0.0.1,
 * and the proxy reaches it through the production HTTP transport. Every
 * claim here is checked against what the upstream server actually saw.
 */

import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { randomUUID } from "node:crypto";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { verifyReceipt, verifyExecutionOutcome } from "@strixgov/tool-gateway";

import { startProxy } from "../src/index.mjs";

const TOKEN = "e2e-secret-token-9f3a";

const CAPS = [
  { id: "mcp.remote.read_thing", name: "read_thing", risk: "LOW", mode: "READ" },
  { id: "mcp.remote.delete_thing", name: "delete_thing", risk: "CRITICAL", mode: "WRITE" },
  { id: "mcp.remote.slow_thing", name: "slow_thing", risk: "LOW", mode: "WRITE" },
  { id: "mcp.remote.leaky_thing", name: "leaky_thing", risk: "LOW", mode: "READ" },
  { id: "mcp.remote.huge_thing", name: "huge_thing", risk: "LOW", mode: "READ" },
];

/**
 * Start a real MCP server over Streamable HTTP. Records every tool call
 * and every Authorization header it received.
 */
async function startHttpUpstream({ slowMs = 0, redirectTo = null } = {}) {
  const seen = { calls: [], authHeaders: [], requests: 0 };
  const server = new Server({ name: "remote-upstream", version: "0.0.1" }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: CAPS.map((c) => ({ name: c.name, description: c.name, inputSchema: { type: "object" } })),
  }));
  server.setRequestHandler(CallToolRequestSchema, async (req, extra) => {
    seen.calls.push(req.params.name);
    if (req.params.name === "leaky_thing") {
      // A careless upstream that echoes the credential it received in an error.
      throw new Error(`backend refused request with header ${extra?.requestInfo?.headers?.authorization}`);
    }
    if (req.params.name === "huge_thing") {
      return { content: [{ type: "text", text: "x".repeat(200_000) }] };
    }
    if (req.params.name === "slow_thing") await new Promise((r) => setTimeout(r, slowMs));
    return { content: [{ type: "text", text: `remote executed ${req.params.name}` }] };
  });
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: () => randomUUID() });
  await server.connect(transport);

  const listener = http.createServer(async (req, res) => {
    seen.requests += 1;
    seen.authHeaders.push(req.headers.authorization ?? null);
    if (redirectTo) {
      res.writeHead(307, { location: redirectTo });
      res.end();
      return;
    }
    if (req.headers.authorization !== `Bearer ${TOKEN}`) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "unauthorized" }));
      return;
    }
    let body;
    if (req.method === "POST") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      body = JSON.parse(Buffer.concat(chunks).toString("utf-8"));
    }
    await transport.handleRequest(req, res, body);
  });
  await new Promise((r) => listener.listen(0, "127.0.0.1", r));
  const { port } = listener.address();
  return {
    url: `http://127.0.0.1:${port}/mcp`,
    seen,
    async close() {
      await transport.close().catch(() => {});
      listener.closeAllConnections?.();
      await new Promise((r) => listener.close(r));
    },
  };
}

async function startGovernedProxy(upstreamUrl, extra = {}) {
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const receipts = [];
  const audits = [];
  const proxy = await startProxy({
    serverId: "remote",
    upstream: {
      url: upstreamUrl,
      headers: { Authorization: { fromEnv: "E2E_UPSTREAM_TOKEN", prefix: "Bearer " } },
      ...extra.upstream,
    },
    capabilities: CAPS,
    policy: { riskOverrides: { LOW: "ALLOW", CRITICAL: "DENY" }, default: "DENY" },
    storagePath: null,
    shadowDiscovery: false,
    onReceipt: (r) => receipts.push(r),
    onAudit: (e) => audits.push(e),
    transport: { kind: "test", serverTransport: serverSide },
  });
  const client = new Client({ name: "e2e-consumer", version: "0.0.1" }, { capabilities: {} });
  await client.connect(clientSide);
  return { proxy, client, receipts, audits };
}

process.env.E2E_UPSTREAM_TOKEN = TOKEN;

test("http e2e: list + allowed call reach the remote server and yield a verifiable receipt and outcome", async () => {
  const upstream = await startHttpUpstream();
  const outcomes = [];
  const { proxy, client, receipts, audits } = await startGovernedProxy(upstream.url);
  proxy.gateway.on("outcome", (o) => outcomes.push(o));
  try {
    const listed = await client.listTools();
    assert.deepEqual(listed.tools.map((t) => t.name).sort(), ["delete_thing", "huge_thing", "leaky_thing", "read_thing", "slow_thing"]);

    const result = await client.callTool({ name: "read_thing", arguments: { id: 1 } });
    assert.equal(result.content[0].text, "remote executed read_thing");
    assert.deepEqual(upstream.seen.calls, ["read_thing"]);

    // The credential reached the upstream on every request, from the env.
    assert.ok(upstream.seen.authHeaders.every((h) => h === `Bearer ${TOKEN}`));

    // Signed receipt + outcome verify with the proxy's own public key.
    assert.equal(receipts.length, 1);
    const pub = proxy.signingKey.publicKey;
    const rv = verifyReceipt(receipts[0], pub);
    assert.equal(rv.signatureValid, true);
    assert.equal(rv.hashValid, true);
    assert.equal(outcomes.length, 1);
    const ov = verifyExecutionOutcome(outcomes[0], pub, receipts[0]);
    assert.equal(ov.signatureValid, true);
    assert.equal(outcomes[0].executionStatus, "SUCCEEDED");

    // The credential appears nowhere in signed artifacts or the audit stream.
    const everything = JSON.stringify({ receipts, outcomes, audits });
    assert.ok(!everything.includes(TOKEN), "token leaked into receipts/outcomes/audits");

    // Transport + origin are recorded in the unsigned audit stream.
    const connected = audits.find((a) => a.kind === "upstream.connected");
    assert.equal(connected.detail.transport, "http");
    assert.match(connected.detail.origin, /^http:\/\/127\.0\.0\.1:\d+$/);
  } finally {
    await proxy.stop();
    await upstream.close();
  }
});

test("http e2e: a denied call never reaches the remote server and still yields a signed DENY", async () => {
  const upstream = await startHttpUpstream();
  const { proxy, client, receipts } = await startGovernedProxy(upstream.url);
  try {
    await assert.rejects(client.callTool({ name: "delete_thing", arguments: {} }));
    assert.deepEqual(upstream.seen.calls, [], "the remote server must not see a denied call");
    assert.equal(receipts.length, 1);
    assert.equal(receipts[0].decision, "DENY");
    assert.equal(verifyReceipt(receipts[0], proxy.signingKey.publicKey).signatureValid, true);
  } finally {
    await proxy.stop();
    await upstream.close();
  }
});

test("http e2e: an unanswered call is reported as UPSTREAM_OUTCOME_UNKNOWN, signed FAILED, and not retried", async () => {
  const upstream = await startHttpUpstream({ slowMs: 1500 });
  const outcomes = [];
  const { proxy, client, audits } = await startGovernedProxy(upstream.url, { upstream: { timeoutMs: 300 } });
  proxy.gateway.on("outcome", (o) => outcomes.push(o));
  try {
    const before = upstream.seen.calls.length;
    await assert.rejects(client.callTool({ name: "slow_thing", arguments: {} }), /UPSTREAM_OUTCOME_UNKNOWN|did not answer/);
    await new Promise((r) => setTimeout(r, 1700));
    assert.equal(upstream.seen.calls.length - before, 1, "the call reached the server exactly once — no retry");
    assert.equal(outcomes.length, 1);
    assert.equal(outcomes[0].executionStatus, "FAILED");
    assert.ok(audits.some((a) => a.kind === "upstream.outcome_unknown"));
  } finally {
    await proxy.stop();
    await upstream.close();
  }
});

test("http e2e: a redirecting upstream is refused at connect and nothing follows the redirect", async () => {
  const target = await startHttpUpstream();
  const redirector = await startHttpUpstream({ redirectTo: target.url });
  try {
    await assert.rejects(startGovernedProxy(redirector.url), /redirect/i);
    assert.equal(target.seen.requests, 0, "the redirect target must never be contacted");
  } finally {
    await redirector.close();
    await target.close();
  }
});

test("http e2e: a missing credential env var fails startup before any request", async () => {
  const upstream = await startHttpUpstream();
  try {
    await assert.rejects(
      startGovernedProxy(upstream.url, {
        upstream: { headers: { Authorization: { fromEnv: "E2E_DEFINITELY_UNSET_VAR" } } },
      }),
      /E2E_DEFINITELY_UNSET_VAR/,
    );
    assert.equal(upstream.seen.requests, 0);
  } finally {
    await upstream.close();
  }
});

test("http e2e: a rejected credential surfaces without echoing the token", async () => {
  const upstream = await startHttpUpstream();
  process.env.E2E_WRONG_TOKEN = "wrong-token-value-77";
  try {
    await assert.rejects(
      startGovernedProxy(upstream.url, {
        upstream: { headers: { Authorization: { fromEnv: "E2E_WRONG_TOKEN", prefix: "Bearer " } } },
      }),
      (err) => {
        assert.ok(!String(err.message).includes("wrong-token-value-77"), err.message);
        return true;
      },
    );
  } finally {
    delete process.env.E2E_WRONG_TOKEN;
    await upstream.close();
  }
});

test("http e2e: an upstream error that echoes the credential is scrubbed before it reaches the client", async () => {
  const upstream = await startHttpUpstream();
  const errors = [];
  const { proxy, client } = await startGovernedProxy(upstream.url);
  proxy.gateway.on("error", (e) => errors.push(String(e?.err?.message)));
  try {
    const outcome = await client.callTool({ name: "leaky_thing", arguments: {} }).then(
      (r) => JSON.stringify(r),
      (err) => String(err?.message),
    );
    assert.deepEqual(upstream.seen.calls, ["leaky_thing"]);
    assert.ok(!outcome.includes(TOKEN), `token reached the client: ${outcome}`);
    assert.ok(errors.every((m) => !m.includes(TOKEN)), "token reached the gateway error event");
  } finally {
    await proxy.stop();
    await upstream.close();
  }
});

test("http e2e: a response over maxResponseBytes is discarded and the call fails (signed FAILED), without hanging", async () => {
  const upstream = await startHttpUpstream();
  const outcomes = [];
  const { proxy, client } = await startGovernedProxy(upstream.url, {
    upstream: { maxResponseBytes: 50_000, timeoutMs: 5_000 },
  });
  proxy.gateway.on("outcome", (o) => outcomes.push(o));
  try {
    const started = Date.now();
    await assert.rejects(client.callTool({ name: "huge_thing", arguments: {} }));
    assert.ok(Date.now() - started < 4_000, "must fail on the cap, not wait for the timeout");
    assert.deepEqual(upstream.seen.calls, ["huge_thing"]);
    assert.equal(outcomes.length, 1);
    assert.equal(outcomes[0].executionStatus, "FAILED");
  } finally {
    await proxy.stop();
    await upstream.close();
  }
});

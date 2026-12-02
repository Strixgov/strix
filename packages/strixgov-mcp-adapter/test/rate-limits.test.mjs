// `rateLimits` passed to governMCPServer must actually limit calls.
// Through 0.1.5 the option was handed to the gateway as a top-level key the
// gateway never reads, so a limit of 2 let every call through.
import test from "node:test";
import assert from "node:assert/strict";

import { generateSigningKey } from "@strixgov/tool-gateway";
import { governMCPServer } from "../src/index.mjs";

function build(opts) {
  const calls = [];
  const server = governMCPServer(
    {
      listTools: async () => [{ name: "read" }],
      handler: async (name) => {
        calls.push(name);
        return { content: [{ type: "text", text: "ok" }] };
      },
    },
    {
      serverId: "rl",
      signingKey: generateSigningKey("rate-limit-test"),
      policy: { rules: { "mcp.rl.read": "ALLOW" }, default: "DENY" },
      ...opts,
    },
  );
  return { server, calls };
}

test("rateLimits: the call over the limit is refused and the handler never runs for it", async () => {
  const { server, calls } = build({ rateLimits: { "mcp.rl.read": { windowMs: 60_000, max: 2 } } });
  await server.callTool("read", {});
  await server.callTool("read", {});
  await assert.rejects(server.callTool("read", {}), /rate|limit/i);
  assert.equal(calls.length, 2);
});

test("rateLimits: a limit does not change the receipt's policyVersion", async () => {
  const a = build({});
  const b = build({ rateLimits: { "mcp.rl.read": { windowMs: 60_000, max: 5 } } });
  const ra = await a.server.executeTool("read", {});
  const rb = await b.server.executeTool("read", {});
  assert.equal(ra.authorizationReceipt.policyVersion, rb.authorizationReceipt.policyVersion);
});

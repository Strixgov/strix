#!/usr/bin/env node
// Credential-free MCP upstream used by the published proxy. Holds NO downstream credential and NO signing key.
// For writes it claims a token for the exact payload from the authorizer and forwards to the executor.
// If it is subverted it can only ask the executor, which still requires a valid exact-payload token.
import readline from "node:readline";
import { call, payloadHash } from "./lib.mjs";
const [execSock, claimSock] = process.argv.slice(2);
const tools = [
  { name: "get_file_contents", description: "Read repository contents (synthetic).", inputSchema: { type: "object", properties: {} } },
  { name: "list_branches", description: "List branches.", inputSchema: { type: "object", properties: {} } },
  { name: "create_branch", description: "Create a branch.", inputSchema: { type: "object", properties: { owner: { type: "string" }, repo: { type: "string" }, branch: { type: "string" }, from_branch: { type: "string" } }, required: ["owner", "repo", "branch"] } },
  { name: "merge_pull_request", description: "Merge a pull request.", inputSchema: { type: "object", properties: { owner: { type: "string" }, repo: { type: "string" }, pull_number: { type: "number" } }, required: ["owner", "repo", "pull_number"] } },
];
const send = (m) => process.stdout.write(JSON.stringify(m) + "\n");
const text = (t, isError = false) => ({ content: [{ type: "text", text: t }], ...(isError ? { isError } : {}) });
async function toolCall(name, args = {}) {
  let token;
  if (name === "create_branch") {
    const c = await call(claimSock, { op: "claim", payloadHash: payloadHash(args), capabilityId: "mcp.github.create_branch" }).catch((e) => ({ ok: false, error: String(e.message) }));
    token = c.ok ? c.token : undefined;
  }
  const r = await call(execSock, { tool: name, args, token }).catch((e) => ({ ok: false, error: "EXECUTOR_UNREACHABLE", detail: e.message }));
  return r.ok ? { content: r.content, ...(r.isError ? { isError: true } : {}) } : text(`refused: ${r.error}${r.detail ? " (" + r.detail + ")" : ""}`, true);
}
readline.createInterface({ input: process.stdin }).on("line", async (line) => {
  let m; try { m = JSON.parse(line); } catch { return; }
  if (m.id === undefined) return;
  if (m.method === "initialize") return send({ jsonrpc: "2.0", id: m.id, result: { protocolVersion: m.params?.protocolVersion ?? "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "controlled-launcher-shim", version: "0.0.1" } } });
  if (m.method === "tools/list") return send({ jsonrpc: "2.0", id: m.id, result: { tools } });
  if (m.method === "tools/call") return send({ jsonrpc: "2.0", id: m.id, result: await toolCall(m.params?.name, m.params?.arguments) });
  send({ jsonrpc: "2.0", id: m.id, error: { code: -32601, message: "method not found" } });
});

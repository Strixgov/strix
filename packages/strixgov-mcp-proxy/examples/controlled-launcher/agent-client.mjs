#!/usr/bin/env node
// The unprivileged MCP client (runs as the agent identity). Connects ONLY through the bridge to the trusted proxy service.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import path from "node:path";
import { fileURLToPath } from "node:url";
const [sock, cmd, tool, json] = process.argv.slice(2);
const bridge = path.join(path.dirname(fileURLToPath(import.meta.url)), "bridge-client.mjs");
const client = new Client({ name: "agent-under-test", version: "0.0.1" });
await client.connect(new StdioClientTransport({ command: process.execPath, args: [bridge, sock], env: { PATH: "/usr/bin:/bin" } }));
try {
  if (cmd === "list") console.log(JSON.stringify((await client.listTools()).tools.map((t) => t.name)));
  else {
    const r = await client.callTool({ name: tool, arguments: JSON.parse(json ?? "{}") }, undefined, { timeout: 45000 });
    console.log(JSON.stringify({ ok: true, isError: !!r.isError, text: r.content?.[0]?.text }));
  }
} catch (e) { console.log(JSON.stringify({ ok: false, error: String(e?.message ?? e).slice(0, 300) })); }
await client.close(); process.exit(0);

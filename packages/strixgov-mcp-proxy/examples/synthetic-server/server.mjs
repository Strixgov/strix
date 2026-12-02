#!/usr/bin/env node
// A synthetic stdio MCP server for trying the Strix MCP Proxy safely.
// It holds a few made-up notes. Nothing here touches a real system: the only
// side effect is appending a line to a text file inside --data <dir>, so you can
// see whether a write actually ran. No dependencies; newline-delimited JSON-RPC.
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";

const dataIdx = process.argv.indexOf("--data");
const dataDir = path.resolve(dataIdx > -1 ? process.argv[dataIdx + 1] : "./synthetic-data");
fs.mkdirSync(dataDir, { recursive: true });
const notesFile = path.join(dataDir, "notes.txt");
if (!fs.existsSync(notesFile)) {
  fs.writeFileSync(notesFile, "note-1: synthetic planning note\nnote-2: synthetic meeting note\n");
}

const tools = [
  { name: "read_note", description: "Read the synthetic notes file.",
    inputSchema: { type: "object", properties: {} } },
  { name: "write_note", description: "Append a line to the synthetic notes file.",
    inputSchema: { type: "object", properties: { text: { type: "string" } }, required: ["text"] } },
  { name: "delete_notes", description: "Delete the synthetic notes file.",
    inputSchema: { type: "object", properties: {} } },
];

const text = (t, isError = false) => ({ content: [{ type: "text", text: t }], ...(isError ? { isError } : {}) });

function call(name, args = {}) {
  if (name === "read_note") return text(fs.readFileSync(notesFile, "utf8"));
  if (name === "write_note") {
    fs.appendFileSync(notesFile, `${String(args.text ?? "")}\n`);
    return text("appended");
  }
  if (name === "delete_notes") { fs.rmSync(notesFile, { force: true }); return text("deleted"); }
  return text(`unknown tool: ${name}`, true);
}

const send = (msg) => process.stdout.write(`${JSON.stringify(msg)}\n`);
readline.createInterface({ input: process.stdin }).on("line", (line) => {
  let m;
  try { m = JSON.parse(line); } catch { return; }
  if (m.id === undefined) return; // notifications need no reply
  if (m.method === "initialize") {
    return send({ jsonrpc: "2.0", id: m.id, result: {
      protocolVersion: m.params?.protocolVersion ?? "2024-11-05",
      capabilities: { tools: {} }, serverInfo: { name: "strix-synthetic-notes", version: "0.0.1" } } });
  }
  if (m.method === "tools/list") return send({ jsonrpc: "2.0", id: m.id, result: { tools } });
  if (m.method === "tools/call") {
    return send({ jsonrpc: "2.0", id: m.id, result: call(m.params?.name, m.params?.arguments) });
  }
  send({ jsonrpc: "2.0", id: m.id, error: { code: -32601, message: `method not found: ${m.method}` } });
});

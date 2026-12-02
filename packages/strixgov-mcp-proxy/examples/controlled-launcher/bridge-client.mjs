#!/usr/bin/env node
// What the unprivileged MCP client launches as its "server command". It is only a stdio<->socket pipe to the
// trusted proxy service. It carries no configuration and no credentials.
import net from "node:net";
const c = net.connect(process.argv[2]);
process.stdin.pipe(c); c.pipe(process.stdout);
c.on("error", (e) => { process.stderr.write("bridge: " + e.code + "\n"); process.exit(1); });
c.on("close", () => process.exit(0));

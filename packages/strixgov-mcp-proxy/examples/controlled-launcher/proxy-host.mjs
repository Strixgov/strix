#!/usr/bin/env node
// Trusted proxy service (separate OS identity). Accepts MCP connections on a unix socket and, per connection,
// runs the PUBLISHED @strixgov/mcp-proxy with a root-owned config. The client controls only the bytes it sends:
// not the executable, the config, the environment, or the upstream command.
import net from "node:net";
import fs from "node:fs";
import { spawn } from "node:child_process";
const [sock, proxyBin, configFile] = process.argv.slice(2);
try { fs.unlinkSync(sock); } catch {}
const srv = net.createServer((c) => {
  const child = spawn(process.execPath, [proxyBin, "--config", configFile], {
    stdio: ["pipe", "pipe", "inherit"],
    env: { PATH: "/usr/local/bin:/usr/bin:/bin", HOME: process.env.HOME ?? "/nonexistent", NODE_ENV: "production" }, // scrubbed: nothing from the client or host env
  });
  c.pipe(child.stdin); child.stdout.pipe(c);
  c.on("close", () => child.kill()); child.on("exit", () => c.destroy());
  c.on("error", () => child.kill()); child.stdin.on("error", () => {});
});
srv.listen(sock, () => fs.chmodSync(sock, 0o660));

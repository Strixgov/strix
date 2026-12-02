// Builds the trusted proxy config with @strixgov/guard's own buildProxyConfig (signed approvals), then points the
// upstream at the credential-free shim. Run at setup time by the launcher (root); the result is root-owned, read-only.
import fs from "node:fs";
import { buildProxyConfig } from "@strixgov/guard";
const [out, approverPubFile, proxyApprovalsDir, storePath, shimPath, execSock, claimSock, timeoutMs] = process.argv.slice(2);
const approver = JSON.parse(fs.readFileSync(approverPubFile, "utf8"));
const cfg = buildProxyConfig({
  serverId: "github", entry: { command: "@modelcontextprotocol/server-github", args: [] },
  paths: { approvalsDir: proxyApprovalsDir, receiptsDir: storePath }, approver,
});
cfg.upstream = { command: process.execPath, args: [shimPath, execSock, claimSock] };
cfg.storagePath = storePath;
cfg.approval.timeoutMs = Number(timeoutMs);
cfg.approval.pollIntervalMs = 100;
fs.writeFileSync(out, JSON.stringify(cfg, null, 2), { mode: 0o644 });
console.log(JSON.stringify({ capabilities: cfg.capabilities, policy: cfg.policy, requireSignedResponse: cfg.approval.requireSignedResponse }));

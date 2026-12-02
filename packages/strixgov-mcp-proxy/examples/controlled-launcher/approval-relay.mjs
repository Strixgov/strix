#!/usr/bin/env node
// Copies bytes between the proxy's private approvals dir (0700, files 0600) and the approver's dir.
// It cannot approve anything: the proxy requires an approver-signed response over the request's exact bytes.
import fs from "node:fs";
import path from "node:path";
const [proxyDir, approverDir] = process.argv.slice(2);
const seen = new Set();
setInterval(() => {
  for (const n of fs.readdirSync(proxyDir).filter((x) => x.endsWith(".request.json"))) {
    const dst = path.join(approverDir, n);
    if (!fs.existsSync(dst)) { try { fs.writeFileSync(dst, fs.readFileSync(path.join(proxyDir, n)), { mode: 0o640 }); } catch {} }
  }
  for (const n of fs.readdirSync(approverDir).filter((x) => x.endsWith(".response.json"))) {
    const id = n.replace(/\.response\.json$/, "");
    const src = path.join(approverDir, n);
    if (seen.has(n) || !fs.existsSync(path.join(proxyDir, id + ".request.json"))) continue;
    try { fs.writeFileSync(path.join(proxyDir, n), fs.readFileSync(src), { mode: 0o600 }); seen.add(n); } catch {}
  }
}, 100);

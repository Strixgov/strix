#!/usr/bin/env node
// Human-approver stand-in (separate OS identity). Uses @strixgov/guard's own approveSigned (signs the exact
// request bytes), then submits request+signed response to the authorizer so a payload-bound token can be minted.
// In a real deployment a person types the passphrase at a TTY; here a 0400 file stands in. Test approver only.
import fs from "node:fs";
import path from "node:path";
import { approveSigned, createApproverKey, readApproverPublic } from "@strixgov/guard";
import { call } from "./lib.mjs";
const [cmd, home, ...rest] = process.argv.slice(2);
process.env.STRIX_GUARD_HOME = home;
const passFile = path.join(home, "passphrase");
if (cmd === "init") {
  const pub = await createApproverKey({ passphrase: fs.readFileSync(passFile, "utf8").trim(), label: "synthetic-approver", force: true });
  fs.writeFileSync(path.join(home, "approver-public.json"), JSON.stringify(pub), { mode: 0o644 });
} else if (cmd === "approve") {
  const [requestId, registerSock] = rest;
  const reqPath = path.join(home, "approvals", `${requestId}.request.json`);
  const requestText = fs.readFileSync(reqPath, "utf8");
  const r = await approveSigned(requestId, { io: { isTty: true, confirm: async () => true, secret: async () => fs.readFileSync(passFile, "utf8").trim(), print: () => {} } });
  fs.chmodSync(r.responsePath, 0o640);
  const response = JSON.parse(fs.readFileSync(r.responsePath, "utf8"));
  const reg = await call(registerSock, { op: "register", requestText, response });
  console.log(JSON.stringify({ requestId, signed: true, registered: reg }));
} else if (cmd === "pending") {
  const dir = path.join(home, "approvals");
  console.log(fs.readdirSync(dir).filter((n) => n.endsWith(".request.json")).map((n) => n.replace(".request.json", "")).join("\n"));
} else { console.error("usage: init|approve|pending"); process.exit(2); }

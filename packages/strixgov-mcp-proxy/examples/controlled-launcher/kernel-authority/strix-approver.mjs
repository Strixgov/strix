#!/usr/bin/env node
// STRIX APPROVER TOOL (scratch identity). One OS user runs this per approver; the private key is generated HERE
// and never leaves this user's directory. It does exactly what an approver's own client does:
//   1. keygen   - make an Ed25519 key; publish only the PUBLIC JWK (the operator registers it).
//   2. info     - read what is being approved (decision, frozen params, hash the signature will cover).
//   3. approve  - the console-approval act (DEV STAND-IN for a console session, per-approver secret).
//   4. sign     - sign an SE v2 approval event over the decision AS IT NOW STANDS with the OWN key and submit it
//                 to the real ingest endpoint (HMAC with the service secret, as the route requires).
// The canonical payload below is a SECOND implementation of buildApprovalCanonicalPayload (13 ordered fields,
// JSON.stringify). tests/authority/strix-approver-parity.test.ts pins byte equality with the real builder, and the
// kernel's ingest re-derives and verifies every signature, so divergence is a refusal, never a silent accept.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const [cmd, dir, ...rest] = process.argv.slice(2);
const flag = (n) => { const i = rest.indexOf("--" + n); return i === -1 ? undefined : rest[i + 1]; };
const out = (o) => console.log(JSON.stringify(o));

if (cmd === "keygen") {
  const principal = flag("principal");
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,127}$/.test(principal ?? "")) { out({ ok: false, error: "BAD_PRINCIPAL" }); process.exit(2); }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ type: "spki", format: "der" });
  const kid = `${principal}-key-${crypto.randomUUID()}`;
  const jwk = { kty: "OKP", crv: "Ed25519", x: spki.subarray(spki.length - 32).toString("base64url"), kid };
  fs.writeFileSync(path.join(dir, "private.key"), privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"), { mode: 0o400 });
  fs.writeFileSync(path.join(dir, "identity.json"), JSON.stringify({ principal, kid }), { mode: 0o644 });
  fs.writeFileSync(path.join(dir, "public.jwk.json"), JSON.stringify({ principal, jwk }), { mode: 0o644 });
  out({ ok: true, principal, kid });
  process.exit(0);
}

const SECRET = process.env.STRIX_APPROVER_SECRET, HMAC_KEY = process.env.STRIX_INGEST_HMAC_KEY;
delete process.env.STRIX_APPROVER_SECRET; delete process.env.STRIX_INGEST_HMAC_KEY;
const id = JSON.parse(fs.readFileSync(path.join(dir, "identity.json"), "utf8"));
const baseUrl = flag("base"), tenant = flag("tenant"), decisionId = flag("decision");
const H = { "x-dev-approver-id": id.principal, "x-dev-approver-secret": SECRET ?? "" };
const info = async () => { const r = await fetch(`${baseUrl}/dev/decision/${encodeURIComponent(decisionId)}`, { headers: H }); return { status: r.status, body: await r.json().catch(() => ({})) }; };

if (cmd === "info") { const i = await info(); out({ ok: i.status === 200, ...i.body }); process.exit(i.status === 200 ? 0 : 1); }

if (cmd === "approve") {
  const expect = flag("expect-payload"); const i = await info();
  if (i.status !== 200) { out({ ok: false, error: "NO_DECISION" }); process.exit(1); }
  if (expect && !JSON.stringify(i.body.actionParams).includes(expect)) { out({ ok: false, error: "REFUSED_NOT_WHAT_I_WAS_ASKED_TO_APPROVE" }); process.exit(1); }
  const r = await fetch(`${baseUrl}/dev/console-approve/${encodeURIComponent(decisionId)}`, { method: "POST", headers: H });
  out({ ok: r.status === 200, http: r.status, principal: id.principal }); process.exit(r.status === 200 ? 0 : 1);
}

if (cmd === "sign") {
  const expect = flag("expect-payload"); const i = await info();
  if (i.status !== 200) { out({ ok: false, error: "NO_DECISION" }); process.exit(1); }
  if (expect && !JSON.stringify(i.body.actionParams).includes(expect)) { out({ ok: false, error: "REFUSED_NOT_WHAT_I_WAS_ASKED_TO_APPROVE" }); process.exit(1); }
  const seq = flag("seq") !== undefined ? Number(flag("seq")) : i.body.nextSequence;
  const prev = seq === 0 ? null : (flag("prev") ?? i.body.previousPayloadHash);
  const kid = flag("use-kid") ?? id.kid; // `use-kid` exists only so a test can present a forged identity
  const evidenceHash = flag("evidence-hash") ?? i.body.evidenceHash;
  const approvalRequestId = flag("request-id") ?? i.body.approvalRequestId;
  const chain = crypto.createHash("sha256").update(prev === null ? `origin:${approvalRequestId}` : prev).digest("hex");
  const f = { approvalSchemaVersion: "2", approvalRequestId, evidenceHash, sequenceNumber: seq, approverPrincipalId: flag("as-principal") ?? id.principal, approverPrincipalType: "OPERATOR", keyType: "SESSION", keyId: kid, channel: "IN_BAND", stepUpPerformedAt: null, occurredAt: new Date().toISOString(), approvalChainHash: chain, tenantId: tenant };
  const canonical = JSON.stringify({ approvalSchemaVersion: f.approvalSchemaVersion, approvalRequestId: f.approvalRequestId, evidenceHash: f.evidenceHash, sequenceNumber: f.sequenceNumber, approverPrincipalId: f.approverPrincipalId, approverPrincipalType: f.approverPrincipalType, keyType: f.keyType, keyId: f.keyId, channel: f.channel, stepUpPerformedAt: f.stepUpPerformedAt, occurredAt: f.occurredAt, approvalChainHash: f.approvalChainHash, tenantId: f.tenantId });
  const key = crypto.createPrivateKey({ key: Buffer.from(fs.readFileSync(flag("key-file") ?? path.join(dir, "private.key"), "utf8").trim(), "base64"), format: "der", type: "pkcs8" });
  const signature = crypto.sign(null, Buffer.from(canonical, "utf8"), key).toString("base64url");
  const payloadHash = crypto.createHash("sha256").update(Buffer.from(canonical, "utf8")).digest("hex");
  const body = JSON.stringify({ records: [{ ...f, approvalSignature: signature }] });
  const r = await fetch(`${baseUrl}/api/v1/approval-events/ingest`, { method: "POST", headers: { "content-type": "application/json", "x-strix-signature": crypto.createHmac("sha256", HMAC_KEY ?? "").update(body).digest("hex") }, body });
  const j = await r.json().catch(() => ({}));
  out({ ok: r.status === 200 && j.inserted === 1, http: r.status, outcome: j.results?.[0]?.ingest_outcome, payloadHash, seq, principal: id.principal });
  process.exit(0);
}
out({ ok: false, error: "UNKNOWN_COMMAND" }); process.exit(2);

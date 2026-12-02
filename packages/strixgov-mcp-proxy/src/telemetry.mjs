/**
 * OpenTelemetry export: one OTLP/HTTP JSON span per signed authorization
 * receipt and one per execution outcome, so decisions show up in the tracing
 * backend a team already runs (Grafana, Datadog, Honeycomb, Jaeger…).
 *
 * Spans carry identifiers and hashes only: receipt/outcome id, capability,
 * decision, risk, execution status, invocation and result hashes, key id.
 * Never arguments, results, or credentials. The receipt remains the
 * evidence; the span is a convenience copy that points at it, and a
 * collector outage never affects a call (export failures are audited and
 * dropped, with a 3 s timeout, no retry, and a bounded in-flight queue).
 *
 * No SDK dependency: the OTLP JSON body is built here.
 */

import crypto from "node:crypto";

const MAX_IN_FLIGHT = 50;

export function validateTelemetry(t, where = "telemetry") {
  if (!t || typeof t !== "object" || Array.isArray(t)) throw new Error(`${where} must be an object`);
  const extra = Object.keys(t).filter((k) => !["otlpEndpoint", "serviceName", "headers"].includes(k));
  if (extra.length) throw new Error(`${where} has unknown key(s): ${extra.join(", ")}`);
  let u;
  try { u = new URL(t.otlpEndpoint); } catch { throw new Error(`${where}.otlpEndpoint must be a URL`); }
  const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && loopback)) {
    throw new Error(`${where}.otlpEndpoint must be https (plain http only for a loopback host)`);
  }
  if (u.username || u.password) throw new Error(`${where}.otlpEndpoint must not carry credentials; use headers`);
  if (t.serviceName !== undefined && (typeof t.serviceName !== "string" || !t.serviceName)) {
    throw new Error(`${where}.serviceName must be a non-empty string`);
  }
  for (const [name, spec] of Object.entries(t.headers ?? {})) {
    if (!spec || typeof spec.fromEnv !== "string" || !spec.fromEnv) {
      throw new Error(`${where}.headers["${name}"] must be { "fromEnv": "VAR" }: header values are read from the environment, never the config file`);
    }
  }
  return t;
}

const toNanos = (iso) => `${BigInt(Date.parse(iso) || Date.now()) * 1_000_000n}`;
const str = (key, value) => ({ key, value: { stringValue: String(value ?? "") } });

export function createTelemetry(cfg, { env = process.env, fetchImpl = globalThis.fetch, onAudit, version = "0" } = {}) {
  if (!cfg) return null;
  validateTelemetry(cfg);
  const headers = { "content-type": "application/json" };
  for (const [name, spec] of Object.entries(cfg.headers ?? {})) {
    const v = env[spec.fromEnv];
    if (!v) throw new Error(`telemetry.headers["${name}"]: environment variable ${spec.fromEnv} is not set`);
    headers[name] = v;
  }
  const endpoint = cfg.otlpEndpoint.replace(/\/+$/, "").endsWith("/v1/traces")
    ? cfg.otlpEndpoint
    : `${cfg.otlpEndpoint.replace(/\/+$/, "")}/v1/traces`;
  let inFlight = 0;

  function send(span) {
    if (inFlight >= MAX_IN_FLIGHT) {
      onAudit?.({ kind: "telemetry.dropped", detail: { reason: "queue_full" } });
      return;
    }
    inFlight += 1;
    const body = JSON.stringify({
      resourceSpans: [{
        resource: { attributes: [str("service.name", cfg.serviceName ?? "strix-mcp-proxy"), str("service.version", version)] },
        scopeSpans: [{ scope: { name: "@strixgov/mcp-proxy" }, spans: [span] }],
      }],
    });
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 3000);
    // redirect: "manual" — a redirect would carry the span body and the API-key header to another origin.
    fetchImpl(endpoint, { method: "POST", headers, body, signal: ctl.signal, redirect: "manual" })
      .then((res) => {
        if (res.status >= 300) onAudit?.({ kind: "telemetry.export_failed", detail: { status: res.status } });
        return res.body?.cancel?.();
      })
      .catch((err) => onAudit?.({ kind: "telemetry.export_failed", detail: { message: String(err?.name ?? "error") } }))
      .finally(() => { clearTimeout(timer); inFlight -= 1; });
  }

  const span = (name, startIso, endIso, attrs, isError) => ({
    traceId: crypto.randomBytes(16).toString("hex"),
    spanId: crypto.randomBytes(8).toString("hex"),
    name,
    kind: 3, // CLIENT
    startTimeUnixNano: toNanos(startIso),
    endTimeUnixNano: toNanos(endIso ?? startIso),
    attributes: attrs,
    status: { code: isError ? 2 : 1 },
  });

  return {
    receipt(r) {
      send(span(`mcp.authorize ${r.action ?? r.capabilityId}`, r.timestamp, r.timestamp, [
        str("strix.receipt.id", r.receiptId), str("strix.capability.id", r.capabilityId),
        str("strix.decision", r.decision), str("strix.risk", r.risk), str("strix.mode", r.mode),
        str("strix.invocation.hash", r.invocationHash), str("strix.evidence.hash", r.evidenceHash),
        str("strix.signing.kid", r.signingKeyId), str("strix.policy.version", r.policyVersion),
      ], r.decision === "DENY"));
    },
    outcome(o) {
      send(span(`mcp.execute ${o.action ?? o.capabilityId}`, o.completedAt, o.completedAt, [
        str("strix.outcome.id", o.outcomeId), str("strix.receipt.id", o.authorizationReceiptId),
        str("strix.capability.id", o.capabilityId), str("strix.execution.status", o.executionStatus),
        str("strix.invocation.hash", o.invocationHash), str("strix.result.hash", o.resultHash),
        str("strix.signing.kid", o.signingKeyId),
      ], o.executionStatus !== "SUCCEEDED"));
    },
  };
}

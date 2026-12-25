/**
 * Strix Traces <-> OpenTelemetry (OTLP/JSON).
 *
 * Contract: docs/architecture/strix-traces-v1.md §12. Pure: no fs, network, clock.
 *
 * EXPORT (traceToOtlp). A copy for observability tools. The spans are NOT signed
 * and an exported verdict is a label, not proof; every span says so. Times come
 * only from fields inside the records' signed bytes. A record without one gets
 * no span and is counted. Tenant ids, actor ids and outcome fields are not exported.
 *
 * IMPORT (readOtelContext). Spans from an agent framework, shown beside a trace
 * as unsigned context. They are never a member: no verdict, no effect on
 * status, links, stages or authorization. Only the attribute names below are
 * kept; prompts, messages, tool arguments and results are dropped and counted.
 *
 * GenAI attribute names follow the OpenTelemetry GenAI semantic conventions,
 * whose status is Development, so they may change.
 */
import { createHash } from 'node:crypto';

const hex = (s, n) => createHash('sha256').update(s).digest('hex').slice(0, n);
const RFC3339 = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z$/;

/** RFC 3339 UTC -> nanoseconds as a decimal string, or null. */
export function toNanos(iso) {
  if (typeof iso !== 'string' || !RFC3339.test(iso) || !Number.isFinite(Date.parse(iso))) return null;
  const frac = (/\.(\d+)Z$/.exec(iso)?.[1] ?? '').padEnd(9, '0');
  return String(BigInt(Date.parse(iso.replace(/\.\d+Z$/, 'Z'))) * 1_000_000n + BigInt(frac));
}

const attr = (key, v) => ({
  key,
  value:
    typeof v === 'boolean' ? { boolValue: v } : typeof v === 'number' ? { intValue: String(v) } : Array.isArray(v) ? { arrayValue: { values: v.map((x) => ({ stringValue: String(x) })) } } : { stringValue: String(v) },
});
const attrs = (o) => Object.entries(o).filter(([, v]) => v !== null && v !== undefined && v !== '').map(([k, v]) => attr(k, v));

/**
 * @param {{ pack: object, bytes: object, out: object, members: object[] }} a  the result of verifyTrace
 * @returns an OTLP/JSON TracesData object (byte-stable for the same pack)
 */
export function traceToOtlp({ pack, bytes, out, members }) {
  // The pack's own file hashes identify what was presented, so re-exporting gives the same ids.
  const seed = 'strix-trace-otlp/1|' + Object.values(pack.files ?? {}).map((f) => f.sha256).sort().join('|');
  const traceId = hex(seed, 32);
  const spanId = (part) => hex(`${traceId}|${part}`, 16);
  const rootId = spanId('trace');
  const spans = [];
  let untimed = 0;

  const add = (part, parent, name, times, a, events) => {
    const ns = times.map(toNanos).filter((x) => x !== null).map(BigInt);
    if (ns.length === 0) {
      untimed++;
      return null;
    }
    const min = ns.reduce((x, y) => (y < x ? y : x));
    const max = ns.reduce((x, y) => (y > x ? y : x));
    const id = spanId(part);
    spans.push({
      traceId,
      spanId: id,
      parentSpanId: parent,
      name,
      kind: 1, // INTERNAL
      startTimeUnixNano: String(min),
      endTimeUnixNano: String(max),
      attributes: attrs({ ...a, 'strix.time.basis': ns.length > 1 ? 'FIRST_TO_LAST_RECORDED_TIME' : 'SINGLE_RECORDED_TIME', 'strix.verdict.basis': 'COPIED_AT_EXPORT_NOT_PROOF' }),
      ...(events?.length ? { events } : {}),
      // Span status describes the operation, and these records do not establish
      // whether it succeeded, so it stays UNSET. The verdict is an attribute.
      status: {},
    });
    return id;
  };

  members.forEach((m, i) => {
    const cls = out.authorization.find((a) => a.kind === m.kind && (m.id === undefined || a.memberId === m.id));
    const common = { 'strix.member.kind': m.kind, 'strix.member.verdict': m.verdict, 'strix.environment': m.env };
    if (m.kind === 'SWARM_RUN') {
      const p = bytes.swarmProof;
      const acts = p.actions ?? [];
      const run = p.run?.canonical?.payload ?? {};
      const runSpan = add(`m${i}`, rootId, 'invoke_workflow strix_swarm_run', [run.openedAt, ...acts.map((a) => a.canonical?.payload?.createdAt)], {
        ...common,
        'gen_ai.operation.name': 'invoke_workflow',
        'strix.record.id': m.id,
        'strix.root_decision.id': m.rootDecisionId,
        'strix.swarm.delegations': (p.delegations ?? []).length,
        'strix.swarm.actions': acts.length,
        'strix.authorization.class': cls?.class,
        'strix.authorization.reasons': cls?.reasons?.length ? cls.reasons : null,
      });
      acts.forEach((a, n) => {
        const pl = a.canonical?.payload ?? {};
        add(`m${i}.a${n}`, runSpan ?? rootId, `invoke_agent ${pl.executingAgentId ?? 'unknown'}`, [pl.createdAt], {
          'gen_ai.operation.name': 'invoke_agent',
          'gen_ai.agent.id': pl.executingAgentId,
          'strix.record.id': pl.evidenceId,
          'strix.member.kind': m.kind,
          'strix.member.verdict': m.verdict,
          'strix.delegation.depth': pl.delegationDepth,
          'strix.execution_receipt': 'PENDING',
        });
      });
    } else if (m.kind === 'AGENT_SESSION') {
      const evs = (bytes.agentSessionBundle.events ?? []).map((e) => e.payload ?? {});
      add(`m${i}`, rootId, `invoke_agent ${evs[0]?.agentId ?? 'unknown'}`, evs.map((e) => e.occurredAt), {
        ...common,
        'gen_ai.operation.name': 'invoke_agent',
        'gen_ai.agent.id': evs[0]?.agentId,
        'strix.record.id': m.sessionId,
        'strix.session.events': evs.length,
      }, evs.filter((e) => toNanos(e.occurredAt)).map((e) => ({ timeUnixNano: toNanos(e.occurredAt), name: 'strix.navigation', attributes: attrs({ 'strix.navigation.action': e.action, 'strix.navigation.step': e.stepIndex }) })));
    } else if (m.kind === 'DISCLOSURE_COMMITMENT') {
      const p = bytes.disclosureBundle.commitment.payload;
      add(`m${i}`, rootId, 'strix.disclosure', [p.committedAt], { ...common, 'strix.record.id': p.runId, 'strix.disclosure.records': p.leafCount });
    } else if (m.kind === 'TOOL_RECEIPTS') {
      // The proxy's own spans carry the timing; these carry what the receipts establish.
      const s = m.store;
      const parent = add(`m${i}`, rootId, 'strix.tool_receipts', s.calls.map((c) => c.at), { ...common, 'strix.record.id': m.id, 'strix.tool_calls': s.counts.calls });
      s.calls.forEach((c, n) =>
        add(`m${i}.c${n}`, parent ?? rootId, `execute_tool ${c.capability}`, [c.at], {
          'gen_ai.operation.name': 'execute_tool',
          'gen_ai.tool.name': c.capability,
          'strix.receipt.id': c.receiptId,
          'strix.decision': c.decision,
          'strix.risk': c.risk,
          'strix.execution.status': c.outcome,
          'strix.member.kind': m.kind,
          'strix.member.verdict': c.verdict,
          'error.type': c.errorCode,
        }),
      );
    } else {
      // A decision or Academy record. Only a terminal Academy record is an execution.
      const f = m.kind === 'EVIDENCE_RECORD' ? (bytes.evidenceRecord.fields ?? bytes.evidenceRecord) : {};
      const cap = m.cap || f.capabilityId || 'unknown';
      add(`m${i}`, rootId, m.terminal ? `execute_tool ${cap}` : `strix.record ${cap}`, [m.createdAt ?? f.createdAt], {
        ...common,
        'gen_ai.operation.name': m.terminal ? 'execute_tool' : null,
        'gen_ai.tool.name': m.terminal ? cap : null,
        'strix.capability.id': cap,
        'strix.record.id': m.id,
        'strix.authorization.class': cls?.class,
        'strix.authorization.reasons': cls?.reasons?.length ? cls.reasons : null,
      });
    }
  });

  if (spans.length) {
    const t = (k, f) => spans.map((s) => BigInt(s[k])).reduce(f);
    spans.unshift({
      traceId,
      spanId: rootId,
      parentSpanId: '',
      name: 'strix.trace',
      kind: 1,
      startTimeUnixNano: String(t('startTimeUnixNano', (a, b) => (b < a ? b : a))),
      endTimeUnixNano: String(t('endTimeUnixNano', (a, b) => (b > a ? b : a))),
      attributes: attrs({
        'strix.trace.completeness': out.completeness,
        'strix.trace.gaps': out.gapCodes,
        'strix.trace.members': members.length,
        'strix.trace.contradicted_links': out.links.filter((l) => l.state === 'CONTRADICTED').length,
        'strix.trace.records_without_time': untimed,
        'strix.time.basis': 'SPAN_OF_CHILDREN',
        'strix.verdict.basis': 'COPIED_AT_EXPORT_NOT_PROOF',
      }),
      status: {},
    });
  }
  return {
    resourceSpans: spans.length
      ? [{ resource: { attributes: attrs({ 'service.name': 'strix-trace-export' }) }, scopeSpans: [{ scope: { name: 'strix.trace-export', version: '1' }, spans }] }]
      : [],
  };
}

// ── import ─────────────────────────────────────────────────────────────────
const KEEP_TEXT = ['error.type', 'gen_ai.agent.id', 'gen_ai.agent.name', 'gen_ai.operation.name', 'gen_ai.provider.name', 'gen_ai.request.model', 'gen_ai.response.model', 'gen_ai.tool.call.id', 'gen_ai.tool.name', 'gen_ai.tool.type'];
const KEEP_INT = ['gen_ai.usage.input_tokens', 'gen_ai.usage.output_tokens'];
export const OTEL_MAX_SPANS = 1000;
const list = (x) => (Array.isArray(x) ? x : []);
const nanos = (x) => ((typeof x === 'string' && /^\d{1,20}$/.test(x)) || (Number.isSafeInteger(x) && x >= 0) ? BigInt(x) : null);
const iso = (ns) => {
  const d = new Date(Number(ns / 1_000_000n));
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
};

/**
 * Read one OTLP/JSON document as unsigned context.
 * `recordIds` is the Set of ids of presented records: a span may CLAIM one through the
 * `strix.evidence.id` or `strix.receipt.id` attribute, and the claim is reported as a claim.
 */
export function readOtelContext(doc, recordIds) {
  const r = { source: 'OTLP_JSON', signed: false, spans: [], spanCount: 0, unreadableSpans: 0, notShown: 0, droppedAttributes: 0, toolCallsWithoutRecord: 0 };
  const missingReceipts = new Set();
  for (const rs of list(doc?.resourceSpans))
    for (const ss of list(rs?.scopeSpans))
      for (const s of list(ss?.spans)) {
        r.spanCount++;
        const a = nanos(s?.startTimeUnixNano);
        const b = nanos(s?.endTimeUnixNano);
        const okId = (x, n) => typeof x === 'string' && x.length === n && /^[0-9a-f]+$/i.test(x) && !/^0+$/.test(x);
        if (a === null || b === null || b < a || a === 0n || !iso(a) || !iso(b) || !okId(s.traceId, 32) || !okId(s.spanId, 16)) {
          r.unreadableSpans++;
          continue;
        }
        const kept = {};
        let claims = null;
        let receipt = null;
        for (const at of list(s.attributes)) {
          const v = at?.value ?? {};
          const text = typeof v.stringValue === 'string' && v.stringValue.length > 0 && v.stringValue.length <= 128 ? v.stringValue : null;
          const int = nanos(v.intValue);
          if (KEEP_TEXT.includes(at?.key) && text !== null) kept[at.key] = text;
          else if (KEEP_INT.includes(at?.key) && int !== null) kept[at.key] = String(int);
          else if (at?.key === 'strix.evidence.id' && text !== null) [claims, receipt] = [text, null];
          else if (at?.key === 'strix.receipt.id' && text !== null) claims = receipt = text;
          else r.droppedAttributes++;
        }
        const found = claims !== null && recordIds.has(claims);
        // The proxy writes a receipt id on the call's span and on its outcome's span: one call.
        const already = receipt !== null && missingReceipts.has(receipt);
        if (!found && !already && (receipt !== null || kept['gen_ai.operation.name'] === 'execute_tool')) r.toolCallsWithoutRecord++;
        if (!found && receipt !== null) missingReceipts.add(receipt);
        if (r.spans.length >= OTEL_MAX_SPANS) {
          r.notShown++;
          continue;
        }
        r.spans.push({
          spanId: s.spanId.toLowerCase(),
          startedAt: iso(a),
          endedAt: iso(b),
          attributes: Object.fromEntries(Object.entries(kept).sort(([x], [y]) => (x < y ? -1 : 1))),
          claimsRecord: claims,
          claimedRecordPresented: found,
        });
      }
  r.spans.sort((x, y) => (x.startedAt < y.startedAt ? -1 : x.startedAt > y.startedAt ? 1 : x.spanId < y.spanId ? -1 : x.spanId > y.spanId ? 1 : 0));
  return r;
}

/**
 * A copy of an OTLP/JSON document holding only what the reader above uses. Raw
 * telemetry can hold prompts and results; none of that belongs in a pack.
 */
export function reduceOtlp(doc) {
  const keep = new Set([...KEEP_TEXT, ...KEEP_INT, 'strix.evidence.id', 'strix.receipt.id']);
  // Only values the reader would show. Anything else becomes undefined and is not written.
  const hexOrNone = (x, n) => (typeof x === 'string' && x.length === n && /^[0-9a-f]+$/i.test(x) ? x : undefined);
  const number = (x) => nanos(x)?.toString();
  const short = (x) => (typeof x === 'string' && x.length <= 128 ? x : undefined);
  const spans = list(doc?.resourceSpans)
    .flatMap((r) => list(r?.scopeSpans))
    .flatMap((s) => list(s?.spans))
    .map((s) => ({
      traceId: hexOrNone(s?.traceId, 32),
      spanId: hexOrNone(s?.spanId, 16),
      startTimeUnixNano: number(s?.startTimeUnixNano),
      endTimeUnixNano: number(s?.endTimeUnixNano),
      attributes: list(s?.attributes)
        .filter((a) => keep.has(a?.key))
        .map((a) => ({ key: a.key, value: KEEP_INT.includes(a.key) ? { intValue: number(a.value?.intValue) } : { stringValue: short(a.value?.stringValue) } })),
    }));
  return { resourceSpans: [{ scopeSpans: [{ spans }] }] };
}

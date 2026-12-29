/**
 * Hide personal data in tool results before the agent sees them.
 *
 * Two ways to find it, because neither is enough alone:
 *   - `fields`: names the operator lists ("name", "date_of_birth"). The whole
 *     value is hidden, wherever that name appears in a JSON result.
 *   - `formats`: values with a recognisable shape (email, phone, US social
 *     security number, payment card), in any text.
 *
 * It cannot find a person's name in a sentence, or a listed field in text that
 * is not JSON. That case is reported (`result.fields_not_checked`), not hidden.
 * Reports carry kinds and counts, never the data or where it was.
 */

const FORMATS = {
  email: { re: /[\p{L}\p{N}._%+'-]{1,64}@[\p{L}\p{N}-]{1,63}(?:\.[\p{L}\p{N}-]{1,63}){1,5}/gu },
  us_ssn: { re: /(?<![\d-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])/g },
  payment_card: { re: /(?<![\d-])[2-6]\d{3}(?:[ -]?\d){9,15}(?![\d-])/g, check: luhn },
  phone: { re: /(?<![\w+])(?:\+\d{1,3}[ .-]?(?:\(\d{1,4}\)[ .-]?)?\d(?:[ .-]?\d){6,12}|(?:1[ .-])?(?:\(\d{3}\) ?|\d{3}[ .-])\d{3}[ .-]\d{4})(?![\w-])/g },
};
export const PERSONAL_DATA_FORMATS = Object.freeze(Object.keys(FORMATS));
export const PERSONAL_DATA_MODES = Object.freeze(["redact", "warn"]);

const ITEM_KEYS = new Set(["type", "text", "title", "description", "name", "uri", "resource", "mimeType"]);
const PROTOCOL_KEYS = new Set(["structuredContent", "toolResult", "_meta", "isError", "annotations"]);
const MAX_DEPTH = 32;
const MAX_NODES = 100_000;
const MAX_TEXT = 5_000_000;

function luhn(text) {
  let sum = 0;
  const digits = text.replace(/\D/g, "");
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1 && (d *= 2) > 9) d -= 9;
    sum += d;
  }
  return digits.length >= 13 && digits.length <= 19 && sum % 10 === 0;
}

/** "dateOfBirth", "date_of_birth" and "Date of Birth" are one field. */
const fieldKey = (name) => name.toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");

class TooMuch extends Error {}

// JSON.parse would round numbers such as 12345678901234567890. Numbers that do
// not survive the trip are carried through as marked strings.
const NUM = /"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
const parseExact = (text) => JSON.parse(text.replace(NUM, (t) => (t[0] === '"' || String(Number(t)) === t ? t : `"\uE000${t}\uE001"`)));
const printExact = (value, indent) => JSON.stringify(value, null, indent).replace(/"\uE000(-?[\d.eE+-]+)\uE001"/g, "$1");

function parseContainer(text) {
  if (!/^\s*[[{]/.test(text)) return undefined;
  try { return parseExact(text); } catch { return undefined; }
}

/** Validate the setting. Throws on anything unknown: a typo must not switch protection off. */
export function compilePersonalData(spec) {
  if (spec === undefined || spec === null || spec === false) return null;
  if (typeof spec !== "object" || Array.isArray(spec)) throw new TypeError("personalData must be an object");
  for (const k of Object.keys(spec)) {
    if (!["mode", "fields", "formats"].includes(k)) throw new TypeError(`personalData.${k} is not a known setting (expected mode, fields, formats)`);
  }
  const { mode = "redact", fields = [], formats = PERSONAL_DATA_FORMATS } = spec;
  if (!PERSONAL_DATA_MODES.includes(mode)) throw new TypeError(`personalData.mode must be one of ${PERSONAL_DATA_MODES.join(", ")}`);
  if (!Array.isArray(fields) || fields.some((f) => typeof f !== "string" || !fieldKey(f))) throw new TypeError("personalData.fields must be a list of field names");
  if (!Array.isArray(formats) || formats.some((f) => !PERSONAL_DATA_FORMATS.includes(f))) throw new TypeError(`personalData.formats must be a list from: ${PERSONAL_DATA_FORMATS.join(", ")}`);
  if (fields.length === 0 && formats.length === 0) throw new TypeError("personalData has no fields and no formats, so it would hide nothing");
  return { mode, fields: new Map(fields.map((f) => [fieldKey(f), f])), formats };
}

/** @returns null when personalData is not configured */
export function createPersonalDataFilter(spec) {
  const cfg = compilePersonalData(spec);
  if (!cfg) return null;

  function run() {
    const counts = {};
    let nodes = 0;
    let plainText = false;
    const hide = (kind) => { counts[kind] = (counts[kind] ?? 0) + 1; return `[HIDDEN:${kind}]`; };

    function formats(text) {
      let out = text;
      for (const kind of cfg.formats) {
        const { re, check } = FORMATS[kind];
        out = out.replace(re, (m) => (check && !check(m) ? m : hide(kind)));
      }
      return out;
    }
    /** A string: JSON inside it is read field by field, anything else by format. */
    function text(value, depth) {
      if (value.length > MAX_TEXT) throw new TooMuch();
      const parsed = parseContainer(value);
      if (parsed === undefined) {
        if (cfg.fields.size && value.trim()) plainText = true;
        return formats(value);
      }
      const before = JSON.stringify(counts);
      const cleaned = walk(parsed, depth + 1);
      if (JSON.stringify(counts) === before) return value; // untouched, so byte for byte the same
      return printExact(cleaned, /^\s*[[{]\s*\n( +)/.exec(value)?.[1]);
    }
    function walk(value, depth) {
      if (depth > MAX_DEPTH || ++nodes > MAX_NODES) throw new TooMuch();
      if (typeof value === "string") {
        // Inside JSON a plain string is a value, not text whose fields were missed.
        const was = plainText;
        const out = text(value, depth);
        plainText = was;
        return out;
      }
      if (typeof value === "number") {
        const s = String(value);
        const out = formats(s);
        return out === s ? value : out;
      }
      if (Array.isArray(value)) return value.map((v) => walk(v, depth + 1));
      if (value === null || typeof value !== "object") return value;
      const out = {};
      for (const [key, v] of Object.entries(value)) {
        const field = cfg.fields.get(fieldKey(key));
        let name = formats(key);
        for (let n = 2; Object.hasOwn(out, name); n++) name = `${formats(key)}#${n}`;
        Object.defineProperty(out, name, {
          value: field !== undefined && v !== null ? hide(field) : walk(v, depth + 1),
          enumerable: true, writable: true, configurable: true,
        });
      }
      return out;
    }
    /** Clean one key that is not part of MCP content, honouring the listed field names. */
    function cleanKey(out, key) {
      const field = PROTOCOL_KEYS.has(key) ? undefined : cfg.fields.get(fieldKey(key));
      out[key] = field !== undefined && out[key] !== null ? hide(field) : walk(out[key], 0);
    }
    /** One MCP content item. Its own keys ("name", "text") are protocol, not data. */
    function item(it) {
      if (it === null || typeof it !== "object") return it;
      const out = { ...it };
      if (typeof out.text === "string") out.text = text(out.text, 0);
      for (const k of ["title", "description", "name", "uri"]) if (typeof out[k] === "string") out[k] = formats(out[k]);
      if (out.resource && typeof out.resource === "object") out.resource = item(out.resource);
      // Anything outside the protocol is data. Encoded files are not decoded.
      const encoded = it.type === "image" || it.type === "audio" ? ["data", "blob"] : ["blob"];
      for (const k of Object.keys(out)) if (!ITEM_KEYS.has(k) && !encoded.includes(k)) cleanKey(out, k);
      return out;
    }
    return { counts, formats, cleanKey, item, get plainText() { return plainText; } };
  }

  return {
    mode: cfg.mode,

    /** Text outside a result, such as an error. `text` is for the client, `logText` is always cleaned. */
    checkText(value) {
      const cleaned = run().formats(value.slice(0, MAX_TEXT));
      return { text: cfg.mode === "redact" ? cleaned : value, logText: cleaned };
    },

    /** @returns {{ result: unknown, withheld: boolean, report: object[] }} */
    checkResult(tool, result) {
      if (result === null || typeof result !== "object") return { result, withheld: false, report: [] };
      const r = run();
      const out = { ...result };
      try {
        if (Array.isArray(result.content)) out.content = result.content.map(r.item);
        // Every other key too: MCP lets a server add its own.
        for (const k of Object.keys(result)) if (k !== "content" || !Array.isArray(result.content)) r.cleanKey(out, k);
      } catch (err) {
        if (!(err instanceof TooMuch)) throw err;
        const report = [{ kind: "result.personal_data_not_checked", detail: { name: tool, mode: cfg.mode, reason: "too large or deeply nested" } }];
        if (cfg.mode === "warn") return { result, withheld: false, report };
        return {
          result: { isError: true, content: [{ type: "text", text: "Result withheld by the Strix proxy: it was too large or deeply nested to check for personal data. The upstream did run the tool." }] },
          withheld: true,
          report,
        };
      }
      const report = [];
      if (Object.keys(r.counts).length) report.push({ kind: "result.personal_data", detail: { name: tool, mode: cfg.mode, counts: r.counts } });
      if (r.plainText) report.push({ kind: "result.fields_not_checked", detail: { name: tool, reason: "the result has text that is not JSON, so listed fields could not be found in it" } });
      return { result: cfg.mode === "redact" ? out : result, withheld: false, report };
    },
  };
}

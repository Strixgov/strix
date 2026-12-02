/**
 * Content guard: credential scanning of tool arguments and results, and
 * argument rules. Both are checks on what a call CARRIES, which the policy
 * engine (capability and risk class only) does not see.
 *
 * Secret scanning
 *   - Arguments, outbound (client -> upstream). Mode `block` refuses a call
 *     whose arguments contain a credential-shaped string, before the
 *     upstream is contacted, with a signed DENY (reason SECRET_IN_ARGUMENTS).
 *     `warn` reports and allows. `off` disables. Default: `block`.
 *   - Results, inbound (upstream -> client). Mode `redact` replaces matches
 *     with `[REDACTED:<pattern>]` before the client sees them; `warn` reports
 *     only; `off` disables. Default: `warn`, because silently rewriting a
 *     tool's output can break a legitimate workflow (a secrets-manager tool
 *     is supposed to return a secret) and the operator should choose that.
 *   - The patterns are high-precision credential FORMATS (cloud, source host,
 *     chat, payment, AI-provider keys, private-key blocks, JWTs). This is not
 *     a data-loss-prevention product: it does not find a password in prose,
 *     a card number, personal data, or a secret in a format not listed. A
 *     clean scan means "no listed format found", never "no secret present".
 *   - The matched text is never returned, logged or placed in a receipt;
 *     findings carry the pattern name and the JSON path only.
 *   - Fail closed: a value too deep or too large to scan completely is
 *     reported as `scan_limit_exceeded`, which `block` treats as a finding.
 *
 * Argument rules (`argumentRules`)
 *   Per tool name (or `*` for every tool), a list of constraints on the call's
 *   arguments. A violated rule refuses the call with a signed DENY (reason
 *   ARGUMENT_RULE_VIOLATION). Rules can only make a call stricter: they never
 *   turn a policy DENY or approval requirement into a pass.
 *   Rule fields: `path` (dot path into the arguments) plus exactly one of
 *   `required`, `max`, `min`, `maxLength`, `in` (array), `pattern` (regex the
 *   value must match), `notPattern` (regex it must not match), `withinPath`
 *   (the string is a filesystem path that, once normalized, stays inside the
 *   given directory; `..` escapes and backslash tricks are refused).
 *   A rule on a path that is absent passes, except `required`.
 */

import path from "node:path";

export const SECRET_IN_ARGUMENTS = "SECRET_IN_ARGUMENTS";
export const ARGUMENT_RULE_VIOLATION = "ARGUMENT_RULE_VIOLATION";
export const ARGUMENT_MODES = Object.freeze(["block", "warn", "off"]);
export const RESULT_MODES = Object.freeze(["redact", "block", "warn", "off"]);

const MAX_DEPTH = 32;
const MAX_NODES = 10_000;
const MAX_STRING_CHARS = 1_000_000;
const MIN_KNOWN_SECRET = 10;

/** Credential formats. Each is anchored on a distinctive prefix or block marker. */
export const SECRET_PATTERNS = Object.freeze([
  // Leading boundary: no adjacent letter or digit (an underscore or hyphen before a key is a delimiter, so
  // `TOKEN_ghp_...` and `secret_AKIA...` are found). Patterns with an open-ended class also exclude `_` and
  // `-` before the prefix, so only one match can start per run of token characters (linear time).
  { name: "aws_access_key_id", re: /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/g },
  { name: "github_token", re: /(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{36,}/g },
  { name: "github_fine_grained_token", re: /(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{50,}/g },
  { name: "gitlab_token", re: /(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20,}/g },
  { name: "slack_token", re: /(?<![A-Za-z0-9_-])xox[abprs]-[A-Za-z0-9-]{10,}/g },
  { name: "stripe_key", re: /(?<![A-Za-z0-9])[sr]k_(?:live|test)_[A-Za-z0-9]{16,}/g },
  { name: "stripe_webhook_secret", re: /(?<![A-Za-z0-9])whsec_[A-Za-z0-9]{24,}/g },
  { name: "google_api_key", re: /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}/g },
  { name: "google_oauth_token", re: /(?<![A-Za-z0-9_-])ya29\.[A-Za-z0-9_-]{20,}/g },
  { name: "anthropic_api_key", re: /(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}/g },
  { name: "openai_api_key", re: /(?<![A-Za-z0-9_-])sk-(?:proj-|svcacct-)[A-Za-z0-9_-]{32,}|(?<![A-Za-z0-9_-])sk-[A-Za-z0-9]{48}(?![A-Za-z0-9])/g },
  { name: "huggingface_token", re: /(?<![A-Za-z0-9])hf_[A-Za-z0-9]{34,}/g },
  { name: "sendgrid_key", re: /(?<![A-Za-z0-9_-])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g },
  { name: "npm_token", re: /(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])/g },
  // From the BEGIN line through the END line; with no END line, to the end of the text, so key material
  // is never left behind a redacted header.
  { name: "private_key_block", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----|$)/g },
  { name: "jwt", re: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g },
  // scheme://user:password@host, the form database and broker URLs take.
  { name: "url_with_password", re: /(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:\/@]{1,100}:[^\s@\/]{3,200}@/g },
]);

// ─── secret scanning ───────────────────────────────────────────────────────

// ANSI CSI / OSC escape sequences, other C0/C1 controls except tab, newline and carriage return, and Unicode
// bidirectional overrides and isolates (the "Trojan Source" characters), which can make text read differently
// to a person than to a model.
const ANSI = /\u001b\[[0-?]*[ -/]*[@-~]|\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)|\u009b[0-?]*[ -/]*[@-~]/g;
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g;

export function stripControl(text) {
  if (typeof text !== "string") return text;
  return text.replace(ANSI, "").replace(CONTROL, "");
}

/**
 * Forms of a string a credential can hide in: the text itself, a form compatibility-normalised (fullwidth
 * letters become ASCII) with every Unicode format character (zero-width space and joiner, soft hyphen, bidi
 * marks) and control character removed, and a best-effort percent-decoded form. Used to FIND a credential.
 * Not covered, and stated in the README: base64, hex, reversed or homoglyph-substituted keys.
 */
function formsOf(text) {
  const forms = [text];
  const base = stripControl(text).normalize("NFKC").replace(/\p{Cf}/gu, "");
  if (base !== text) forms.push(base);
  if (base.includes("%")) {
    try {
      const decoded = decodeURIComponent(base);
      if (decoded !== base) forms.push(decoded);
    } catch { /* not valid percent-encoding */ }
  }
  return forms;
}

function allPatterns(extra) {
  return extra && extra.length ? [...extra, ...SECRET_PATTERNS] : SECRET_PATTERNS;
}

/** Pattern names found in one string (in any detection form). Never returns the matched text. */
function patternsIn(text, extra) {
  const found = new Set();
  const patterns = allPatterns(extra);
  for (const form of formsOf(text)) {
    for (const { name, re } of patterns) {
      re.lastIndex = 0;
      if (re.test(form)) found.add(name);
      re.lastIndex = 0;
    }
  }
  return [...found];
}

/**
 * Walk a JSON value and report every credential-shaped string.
 * A credential cut in two and spread over adjacent strings is invisible to a per-string scan, so the
 * concatenation of every string is scanned too; those findings carry the path "(split across fields)".
 * @param {unknown} value
 * @param {Array<{name: string, re: RegExp}>} [extra] additional patterns (exact upstream credentials)
 * @returns {{ findings: Array<{ pattern: string, path: string }>, complete: boolean }}
 */
export function scanValue(value, extra) {
  const findings = [];
  const strings = [];
  let nodes = 0;
  let complete = true;
  const walk = (v, p, depth) => {
    if (nodes++ > MAX_NODES || depth > MAX_DEPTH) {
      complete = false;
      return;
    }
    if (typeof v === "string") {
      if (v.length > MAX_STRING_CHARS) {
        complete = false;
        return;
      }
      strings.push(v);
      for (const name of patternsIn(v, extra)) findings.push({ pattern: name, path: p || "$" });
    } else if (Array.isArray(v)) {
      v.forEach((item, i) => walk(item, `${p}[${i}]`, depth + 1));
    } else if (v && typeof v === "object") {
      for (const [k, item] of Object.entries(v)) {
        // Keys can carry a credential too (a map keyed by token); a key that does never appears in a path.
        const keyHits = patternsIn(k, extra);
        for (const name of keyHits) findings.push({ pattern: name, path: p ? `${p}.<key>` : "<key>" });
        walk(item, p ? `${p}.${keyHits.length ? "<key>" : k}` : keyHits.length ? "<key>" : k, depth + 1);
      }
    }
  };
  walk(value, "", 0);
  if (strings.length > 1) {
    const have = new Set(findings.map((f) => f.pattern));
    // Two joins: every string, and only the longer ones (short structural strings such as "text" or
    // "type" sit between the pieces of a result's content items and would break a joined credential).
    for (const group of [strings, strings.filter((x) => x.length >= 8)]) {
      if (group.length < 2) continue;
      const joined = group.join("");
      if (joined.length > MAX_STRING_CHARS) {
        complete = false;
        continue;
      }
      for (const name of patternsIn(joined, extra)) {
        if (!have.has(name)) {
          have.add(name);
          findings.push({ pattern: name, path: SPLIT_PATH });
        }
      }
    }
  }
  return { findings, complete };
}

export const SPLIT_PATH = "(split across fields)";

function applyPatterns(text, extra, patterns) {
  let out = text;
  let count = 0;
  for (const { name, re } of allPatterns(extra)) {
    re.lastIndex = 0;
    out = out.replace(re, () => {
      patterns.add(name);
      count += 1;
      return `[REDACTED:${name}]`;
    });
    re.lastIndex = 0;
  }
  return { text: out, count };
}

/**
 * Replace every credential-shaped substring in a string. A credential that only appears once control and
 * format characters are removed (or after percent-decoding) is redacted in that cleaned form, so the
 * returned text never still holds it.
 */
export function redactText(text, extra) {
  const patterns = new Set();
  let { text: out, count } = applyPatterns(text, extra, patterns);
  for (let round = 0; round < 3 && patternsIn(out, extra).length > 0; round += 1) {
    let progressed = false;
    for (const form of formsOf(out).slice(1)) {
      const r = applyPatterns(form, extra, patterns);
      if (r.count > 0) {
        out = r.text;
        count += r.count;
        progressed = true;
        break;
      }
    }
    if (!progressed) break;
  }
  return { text: out, patterns: [...patterns], count };
}

/**
 * Deep copy of a JSON value with credential-shaped substrings redacted.
 * Used so a receipt or audit event never carries the credential.
 */
export function redactValue(value, extra) {
  const patterns = new Set();
  let count = 0;
  let complete = true;
  let nodes = 0;
  const walk = (v, depth) => {
    if (nodes++ > MAX_NODES || depth > MAX_DEPTH) {
      // Never hand back what was not scanned: it may hold the credential.
      complete = false;
      return "[UNSCANNED:limit]";
    }
    if (typeof v === "string") {
      if (v.length > MAX_STRING_CHARS) {
        complete = false;
        return "[UNSCANNED:string-too-large]";
      }
      const r = redactText(v, extra);
      r.patterns.forEach((n) => patterns.add(n));
      count += r.count;
      return r.text;
    }
    if (Array.isArray(v)) return v.map((x) => walk(x, depth + 1));
    if (v && typeof v === "object") {
      const out = {};
      for (const [k, item] of Object.entries(v)) {
        const rk = redactText(k, extra);
        rk.patterns.forEach((n) => patterns.add(n));
        count += rk.count;
        let key = rk.text;
        // Two redacted keys must not overwrite each other, and `__proto__` must stay an own key.
        for (let n = 2; Object.prototype.hasOwnProperty.call(out, key); n += 1) key = `${rk.text}#${n}`;
        Object.defineProperty(out, key, { value: walk(item, depth + 1), enumerable: true, writable: true, configurable: true });
      }
      return out;
    }
    return v;
  };
  const value2 = walk(value, 0);
  return { value: value2, patterns: [...patterns], count, complete };
}

// ─── argument rules ────────────────────────────────────────────────────────

const RULE_KINDS = ["required", "max", "min", "maxLength", "in", "pattern", "notPattern", "withinPath"];
const REGEX_INPUT_CAP = 1_000;
// A group that holds a quantifier and is itself quantified (`(a+)+`, `(\w+\s?)*`) can take exponential time
// on a hostile string. Refused when the rule is compiled; the length cap above bounds the rest.
// Also refused: a quantified group that contains `|` (`(a|a)*`, `(a|aa)+`, `(\w|\d)+`), where the branches
// overlap. Write it as a character class (`[ab]+`) or without the repeat. This is a heuristic, not a proof of
// safety: patterns such as `\d+\d+` still run in polynomial time.
const NESTED_QUANTIFIER = /\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]|\((?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*\)[+*{]/;

/** Validate and compile `argumentRules`. Throws with the offending location. */
export function compileArgumentRules(spec) {
  if (spec === undefined || spec === null) return new Map();
  if (typeof spec !== "object" || Array.isArray(spec)) {
    throw new TypeError("argumentRules must be an object mapping a tool name (or '*') to a list of rules");
  }
  const compiled = new Map();
  for (const [tool, rules] of Object.entries(spec)) {
    if (!Array.isArray(rules) || rules.length === 0) {
      throw new TypeError(`argumentRules["${tool}"] must be a non-empty array of rules`);
    }
    compiled.set(
      tool,
      rules.map((rule, i) => compileRule(rule, `argumentRules["${tool}"][${i}]`)),
    );
  }
  return compiled;
}

function compileRule(rule, where) {
  if (!rule || typeof rule !== "object" || Array.isArray(rule)) {
    throw new TypeError(`${where} must be an object`);
  }
  if (typeof rule.path !== "string" || rule.path === "") {
    throw new TypeError(`${where}.path must be a non-empty dot path`);
  }
  const kinds = RULE_KINDS.filter((k) => rule[k] !== undefined);
  if (kinds.length !== 1) {
    throw new TypeError(`${where} needs exactly one of ${RULE_KINDS.join(", ")} (found ${kinds.length})`);
  }
  const kind = kinds[0];
  const out = { path: rule.path, kind, segments: rule.path.split(".") };
  const v = rule[kind];
  if (kind === "required") {
    if (v !== true) throw new TypeError(`${where}.required must be true`);
  } else if (kind === "max" || kind === "min") {
    if (typeof v !== "number" || !Number.isFinite(v)) throw new TypeError(`${where}.${kind} must be a finite number`);
    out.limit = v;
  } else if (kind === "maxLength") {
    if (!Number.isInteger(v) || v < 0) throw new TypeError(`${where}.maxLength must be a non-negative integer`);
    out.limit = v;
  } else if (kind === "in") {
    if (!Array.isArray(v) || v.length === 0) throw new TypeError(`${where}.in must be a non-empty array`);
    out.allowed = v;
  } else if (kind === "pattern" || kind === "notPattern") {
    if (typeof v !== "string" || v === "") throw new TypeError(`${where}.${kind} must be a regular expression string`);
    if (v.length > REGEX_INPUT_CAP) throw new TypeError(`${where}.${kind} is longer than ${REGEX_INPUT_CAP} characters`);
    if (NESTED_QUANTIFIER.test(v)) {
      throw new TypeError(`${where}.${kind} has a repeated group that contains a quantifier or an alternation, which can take exponential time on a hostile string; rewrite it as a character class or without the nesting`);
    }
    try {
      out.re = new RegExp(v);
    } catch (err) {
      throw new TypeError(`${where}.${kind} is not a valid regular expression: ${err.message}`);
    }
  } else if (kind === "withinPath") {
    if (typeof v !== "string" || !v.startsWith("/")) {
      throw new TypeError(`${where}.withinPath must be an absolute POSIX directory path`);
    }
    out.base = path.posix.normalize(v).replace(/\/+$/, "") || "/";
  }
  return out;
}

function lookup(args, segments) {
  let cur = args;
  for (const seg of segments) {
    if (cur === null || typeof cur !== "object" || !Object.prototype.hasOwnProperty.call(cur, seg)) {
      return { present: false };
    }
    cur = cur[seg];
  }
  return { present: true, value: cur };
}

function withinBase(value, base) {
  if (typeof value !== "string" || value === "" || value.includes("\0")) return false;
  const normalized = path.posix.normalize(value.replace(/\\/g, "/"));
  if (!normalized.startsWith("/")) return false;
  if (base === "/") return true;
  return normalized === base || normalized.startsWith(`${base}/`);
}

/**
 * Evaluate the rules that apply to one tool.
 * @returns {Array<{ path: string, rule: string }>} violations; never contains the offending value
 */
export function evaluateArgumentRules(compiled, toolName, args) {
  const violations = [];
  const applicable = [...(compiled.get("*") ?? []), ...(compiled.get(toolName) ?? [])];
  for (const rule of applicable) {
    const found = lookup(args ?? {}, rule.segments);
    if (!found.present) {
      if (rule.kind === "required") violations.push({ path: rule.path, rule: "required" });
      continue;
    }
    const v = found.value;
    let ok = true;
    switch (rule.kind) {
      case "required":
        ok = v !== null && v !== undefined && v !== "";
        break;
      case "max":
        ok = typeof v === "number" && Number.isFinite(v) && v <= rule.limit;
        break;
      case "min":
        ok = typeof v === "number" && Number.isFinite(v) && v >= rule.limit;
        break;
      case "maxLength":
        ok = typeof v === "string" && v.length <= rule.limit;
        break;
      case "in":
        ok = rule.allowed.some((a) => a === v);
        break;
      case "pattern":
        ok = typeof v === "string" && v.length <= REGEX_INPUT_CAP && rule.re.test(v);
        break;
      case "notPattern":
        ok = typeof v === "string" ? v.length <= REGEX_INPUT_CAP && !rule.re.test(v) : false;
        break;
      case "withinPath":
        ok = withinBase(v, rule.base);
        break;
      default:
        ok = false;
    }
    if (!ok) violations.push({ path: rule.path, rule: rule.kind });
  }
  return violations;
}

// ─── the guard the proxy holds ─────────────────────────────────────────────

/**
 * @param {{
 *   secretScanning?: false | { arguments?: string, results?: string },
 *   argumentRules?: object,
 * }} opts
 */
export function createContentGuard(opts = {}) {
  const sc = opts.secretScanning === false ? { arguments: "off", results: "off" } : opts.secretScanning ?? {};
  const stripControlCharacters = sc.stripControlCharacters !== false;
  // Exact values the proxy itself holds for the upstream (10 or more characters): a copy of one is a leak
  // whatever its format.
  const known = [...new Set((opts.knownSecrets ?? []).filter((x) => typeof x === "string" && x.length >= MIN_KNOWN_SECRET))]
    .sort((a, b) => b.length - a.length);
  const extra = known.length
    ? [{ name: "upstream_credential", re: new RegExp(known.map((x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "g") }]
    : [];
  const argumentsMode = sc.arguments ?? "block";
  const resultsMode = sc.results ?? "warn";
  if (!ARGUMENT_MODES.includes(argumentsMode)) {
    throw new TypeError(`secretScanning.arguments must be one of ${ARGUMENT_MODES.join(", ")}`);
  }
  if (!RESULT_MODES.includes(resultsMode)) {
    throw new TypeError(`secretScanning.results must be one of ${RESULT_MODES.join(", ")}`);
  }
  const rules = compileArgumentRules(opts.argumentRules);

  return {
    argumentsMode,
    resultsMode,
    stripControlCharacters,
    ruleCount: [...rules.values()].reduce((n, r) => n + r.length, 0),

    /**
     * Inspect a call before it is sent.
     * @returns {{ refuse: null | { code: string, message: string }, report: object[] , safeArgs: unknown }}
     */
    checkCall(toolName, args) {
      const report = [];
      let refuse = null;
      let safeArgs = args ?? {};

      if (argumentsMode !== "off") {
        const scan = scanValue(args ?? {}, extra);
        const findings = [...scan.findings];
        if (!scan.complete) findings.push({ pattern: "scan_limit_exceeded", path: "$" });
        if (findings.length > 0) {
          report.push({ kind: "call.secret_detected", detail: { name: toolName, mode: argumentsMode, findings } });
          // The receipt and audit stream must never carry the credential.
          safeArgs = redactValue(args ?? {}, extra).value;
          if (argumentsMode === "block") {
            const names = [...new Set(findings.map((f) => f.pattern))].join(", ");
            refuse = {
              code: SECRET_IN_ARGUMENTS,
              message:
                `${SECRET_IN_ARGUMENTS}: the arguments to '${toolName}' contain what looks like a credential (${names}). ` +
                "The call was refused and not sent. Remove the credential, or set secretScanning.arguments to \"warn\" or \"off\" if this is intended.",
            };
          }
        }
      }

      if (!refuse && rules.size > 0) {
        const violations = evaluateArgumentRules(rules, toolName, args);
        if (violations.length > 0) {
          report.push({ kind: "call.argument_rule_violation", detail: { name: toolName, violations } });
          const where = violations.map((v) => `${v.path} (${v.rule})`).join(", ");
          refuse = {
            code: ARGUMENT_RULE_VIOLATION,
            message: `${ARGUMENT_RULE_VIOLATION}: the arguments to '${toolName}' break a configured rule at ${where}. The call was refused and not sent.`,
          };
        }
      }
      return { refuse, report, safeArgs };
    },

    /** Error text from the upstream or the gateway, scrubbed before it is audited or (in redact mode) returned. */
    scrubError(message) {
      // Scrubbed for our own audit log in every mode; only the client's copy depends on `redact`.
      if (typeof message !== "string") return { message, changed: false };
      const r = redactText(message.length > MAX_STRING_CHARS ? message.slice(0, MAX_STRING_CHARS) : message, extra);
      return { message: r.text, changed: r.count > 0 };
    },

    /** Credentials scrubbed from a short string (an error message) with the same patterns; text unchanged when results scanning is off. */
    redactString(text) {
      if (typeof text !== "string" || resultsMode === "off") return text;
      return redactText(text.length > MAX_STRING_CHARS ? text.slice(0, MAX_STRING_CHARS) : text, extra).text;
    },

    /**
     * Inspect (and in `redact` mode rewrite) a tool result before the client sees it. A result is withheld
     * whole when it cannot be redacted safely: it was too large or deep to scan, a credential is split across
     * fields, or mode is `block`.
     * @returns {{ result: unknown, report: object[], withheld: boolean }}
     */
    checkResult(toolName, result) {
      if (result === null || typeof result !== "object") return { result, report: [], withheld: false };
      // Terminal-control and bidirectional characters are removed from what a model reads, in every mode.
      const skip = (parent, key) => (key === "data" && (parent?.type === "image" || parent?.type === "audio")) || key === "blob";
      const cleaned = stripControlCharacters ? stripControlDeep(result, 0, skip) : result;
      if (resultsMode === "off") return { result: cleaned, report: [], withheld: false };
      // Base64 payloads are not decoded: say so instead of implying they were checked.
      const skipped = [];
      if (Array.isArray(result.content)) {
        for (const item of result.content) {
          if (item && (item.type === "image" || item.type === "audio" || item.resource?.blob !== undefined)) {
            skipped.push(item.type === "resource" ? "resource.blob" : item.type);
          }
        }
      }
      const notes = skipped.length > 0 ? [{ kind: "result.unscanned_content", detail: { name: toolName, items: skipped.length, kinds: [...new Set(skipped)] } }] : [];
      const scan = scanValue(cleaned, extra);
      const findings = [...scan.findings];
      if (!scan.complete) findings.push({ pattern: "scan_limit_exceeded", path: "$" });
      if (findings.length === 0) return { result: cleaned, report: notes, withheld: false };
      const split = findings.some((f) => f.path === SPLIT_PATH);
      const report = [...notes, { kind: "result.secret_detected", detail: { name: toolName, mode: resultsMode, findings } }];
      if (resultsMode === "block" || (resultsMode === "redact" && (split || !scan.complete))) {
        const why = !scan.complete ? "was too large or deeply nested to scan" : "contained what looks like a credential";
        const names = [...new Set(findings.map((f) => f.pattern))].join(", ");
        report.push({ kind: "result.withheld", detail: { name: toolName, mode: resultsMode, findings } });
        return {
          result: { isError: true, content: [{ type: "text", text: `Result withheld by the Strix proxy: it ${why} (${names}). The upstream did run the tool.` }] },
          report,
          withheld: true,
        };
      }
      if (resultsMode === "redact") {
        return { result: redactValue(cleaned, extra).value, report, withheld: false };
      }
      return { result: cleaned, report, withheld: false };
    },
  };
}

export function stripControlDeep(value, depth = 0, skip = null) {
  if (typeof value === "string") return stripControl(value);
  if (depth > MAX_DEPTH || value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((x) => stripControlDeep(x, depth + 1, skip));
  const out = {};
  for (const [k, x] of Object.entries(value)) {
    Object.defineProperty(out, stripControl(k), {
      value: skip && skip(value, k) ? x : stripControlDeep(x, depth + 1, skip),
      enumerable: true, writable: true, configurable: true,
    });
  }
  return out;
}

/** Strip control characters from the text a model reads in a tool definition. */
export function sanitizeToolDefinition(tool) {
  if (!tool || typeof tool !== "object") return tool;
  const out = { ...tool };
  if (typeof out.description === "string") out.description = stripControl(out.description);
  if (out.inputSchema) out.inputSchema = stripControlDeep(out.inputSchema);
  if (typeof out.title === "string") out.title = stripControl(out.title);
  return out;
}

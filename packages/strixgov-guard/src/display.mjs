/**
 * Showing a request to the person approving it.
 *
 * Every value in a request is written by the agent. Printed raw, a control
 * character can move the cursor and redraw the screen, so the person reads one
 * request and signs another. So: control and invisible characters are shown as
 * escapes, and nothing is left out.
 */
// The listed code points draw as blank space but are not in those categories.
const UNSAFE = /[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180d\u180f\u2800\u3164\uffa0\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Zl}\p{Zp}]/gu;
/** Above this, a per-field list follows the full text, so a long field cannot push the others out of view. */
const LONG_ARGS = 2000;
const FIELD_MAX = 160;

/** One line of text, safe to print. */
export function visible(value) {
  return String(value ?? "?").replace(UNSAFE, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);
}

/** A short form that says how much it leaves out. */
export function preview(value, max) {
  const s = visible(value);
  return s.length > max ? `${s.slice(0, max)}... (${s.length - max} more characters)` : s;
}

function fields(value, at, out) {
  if (value !== null && typeof value === "object" && Object.keys(value).length > 0) {
    for (const [k, v] of Object.entries(value)) fields(v, at ? `${at}.${k}` : k, out);
  } else {
    out.push(`  ${visible(at || "(value)")} = ${preview(JSON.stringify(value), FIELD_MAX)}`);
  }
  return out;
}

/** The arguments, in full; if long, followed by one line per field. */
export function argumentLines(args) {
  if (args === undefined) return ["arguments:  (none)"];
  // JSON.stringify escapes newlines inside strings, so real line breaks here are only its own.
  const text = JSON.stringify(args, null, 2).split("\n").map(visible);
  const lines = [`arguments:  ${text[0]}`, ...text.slice(1)];
  if (text.join("\n").length > LONG_ARGS) {
    lines.push("", "LONG REQUEST: the full arguments are above. Every field, so none is missed:", ...fields(args, "", []));
  }
  return lines;
}

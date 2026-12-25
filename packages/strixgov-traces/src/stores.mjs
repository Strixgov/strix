/** Find and read the receipt stores the published gateways write. Reads only; never opens a private key. */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';

const RECEIPTS = 'receipts.jsonl';
const isStore = (dir) => existsSync(join(dir, RECEIPTS));
const children = (dir) => {
  try {
    return readdirSync(dir).map((n) => join(dir, n)).filter((p) => statSync(p, { throwIfNoEntry: false })?.isDirectory());
  } catch {
    return [];
  }
};

/** The default places: Guard, then the proxy on its own, then the gateway library. */
export function defaultRoots(env = process.env, home = homedir()) {
  return [
    join(env.STRIX_GUARD_HOME || join(home, '.strix-guard'), 'receipts'),
    join(home, '.strix-mcp-proxy'),
    join(home, '.strix-gateway'),
  ];
}

export function findStores(roots) {
  const found = [];
  for (const root of roots) for (const dir of [root, ...children(root)]) if (isStore(dir) && !found.includes(dir)) found.push(dir);
  return found;
}

/** What a person may name with --store: a store, its receipts.jsonl, or a folder that holds stores. */
export function storesAt(path) {
  const at = resolve(path);
  const what = statSync(at, { throwIfNoEntry: false });
  if (!what) throw new Error(`${at} does not exist.`);
  const dir = what.isFile() && basename(at) === RECEIPTS ? dirname(at) : at;
  if (isStore(dir)) return [dir];
  const inside = findStores([dir, join(dir, 'receipts')]);
  if (!inside.length) throw new Error(`${at} has no ${RECEIPTS}, and neither has any folder in it. Point --store at the folder that holds it.`);
  return inside;
}

/** Only signed fields, plus the signature and key name. Names, roles and reasons are unsigned and are left out. */
const KEEP = {
  receipts: ['schemaVersion', 'receiptId', 'capabilityId', 'action', 'decision', 'risk', 'mode', 'policyVersion', 'tenantId', 'environment', 'invocationHash', 'evidenceHash', 'proofChainHash', 'timestamp', 'signingKeyId', 'signature'],
  outcomes: ['schemaVersion', 'outcomeId', 'authorizationReceiptId', 'authorizationProofChainHash', 'capabilityId', 'action', 'decision', 'executionAttempted', 'executionStatus', 'invocationHash', 'resultHash', 'errorCode', 'policyVersion', 'tenantId', 'environment', 'completedAt', 'signingKeyId', 'signatureAlgorithm', 'outcomeHash', 'signature'],
  snapshots: ['schemaVersion', 'snapshotId', 'previousKid', 'newKid', 'lastReceiptId', 'lastProofChainHash', 'policyVersion', 'tenantId', 'environment', 'timestamp', 'signaturePrevious', 'signatureNew'],
};

function readLines(dir, file, keep, notes) {
  const path = join(dir, file);
  if (!existsSync(path)) return [];
  let leftOut = 0;
  const rows = readFileSync(path, 'utf8').split(/\r?\n/).flatMap((line, i) => {
    if (!line.trim()) return [];
    let row;
    try {
      row = JSON.parse(line);
    } catch {
      row = null;
    }
    if (!row || typeof row !== 'object' || Array.isArray(row)) {
      // Kept as an empty record, so the report shows a problem instead of hiding a line.
      notes.push(`${path} line ${i + 1} cannot be read. It is counted as a damaged record.`);
      return [{}];
    }
    leftOut += Object.keys(row).filter((k) => !keep.includes(k)).length;
    return [Object.fromEntries(keep.filter((k) => k in row).map((k) => [k, row[k]]))];
  });
  return Object.assign(rows, { leftOut });
}

function publicKeys(dir, notes) {
  const root = join(dir, 'keys');
  const files = [root, ...children(root)].map((d) => join(d, 'public-jwk.json')).filter(existsSync);
  return files.flatMap((f) => {
    try {
      return [publicOnly(JSON.parse(readFileSync(f, 'utf8')))];
    } catch {
      notes.push(`${f} is not a readable public key.`);
      return [];
    }
  });
}

/** Copies four public members and nothing else, so a private value can never travel. */
export function publicOnly({ kty, crv, kid, x }) {
  if (kty !== 'OKP' || crv !== 'Ed25519' || typeof kid !== 'string' || typeof x !== 'string') throw new Error('not an Ed25519 public key');
  return { kty, crv, kid, x };
}

/** The folder is named after the server, except when the proxy was told to use a folder called receipts. */
export const serverName = (dir) => (basename(dir) === 'receipts' ? basename(dirname(dir)) : basename(dir)).replace(/^\.+/, '') || 'store';

export function readStore(dir, { keysGiven = false } = {}) {
  const at = resolve(dir);
  if (!isStore(at)) throw new Error(`${at} has no ${RECEIPTS}. Point --store at the folder that holds it.`);
  const notes = [];
  // Receipts last: a call that finishes while we read must not look like an outcome with no receipt.
  const outcomes = readLines(at, 'execution-outcomes.jsonl', KEEP.outcomes, notes);
  const snapshots = readLines(at, 'snapshots.jsonl', KEEP.snapshots, notes);
  const receipts = readLines(at, RECEIPTS, KEEP.receipts, notes);
  const keys = publicKeys(at, notes);
  if (!existsSync(join(at, 'execution-outcomes.jsonl')) && receipts.some((r) => r.decision === 'ALLOW'))
    notes.push(`${at} has no execution-outcomes.jsonl, so the report cannot say how any allowed call ended. If you copied the store, copy the whole folder.`);
  if (!keys.length && !keysGiven) notes.push(`${at} has no public key beside it. Add it with --keys <public-jwk.json>, or these receipts cannot be checked.`);
  return { dir: at, server: serverName(at), receipts, outcomes, snapshots, keys, notes, leftOut: receipts.leftOut + (outcomes.leftOut ?? 0) + (snapshots.leftOut ?? 0) };
}

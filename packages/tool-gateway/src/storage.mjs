/**
 * Append-only JSONL receipt store.
 *
 * Why JSONL not SQLite: the v1 surface needs to be auditable by `cat`,
 * `grep`, and `tail -f` from a developer's terminal. The receipt chain
 * is the proof; the storage format is just a transcript. Anyone with
 * file-read access can re-verify offline with @strixgov/verifier.
 *
 * Concurrency: appendReceipt is async-serialized through a per-instance
 * mutex so two concurrent callers can never observe the same
 * `lastReceipt()` and append a duplicate proof-chain link. Across processes
 * (two editor windows on one server) the gateway wraps its read-last-then-append
 * in `withChainLock`, a lock file beside the receipts.
 */

import fs from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { expandTilde } from "./paths.mjs";

const DEFAULT_STORAGE_DIR = path.join(os.homedir(), ".strix-gateway");
const RECEIPTS_FILE = "receipts.jsonl";
const SNAPSHOTS_FILE = "snapshots.jsonl";
const APPROVALS_FILE = "signed-approvals.jsonl";
const LOCK_FILE = "chain.lock";
const LOCK_WAIT_MS = 15_000;
// The lock is held for one read and one append. A lock older than this was
// left behind by a process that died.
const LOCK_STALE_MS = 10_000;
const LOCK_BUSY = new Set(["EEXIST", "EPERM", "EACCES", "EBUSY"]);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * @implements {import("./types.d.ts").StorageDriver}
 */
export class JsonlStorage {
  /**
   * @param {{ dir?: string, file?: string, snapshotsFile?: string, approvalsFile?: string }} [opts]
   */
  constructor(opts = {}) {
    this.dir = expandTilde(opts.dir ?? DEFAULT_STORAGE_DIR);
    this.file = path.join(this.dir, opts.file ?? RECEIPTS_FILE);
    this.snapshotsFile = path.join(
      this.dir,
      opts.snapshotsFile ?? SNAPSHOTS_FILE,
    );
    this.approvalsFile = path.join(this.dir, opts.approvalsFile ?? APPROVALS_FILE);
    /** @type {Promise<void>} */
    this._writeLock = Promise.resolve();
    this._snapshotLock = Promise.resolve();
    this._initialized = false;
  }

  async _init() {
    if (this._initialized) return;
    await fs.mkdir(this.dir, { recursive: true, mode: 0o700 });
    for (const f of [this.file, this.snapshotsFile]) {
      try {
        await fs.access(f);
      } catch {
        await fs.writeFile(f, "", { mode: 0o600 });
      }
    }
    this._initialized = true;
  }

  /**
   * @param {import("./types.d.ts").Receipt} receipt
   */
  async appendReceipt(receipt) {
    await this._init();
    const line = JSON.stringify(receipt) + "\n";
    // Serialize writes — guarantees that the file order matches the
    // proof-chain link order even under concurrent execute() calls.
    const prev = this._writeLock;
    let release;
    this._writeLock = new Promise((r) => (release = r));
    try {
      await prev;
      await fs.appendFile(this.file, line, { mode: 0o600 });
    } finally {
      release();
    }
  }

  /**
   * Append one signed approval to signed-approvals.jsonl. Kept apart from the
   * receipts because it holds the call's arguments, which receipts only hash,
   * and because receipts may be synced elsewhere. The gateway calls this under
   * its chain lock, one at a time.
   *
   * @param {import("./types.d.ts").ApprovalEvidence} record
   */
  async appendApprovalEvidence(record) {
    await this._init();
    await fs.appendFile(this.approvalsFile, JSON.stringify(record) + "\n", { mode: 0o600 });
  }

  /**
   * Run `fn` while holding the chain lock for this directory, so another
   * process cannot append between our reading the last receipt and appending
   * the next. Throws if the lock cannot be taken: a receipt that would fork
   * the chain is not written, and the call it authorizes does not run.
   */
  async withChainLock(fn) {
    await this._init();
    const lock = path.join(this.dir, LOCK_FILE);
    const token = `${process.pid}.${crypto.randomBytes(8).toString("hex")}`;
    const deadline = Date.now() + LOCK_WAIT_MS;
    for (;;) {
      try {
        await fs.writeFile(lock, token, { flag: "wx", mode: 0o600 });
        break;
      } catch (err) {
        if (!LOCK_BUSY.has(err?.code)) throw err;
        await this._clearStaleLock(lock);
        if (Date.now() > deadline) {
          throw new Error(`JsonlStorage: could not lock the receipt chain in ${this.dir} within ${LOCK_WAIT_MS} ms (${err.code})`);
        }
        await sleep(5 + Math.random() * 20);
      }
    }
    try {
      return await fn();
    } finally {
      // Only remove our own lock.
      if ((await fs.readFile(lock, "utf8").catch(() => null)) === token) await fs.unlink(lock).catch(() => {});
    }
  }

  async _clearStaleLock(lock) {
    const [stat, holder] = await Promise.all([
      fs.stat(lock).catch(() => null),
      fs.readFile(lock, "utf8").catch(() => null),
    ]);
    if (!stat || holder === null || Date.now() - stat.mtimeMs < LOCK_STALE_MS) return;
    const aside = `${lock}.${crypto.randomBytes(6).toString("hex")}`;
    try { await fs.rename(lock, aside); } catch { return; }
    // Someone else may have cleared it and taken a fresh lock in between: put theirs back.
    if ((await fs.readFile(aside, "utf8").catch(() => holder)) !== holder) await fs.link(aside, lock).catch(() => {});
    await fs.unlink(aside).catch(() => {});
  }

  async lastReceipt() {
    const all = await this.listReceipts();
    return all.length === 0 ? null : all[all.length - 1];
  }

  async listReceipts() {
    await this._init();
    const raw = await fs.readFile(this.file, "utf8");
    if (!raw) return [];
    /** @type {import("./types.d.ts").Receipt[]} */
    const out = [];
    for (const line of raw.split("\n")) {
      if (!line) continue;
      try {
        out.push(JSON.parse(line));
      } catch {
        // Tampered/corrupt line. Don't silently drop — surface upstream.
        throw new Error(
          `JsonlStorage: corrupt receipt line in ${this.file}: ${line.slice(0, 80)}…`
        );
      }
    }
    return out;
  }

  /**
   * @param {string} receiptId
   */
  async getReceipt(receiptId) {
    const all = await this.listReceipts();
    return all.find((r) => r.receiptId === receiptId) ?? null;
  }

  /**
   * Append a chain snapshot to the parallel snapshots.jsonl. Snapshots are
   * cross-signed key-rotation boundary markers; the receipt chain itself
   * is unaffected by their presence.
   *
   * @param {object} snapshot
   */
  async appendSnapshot(snapshot) {
    await this._init();
    const line = JSON.stringify(snapshot) + "\n";
    const prev = this._snapshotLock;
    let release;
    this._snapshotLock = new Promise((r) => (release = r));
    try {
      await prev;
      await fs.appendFile(this.snapshotsFile, line, { mode: 0o600 });
    } finally {
      release();
    }
  }

  async listSnapshots() {
    await this._init();
    const raw = await fs.readFile(this.snapshotsFile, "utf8");
    if (!raw) return [];
    const out = [];
    for (const line of raw.split("\n")) {
      if (!line) continue;
      try {
        out.push(JSON.parse(line));
      } catch {
        throw new Error(
          `JsonlStorage: corrupt snapshot line in ${this.snapshotsFile}: ${line.slice(0, 80)}…`,
        );
      }
    }
    return out;
  }
}

/**
 * Second copy of the receipt chain's position, for `receiptWitness`. Each line
 * is a receipt id, its chain hash and its time: no call details. Useful only if
 * whoever can edit the receipts cannot edit this file, so keep it on another
 * disk, host or account. The folder must already exist: creating it could
 * quietly write to the local disk when a remote one is not mounted.
 *
 * @param {string} file
 */
export function fileReceiptWitness(file) {
  return {
    async append(head) {
      const handle = await fs.open(file, "a", 0o600);
      try {
        await handle.writeFile(JSON.stringify(head) + "\n");
        await handle.sync();
      } finally {
        await handle.close();
      }
    },
  };
}

/**
 * In-memory store. Useful for tests; never use in production — receipts
 * are lost on process exit, defeating the proof chain.
 *
 * @implements {import("./types.d.ts").StorageDriver}
 */
export class MemoryStorage {
  constructor() {
    /** @type {import("./types.d.ts").Receipt[]} */
    this._receipts = [];
  }

  async appendReceipt(receipt) {
    this._receipts.push(receipt);
  }

  /** @param {import("./types.d.ts").ApprovalEvidence} record */
  async appendApprovalEvidence(record) {
    (this._approvals ??= []).push(record);
  }

  async listApprovalEvidence() {
    return (this._approvals ?? []).slice();
  }

  async lastReceipt() {
    return this._receipts[this._receipts.length - 1] ?? null;
  }

  async listReceipts() {
    return this._receipts.slice();
  }

  async getReceipt(receiptId) {
    return this._receipts.find((r) => r.receiptId === receiptId) ?? null;
  }

  async appendSnapshot(snapshot) {
    if (!this._snapshots) this._snapshots = [];
    this._snapshots.push(snapshot);
  }

  async listSnapshots() {
    return (this._snapshots ?? []).slice();
  }
}

export { DEFAULT_STORAGE_DIR };

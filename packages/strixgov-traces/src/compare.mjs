/**
 * Compare an earlier pack with a later one from the same gateways. A receipt store
 * cannot show that its newest records were cut; someone holding yesterday's pack can.
 */
import { isDeepStrictEqual as same } from 'node:util';

export const storesIn = (bytes) => Object.entries(bytes).filter(([n]) => n.startsWith('toolReceipts')).map(([, v]) => v);

export function compareStores(older, newer) {
  return older.map((o) => {
    const ids = new Set(o.receipts.map((r) => r.receiptId));
    // Any receipt in common makes it the same store, so a changed first receipt is not "another store".
    const n = newer.find((s) => s.receipts.some((r) => r.receiptId && ids.has(r.receiptId)));
    const base = { server: o.server, before: o.receipts.length, after: n?.receipts.length ?? 0 };
    if (!o.receipts.length) return { ...base, result: 'NOTHING_TO_COMPARE' };
    if (!n) return { ...base, result: 'STORE_NOT_FOUND' };
    const at = o.receipts.findIndex((r, i) => !same(r, n.receipts[i]));
    if (at !== -1) return { ...base, result: n.receipts.length <= at ? 'RECEIPTS_REMOVED' : 'HISTORY_CHANGED', at: at + 1 };
    const [was, now] = [o.outcomes ?? [], n.outcomes ?? []];
    const byId = new Map(now.map((y) => [y.outcomeId, y]));
    if (was.some((x) => !same(x, byId.get(x.outcomeId)))) return { ...base, result: 'OUTCOMES_REMOVED_OR_CHANGED' };
    const outcomesAdded = now.length - was.length;
    if (n.receipts.length > o.receipts.length) return { ...base, result: 'EXTENDED', outcomesAdded };
    return { ...base, result: outcomesAdded ? 'OUTCOMES_ADDED' : 'SAME', outcomesAdded };
  });
}
export const COMPARE_OK = ['SAME', 'EXTENDED', 'OUTCOMES_ADDED'];

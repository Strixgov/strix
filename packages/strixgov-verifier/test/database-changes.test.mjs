/**
 * `strix-verify changes` and `chain --witness`, over receipts written by the
 * real tool-gateway. The last test uses a real, throwaway Postgres.
 */
import { before, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { JsonlStorage, createGateway, fileReceiptWitness, generateSigningKey } from "../../tool-gateway/src/index.mjs";
import { verifyDatabaseChanges, verifyReceiptChain, verifyReceiptWitness } from "../src/index.mjs";

const CLI = fileURLToPath(new URL("../bin/verify.mjs", import.meta.url));
const SQL = fileURLToPath(new URL("../sql/postgres-change-log.sql", import.meta.url));
let dir, gateway, jwks, receipts, heads, results;
const file = (name) => path.join(dir, name);
const lines = (name) => fs.readFileSync(file(name), "utf8").trim().split("\n").map((l) => JSON.parse(l));
const save = (name, rows) => { fs.writeFileSync(file(name), rows.map((r) => JSON.stringify(r) + "\n").join("")); return file(name); };
const cli = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
const run = (capabilityId, fn = async () => 1) => gateway.execute({ capabilityId, action: "x", args: {}, actorId: "agent" }, fn);

before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "strix-changes-"));
  const signingKey = generateSigningKey("local-test");
  jwks = { keys: [{ ...signingKey.publicKeyJwk, kid: signingKey.kid }] };
  fs.writeFileSync(file("jwks.json"), JSON.stringify(jwks));
  gateway = createGateway({
    signingKey, storage: new JsonlStorage({ dir }), receiptWitness: fileReceiptWitness(file("heads.jsonl")),
    policy: { default: "DENY", riskOverrides: { LOW: "ALLOW" } },
    capabilities: {
      "db.write": { id: "db.write", name: "db.write", risk: "LOW", mode: "WRITE" },
      "db.read": { id: "db.read", name: "db.read", risk: "LOW", mode: "READ" },
      "db.wipe": { id: "db.wipe", name: "db.wipe", risk: "CRITICAL", mode: "WRITE" },
    },
  });
  for (const c of ["db.write", "db.read", "db.wipe", "db.write"]) await run(c);
  receipts = lines("receipts.jsonl");
  heads = lines("heads.jsonl");
  results = (await verifyReceiptChain(receipts, { jwks })).receipts;
});

const change = (receipt_id, over = {}) => ({ id: 1, txid: "10", at: receipts[0].timestamp, table_name: "public.customers", operation: "DELETE", row_count: 1, login: "gw", application: "", receipt_id, ...over });
const check = (changes, over = {}) => verifyDatabaseChanges({ changes, receipts, receiptResults: results, ...over });
const reasons = (r) => r.transactions.map((t) => t.reason);

test("a change with its own allowed write receipt matches", () => {
  const r = check([change(receipts[0].receiptId), change(receipts[0].receiptId, { operation: "UPDATE" }), change(receipts[3].receiptId, { txid: "11" })]);
  assert.deepEqual([r.ok, r.matched, r.allowedWithoutChange], [true, 2, 0]);
  assert.equal(check([change(receipts[0].receiptId)]).allowedWithoutChange, 1);
});

test("every other case is flagged with its own reason", () => {
  const id = receipts[0].receiptId;
  const cases = [
    [[change(null)], ["NO_RECEIPT"]],
    [[change("made-up")], ["UNKNOWN_RECEIPT"]],
    [[change(id), change(null)], ["MORE_THAN_ONE_RECEIPT_IN_A_TRANSACTION"]],
    [[change(receipts[1].receiptId)], ["RECEIPT_WAS_FOR_A_READ"]],
    [[change(receipts[2].receiptId)], ["RECEIPT_REFUSED_THE_CALL"]],
    [[change(id), change(id, { txid: "11" })], ["RECEIPT_USED_MORE_THAN_ONCE", "RECEIPT_USED_MORE_THAN_ONCE"]],
    [[change(id, { at: new Date(Date.parse(receipts[0].timestamp) + 12 * 60_000).toISOString() })], ["OUTSIDE_TIME_WINDOW"]],
    [[change(id, { at: new Date(Date.parse(receipts[0].timestamp) - 2 * 60_000).toISOString() })], ["OUTSIDE_TIME_WINDOW"]],
  ];
  for (const [rows, expected] of cases) {
    const r = check(rows);
    assert.equal(r.ok, false);
    assert.deepEqual(reasons(r), expected);
  }
  const bad = results.map((r, i) => (i ? r : { verificationStatus: "INVALID" }));
  assert.deepEqual(reasons(check([change(id)], { receiptResults: bad })), ["RECEIPT_NOT_VERIFIED"]);
});

test("a listed login is counted, not hidden, and cannot cover for another login in the same transaction", () => {
  const app = check([change(null, { login: "app" }), change(receipts[0].receiptId, { txid: "11" })], { otherLogins: ["app"] });
  assert.deepEqual([app.ok, app.otherLogins], [true, [{ login: "app", transactions: 1 }]]);
  assert.equal(check([change(null, { login: "app" }), change(null)], { otherLogins: ["app"] }).ok, false);
});

test("nothing to check is an error, not a pass", () => {
  assert.throws(() => check([]), /nothing was checked/);
  assert.throws(() => check([{ hello: 1 }]), /does not look like/);
  assert.throws(() => verifyReceiptWitness({ receipts, heads: [] }), /empty/);
});

test("the second copy shows removed, changed, added and reordered receipts", () => {
  const w = (r, h = heads) => verifyReceiptWitness({ receipts: r, heads: h });
  assert.deepEqual([w(receipts).ok, w(receipts).matched], [true, 4]);
  assert.deepEqual(w(receipts.slice(0, -1)).missing, [receipts[3].receiptId]);
  assert.equal(w([]).missing.length, 4);
  assert.equal(w(receipts.map((r, i) => (i === 3 ? { ...r, proofChainHash: "0" } : r))).ok, false);
  assert.deepEqual(w(receipts, heads.slice(0, -1)).unwitnessed, [receipts[3].receiptId]);
  assert.equal(w([receipts[1], receipts[0], receipts[2], receipts[3]]).outOfOrder, true);
  assert.equal(w([...receipts, receipts[3]]).outOfOrder, true, "a repeated receipt");
  assert.deepEqual([w(receipts, heads.slice(2)).ok, w(receipts, heads.slice(2)).before], [true, 2], "switched on later");
});

test("command line: exit 0 when clean, 1 when something is wrong, 2 when the check could not run", async () => {
  const jw = ["--jwks", file("jwks.json")];
  const cut = save("cut.jsonl", receipts.slice(0, -1));
  assert.equal(cli("chain", cut, ...jw).status, 0, "without the second copy, a removed last receipt is invisible");
  const w = cli("chain", cut, ...jw, "--witness", file("heads.jsonl"));
  assert.equal(w.status, 1);
  assert.ok(w.stdout.includes(receipts[3].receiptId));
  assert.equal(cli("chain", file("receipts.jsonl"), ...jw, "--witness", file("heads.jsonl")).status, 0);
  assert.equal(cli("chain", file("receipts.jsonl"), ...jw, "--witness").status, 2);
  assert.equal(cli("chain", file("receipts.jsonl"), ...jw, "--witnes", file("heads.jsonl")).status, 2);

  const base = ["--receipts", file("receipts.jsonl"), ...jw];
  const good = save("good.jsonl", [change(receipts[0].receiptId)]);
  const bad = save("bad.jsonl", [change(null)]);
  assert.equal(cli("changes", good, ...base).status, 0);
  const b = cli("changes", bad, ...base);
  assert.equal(b.status, 1);
  assert.match(b.stdout, /DELETE public\.customers \(1 row\)\s+NO_RECEIPT/);
  assert.equal(JSON.parse(cli("changes", bad, ...base, "--json").stdout).transactions[0].reason, "NO_RECEIPT");
  assert.equal(cli("changes", bad, ...base, "--other-login", "gw").status, 0);
  assert.equal(cli("changes", save("empty.jsonl", []), ...base).status, 2);
  assert.equal(cli("changes", good, ...base, "--other-logins", "x").status, 2);
  assert.equal(cli("changes", good, "--receipts", file("receipts.jsonl")).status, 2);
  const broken = save("broken.jsonl", [receipts[0], ...receipts.slice(2)]);
  assert.equal(cli("changes", good, "--receipts", broken, ...jw).status, 1, "a broken chain never passes");
});

const bins = [process.env.STRIX_POSTGRES_BIN, ...[18, 17, 16, 15, 14, 13].map((v) => `/usr/lib/postgresql/${v}/bin`)].find((d) => d && fs.existsSync(path.join(d, "initdb")));
test("real Postgres: a change through the tool matches; every way round it that the log sees is flagged", {
  skip: !bins && !process.env.STRIX_REQUIRE_POSTGRES && "no local Postgres programs found (set STRIX_POSTGRES_BIN)",
}, async () => {
  assert.ok(bins, "STRIX_REQUIRE_POSTGRES is set but no Postgres programs were found");
  const pg = fs.mkdtempSync(path.join(os.tmpdir(), "strixpg-"));
  const root = process.getuid?.() === 0; // Postgres refuses to run as root
  if (root) spawnSync("chown", ["postgres", pg]);
  const sh = (cmd, args, opts = {}) => {
    const [c, a] = root ? ["runuser", ["-u", "postgres", "--", cmd, ...args]] : [cmd, args];
    return spawnSync(c, a, { encoding: "utf8", cwd: pg, ...opts });
  };
  const must = (r) => { assert.equal(r.status, 0, r.stderr); return r.stdout; };
  const psql = (login, sql) => sh(path.join(bins, "psql"), ["-h", pg, "-U", login, "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-Atq"], { input: sql });
  must(sh(path.join(bins, "initdb"), ["-D", `${pg}/data`, "-U", "dba", "-A", "trust", "--no-sync"]));
  must(sh(path.join(bins, "pg_ctl"), ["-D", `${pg}/data`, "-w", "-l", `${pg}/log`, "-o", `-k ${pg} -c listen_addresses=''`, "start"]));
  try {
    must(psql("dba", `CREATE TABLE customers(id int PRIMARY KEY, name text); CREATE TABLE "Odd Name"(id int);
      INSERT INTO customers SELECT g, 'c' || g FROM generate_series(1, 9) g;
      CREATE ROLE gw LOGIN; CREATE ROLE rogue LOGIN; CREATE ROLE app LOGIN;
      GRANT ALL ON customers, "Odd Name" TO gw, rogue, app;`));
    must(psql("dba", fs.readFileSync(SQL, "utf8")));
    must(psql("dba", `SELECT strix_log.watch('customers'); SELECT strix_log.watch('"Odd Name"');`));
    assert.equal(must(psql("dba", "SELECT string_agg(triggers_on::text, ',') FROM strix_log.watched")).trim(), "4,4");

    const viaTool = (sql) => run("db.write", async (_a, { receipt }) =>
      must(psql("gw", `BEGIN; SELECT set_config('strix.receipt_id', '${receipt.receiptId}', true); ${sql}; COMMIT;`)));
    assert.ok((await viaTool("DELETE FROM customers WHERE id = 1")).ok);
    assert.ok((await viaTool("UPDATE customers SET name = 'x' WHERE id < 4")).ok);
    assert.ok((await viaTool("DELETE FROM customers WHERE id = 999")).ok, "changes nothing, so logs nothing");
    must(psql("app", `INSERT INTO "Odd Name" VALUES (1)`));

    const exportLog = () => {
      fs.writeFileSync(file("log.jsonl"), must(psql("dba", "SELECT row_to_json(c) FROM strix_log.changes c ORDER BY id")));
      return cli("changes", file("log.jsonl"), "--receipts", file("receipts.jsonl"), "--jwks", file("jwks.json"), "--other-login", "app", "--json");
    };
    const clean = exportLog();
    assert.equal(clean.status, 0, clean.stdout + clean.stderr);
    assert.equal(JSON.parse(clean.stdout).matched, 2);

    must(psql("rogue", "DELETE FROM customers WHERE id = 5"));
    must(psql("gw", "TRUNCATE customers"));
    must(psql("rogue", "COPY customers FROM STDIN;\n7\tback\n\\.\n"));
    const flagged = exportLog();
    assert.equal(flagged.status, 1);
    const out = JSON.parse(flagged.stdout).transactions.filter((t) => t.reason);
    assert.deepEqual(out.map((t) => [t.login, t.changes[0].operation, t.changes[0].rows, t.reason]), [
      ["rogue", "DELETE", 1, "NO_RECEIPT"], ["gw", "TRUNCATE", null, "NO_RECEIPT"], ["rogue", "INSERT", 1, "NO_RECEIPT"],
    ]);

    for (const sql of ["DELETE FROM strix_log.changes", "SELECT * FROM strix_log.changes", "ALTER TABLE customers DISABLE TRIGGER ALL",
      "INSERT INTO strix_log.changes(table_name, operation, login) VALUES ('a','b','c')", "SET session_replication_role = replica"]) {
      assert.notEqual(psql("rogue", sql).status, 0, `an ordinary login must not be able to: ${sql}`);
    }
    must(psql("dba", "ALTER TABLE customers DISABLE TRIGGER strix_log_delete"));
    assert.equal(must(psql("dba", "SELECT triggers_on FROM strix_log.watched WHERE table_name = 'customers'")).trim(), "3", "watched shows a switched-off trigger");
  } finally {
    sh(path.join(bins, "pg_ctl"), ["-D", `${pg}/data`, "-m", "immediate", "stop"]);
    fs.rmSync(pg, { recursive: true, force: true });
  }
});

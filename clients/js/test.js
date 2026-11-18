// Run:  node clients/js/test.js     (no server needed: uses a fake fetch)
const assert = require("assert");
const Zikriyon = require("./zikriyon.js");

function mock(responses) {
  const calls = [];
  const queue = responses.slice();
  const fetch = async (url, init) => {
    calls.push({ url, init, body: init && init.body ? JSON.parse(init.body) : null });
    const r = queue.length ? queue.shift() : { status: 200, json: { columns: [], rows: [], rows_affected: 0, last_insert_id: null } };
    return { ok: r.status >= 200 && r.status < 300, status: r.status, text: async () => JSON.stringify(r.json) };
  };
  return { fetch, calls };
}

const okRes = (json) => ({ status: 200, json });
let passed = 0;
async function test(name, fn) {
  try { await fn(); passed++; console.log("ok  - " + name); }
  catch (e) { console.error("FAIL - " + name + "\n" + (e.stack || e)); process.exitCode = 1; }
}

(async () => {
  await test("insert builds SQL with parameters and sends the key", async () => {
    const m = mock([okRes({ columns: [], rows: [], rows_affected: 1, last_insert_id: 7 })]);
    const db = Zikriyon("http://h:7860/", "KEY", { fetch: m.fetch });
    const r = await db.table("users").insert({ name: "A", age: 3 });
    assert.strictEqual(m.calls[0].url, "http://h:7860/v1/query");
    assert.strictEqual(m.calls[0].init.headers.Authorization, "Bearer KEY");
    assert.strictEqual(m.calls[0].body.sql, "INSERT INTO users (name, age) VALUES (?, ?)");
    assert.deepStrictEqual(m.calls[0].body.params, ["A", 3]);
    assert.strictEqual(r.lastInsertId, 7);
    assert.strictEqual(r.rowsAffected, 1);
  });

  await test("select builds WHERE / ORDER BY / LIMIT", async () => {
    const m = mock([okRes({ columns: ["id", "name"], rows: [[1, "A"]], rows_affected: 0, last_insert_id: null })]);
    const db = Zikriyon("http://h", "K", { fetch: m.fetch });
    const rows = await db.table("users").select({
      columns: ["id", "name"],
      where: { age: { ">=": 18 }, city: "X", deleted: null, id: [1, 2] },
      orderBy: ["-age", "name"], limit: 10, offset: 5
    });
    assert.strictEqual(m.calls[0].body.sql,
      "SELECT id, name FROM users WHERE (age >= ?) AND city = ? AND deleted IS NULL AND id IN (?, ?) ORDER BY age DESC, name ASC LIMIT 10 OFFSET 5");
    assert.deepStrictEqual(m.calls[0].body.params, [18, "X", 1, 2]);
    assert.deepStrictEqual(rows, [{ id: 1, name: "A" }]);
  });

  await test("empty IN list matches nothing; orderBy object form", async () => {
    const m = mock([]);
    const db = Zikriyon("http://h", "K", { fetch: m.fetch });
    await db.table("t").select({ where: { id: [] }, orderBy: { name: "desc" } });
    assert.strictEqual(m.calls[0].body.sql, "SELECT * FROM t WHERE 1 = 0 ORDER BY name DESC");
  });

  await test("update puts SET parameters before WHERE parameters", async () => {
    const m = mock([]);
    const db = Zikriyon("http://h", "K", { fetch: m.fetch });
    await db.table("users").update({ id: 1 }, { name: "B", age: 4 });
    assert.strictEqual(m.calls[0].body.sql, "UPDATE users SET name = ?, age = ? WHERE id = ?");
    assert.deepStrictEqual(m.calls[0].body.params, ["B", 4, 1]);
  });

  await test("update/delete without a condition are refused unless { all: true }", async () => {
    const m = mock([]);
    const db = Zikriyon("http://h", "K", { fetch: m.fetch });
    await assert.rejects(() => db.table("t").update({}, { a: 1 }), (e) => e.code === "unsafe_operation");
    await assert.rejects(() => db.table("t").delete(), (e) => e.code === "unsafe_operation");
    await db.table("t").delete({}, { all: true });
    assert.strictEqual(m.calls.length, 1);
    assert.strictEqual(m.calls[0].body.sql, "DELETE FROM t");
  });

  await test("count returns a number", async () => {
    const m = mock([okRes({ columns: ["COUNT(*)"], rows: [[5]], rows_affected: 0, last_insert_id: null })]);
    const db = Zikriyon("http://h", "K", { fetch: m.fetch });
    assert.strictEqual(await db.table("t").count({ a: 1 }), 5);
    assert.strictEqual(m.calls[0].body.sql, "SELECT COUNT(*) FROM t WHERE a = ?");
  });

  await test("unsafe names are rejected before anything is sent", async () => {
    const m = mock([]);
    const db = Zikriyon("http://h", "K", { fetch: m.fetch });
    assert.throws(() => db.table("users; DROP TABLE users"), (e) => e.code === "invalid_name");
    await assert.rejects(() => db.table("t").select({ where: { "a = 1 OR x": 1 } }), (e) => e.code === "invalid_name");
    await assert.rejects(() => db.table("t").select({ orderBy: "name; --" }), (e) => e.code === "invalid_name");
    await assert.rejects(() => db.table("t").select({ where: { a: { constructor: 1 } } }), (e) => e.code === "invalid_where");
    await assert.rejects(() => db.table("t").select({ limit: -1 }), (e) => e.code === "invalid_argument");
    assert.strictEqual(m.calls.length, 0);
  });

  await test("parameters: Date, bytes, bigint, undefined, objects", async () => {
    const m = mock([]);
    const db = Zikriyon("http://h", "K", { fetch: m.fetch });
    await db.sql("SELECT ?, ?, ?, ?, ?", [new Date(1000), new Uint8Array([1, 2, 3]), 12345678901234567890n, undefined, { a: [1] }]);
    assert.deepStrictEqual(m.calls[0].body.params,
      [1000000, { $blob: "AQID" }, "12345678901234567890", null, { a: [1] }]);
    await assert.rejects(() => db.sql("SELECT ?", [NaN]), (e) => e.code === "invalid_params");
    await assert.rejects(() => db.sql("SELECT ?", [2 ** 60]), (e) => e.code === "invalid_params");
    await assert.rejects(() => db.sql("SELECT ?", "x"), (e) => e.code === "invalid_params");
  });

  await test("blobs in results become Uint8Array (and can be left encoded)", async () => {
    const res = okRes({ columns: ["b"], rows: [[{ $blob: "AQID" }]], rows_affected: 0, last_insert_id: null });
    const db = Zikriyon("http://h", "K", { fetch: mock([res]).fetch });
    const r = await db.sql("SELECT b FROM t");
    assert.ok(r.rows[0][0] instanceof Uint8Array);
    assert.deepStrictEqual(Array.from(r.rows[0][0]), [1, 2, 3]);
    const raw = Zikriyon("http://h", "K", { fetch: mock([res]).fetch, decodeBlobs: false });
    assert.deepStrictEqual((await raw.sql("SELECT b FROM t")).rows[0][0], { $blob: "AQID" });
  });

  await test("server errors become ZikriyonError with code and status", async () => {
    const m = mock([{ status: 403, json: { error: { code: "forbidden", message: "this key may not read table 'x'" } } }]);
    const db = Zikriyon("http://h", "K", { fetch: m.fetch });
    await assert.rejects(() => db.sql("SELECT * FROM x"), (e) =>
      e instanceof Zikriyon.Error && e.code === "forbidden" && e.status === 403 && /may not read/.test(e.message));
  });

  await test("batch normalizes statement forms and reports statementIndex", async () => {
    const m = mock([
      okRes({ results: [{ columns: [], rows: [], rows_affected: 1, last_insert_id: null }, { columns: [], rows: [], rows_affected: 2, last_insert_id: null }] }),
      { status: 409, json: { error: { code: "duplicate_key", message: "dup", statement_index: 1 } } }
    ]);
    const db = Zikriyon("http://h", "K", { fetch: m.fetch });
    const res = await db.batch(["DELETE FROM a", ["INSERT INTO a VALUES (?)", [1]]]);
    assert.strictEqual(m.calls[0].url, "http://h/v1/batch");
    assert.deepStrictEqual(m.calls[0].body.statements,
      [{ sql: "DELETE FROM a", params: [] }, { sql: "INSERT INTO a VALUES (?)", params: [1] }]);
    assert.deepStrictEqual(res.map((r) => r.rowsAffected), [1, 2]);
    await assert.rejects(() => db.batch([{ sql: "X" }]), (e) => e.code === "duplicate_key" && e.statementIndex === 1);
  });

  await test("insertMany makes one multi-row statement", async () => {
    const m = mock([okRes({ columns: [], rows: [], rows_affected: 2, last_insert_id: null })]);
    const db = Zikriyon("http://h", "K", { fetch: m.fetch });
    const r = await db.table("t").insertMany([{ a: 1, b: "x" }, { a: 2, b: "y" }]);
    assert.strictEqual(m.calls[0].body.sql, "INSERT INTO t (a, b) VALUES (?, ?), (?, ?)");
    assert.deepStrictEqual(m.calls[0].body.params, [1, "x", 2, "y"]);
    assert.strictEqual(r.rowsAffected, 2);
    await assert.rejects(() => db.table("t").insertMany([{ a: 1 }, { b: 2 }]), (e) => e.code === "invalid_argument");
  });

  await test("network failures are reported clearly", async () => {
    const db = Zikriyon("http://h", "K", { fetch: async () => { throw new Error("ECONNREFUSED"); } });
    await assert.rejects(() => db.sql("SELECT 1"), (e) => e.code === "network_error" && /ECONNREFUSED/.test(e.message));
  });

  await test("connect picks the first healthy URL", async () => {
    const seen = [];
    const fetch = async (url) => {
      seen.push(url);
      if (url.startsWith("http://localhost")) throw new Error("refused");
      return { ok: true, status: 200, text: async () => "{}" };
    };
    const db = await Zikriyon.connect({ key: "K", fetch, cloud: "https://c.example/" });
    assert.strictEqual(db.url, "http://127.0.0.1:7860");
    assert.deepStrictEqual(seen, ["http://localhost:7860/v1/health", "http://127.0.0.1:7860/v1/health"]);
    const none = async () => { throw new Error("down"); };
    await assert.rejects(() => Zikriyon.connect({ key: "K", fetch: none }), (e) => e.code === "not_found");
  });

  await test("constructor validates its arguments", async () => {
    assert.throws(() => Zikriyon("", "K", { fetch() {} }), (e) => e.code === "invalid_config");
    assert.throws(() => Zikriyon("http://h", "", { fetch() {} }), (e) => e.code === "invalid_config");
  });

  await test("auth helpers call the right endpoints and withSession switches the token", async () => {
    const m = mock([okRes({ token: "zk_ses_abc", user: { id: 1, email: "a@b.co" }, expires: 1 })]);
    const app = Zikriyon("http://h", "APPKEY", { fetch: m.fetch });
    const s = await app.signup("a@b.co", "pw-123456");
    assert.strictEqual(m.calls[0].url, "http://h/v1/auth/signup");
    assert.deepStrictEqual(m.calls[0].body, { email: "a@b.co", password: "pw-123456" });
    assert.strictEqual(m.calls[0].init.headers.Authorization, "Bearer APPKEY");
    const user = app.withSession(s.token);
    await user.table("notes").select();
    assert.strictEqual(m.calls[1].init.headers.Authorization, "Bearer zk_ses_abc");
    assert.strictEqual(m.calls[1].url, "http://h/v1/query");
    await user.me();
    assert.strictEqual(m.calls[2].url, "http://h/v1/auth/me");
    assert.strictEqual(m.calls[2].init.method, "GET");
  });

  console.log("\n" + passed + " tests passed" + (process.exitCode ? " (with failures)" : ""));
})();
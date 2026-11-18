// SPDX-License-Identifier: Apache-2.0
/*!
 * zikriyon.js 0.1.0 - ZikriyonDB client for browsers and Node 18+.
 * One file, no dependencies, no install.  https://zeaipc.info
 *
 *   const db = Zikriyon("http://localhost:7860", "zk_pub_...");
 *   await db.table("users").insert({ id: 1, name: "Arman" });
 *   const rows = await db.table("users").select({ where: { id: 1 } });
 *   const res  = await db.sql("SELECT * FROM users WHERE id = ?", [1]);
 */
(function (global) {
  "use strict";

  var VERSION = "0.1.0";
  var IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
  var OPERATORS = {
    "=": "=", eq: "=",
    "!=": "!=", "<>": "!=", ne: "!=",
    "<": "<", lt: "<",
    "<=": "<=", lte: "<=",
    ">": ">", gt: ">",
    ">=": ">=", gte: ">=",
    like: "LIKE"
  };
  var MAX_PARAMS_PER_STATEMENT = 900;

  class ZikriyonError extends Error {
    constructor(message, info) {
      super(message);
      var i = info || {};
      this.name = "ZikriyonError";
      this.code = i.code || "error";
      this.status = i.status || 0;
      this.statementIndex = i.statementIndex;
    }
  }

  // ---- helpers ----------------------------------------------------------

  function ident(name) {
    if (typeof name !== "string" || !IDENT.test(name)) {
      throw new ZikriyonError(
        "invalid table or column name: " + JSON.stringify(name) +
          " (use letters, digits and _ only)",
        { code: "invalid_name" }
      );
    }
    return name;
  }

  function isPlainObject(v) {
    return v !== null && typeof v === "object" && Object.getPrototypeOf(v) === Object.prototype;
  }

  function nonNegInt(n, what) {
    if (typeof n !== "number" || !Number.isInteger(n) || n < 0) {
      throw new ZikriyonError(what + " must be a non-negative whole number", { code: "invalid_argument" });
    }
    return n;
  }

  function bytesToB64(bytes) {
    var s = "";
    var CHUNK = 0x8000;
    for (var i = 0; i < bytes.length; i += CHUNK) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
    }
    return btoa(s);
  }

  function b64ToBytes(b64) {
    var s = atob(b64);
    var out = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }

  function toBytes(v) {
    if (v instanceof Uint8Array) return v;
    if (v instanceof ArrayBuffer) return new Uint8Array(v);
    if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    return null;
  }

  // JavaScript value -> JSON parameter
  function encodeParam(v) {
    if (v === undefined || v === null) return null;
    var bytes = toBytes(v);
    if (bytes) return { $blob: bytesToB64(bytes) };
    if (v instanceof Date) {
      var ms = v.getTime();
      if (Number.isNaN(ms)) throw new ZikriyonError("invalid Date parameter", { code: "invalid_params" });
      return ms * 1000; // DATETIME is microseconds since 1970 (UTC)
    }
    if (typeof v === "bigint") return v.toString();
    if (typeof v === "number") {
      if (!Number.isFinite(v)) throw new ZikriyonError("NaN and Infinity cannot be stored", { code: "invalid_params" });
      if (Number.isInteger(v) && !Number.isSafeInteger(v)) {
        throw new ZikriyonError("integer is outside JavaScript's safe range; pass it as a string", { code: "invalid_params" });
      }
      return v;
    }
    if (typeof v === "function" || typeof v === "symbol") {
      throw new ZikriyonError("unsupported parameter type: " + typeof v, { code: "invalid_params" });
    }
    return v; // string, boolean, array/object (stored as JSON)
  }

  function decodeValue(v, decodeBlobs) {
    if (decodeBlobs && v !== null && typeof v === "object" && !Array.isArray(v)) {
      var keys = Object.keys(v);
      if (keys.length === 1 && keys[0] === "$blob" && typeof v.$blob === "string") {
        return b64ToBytes(v.$blob);
      }
    }
    return v;
  }

  function buildWhere(where, params) {
    if (where === undefined || where === null) return "";
    if (!isPlainObject(where)) {
      throw new ZikriyonError("where must be an object like { id: 1 }", { code: "invalid_where" });
    }
    var parts = [];
    Object.keys(where).forEach(function (key) {
      var col = ident(key);
      var v = where[key];
      if (v === null || v === undefined) {
        parts.push(col + " IS NULL");
        return;
      }
      if (Array.isArray(v)) {
        if (v.length === 0) {
          parts.push("1 = 0");
          return;
        }
        v.forEach(function (x) { params.push(x); });
        parts.push(col + " IN (" + v.map(function () { return "?"; }).join(", ") + ")");
        return;
      }
      if (isPlainObject(v)) {
        var ops = Object.keys(v);
        if (ops.length === 0) {
          throw new ZikriyonError("empty condition for " + col, { code: "invalid_where" });
        }
        var sub = ops.map(function (op) {
          var lower = op.toLowerCase();
          if (!Object.prototype.hasOwnProperty.call(OPERATORS, lower)) {
            throw new ZikriyonError("unknown operator: " + op, { code: "invalid_where" });
          }
          var sqlOp = OPERATORS[lower];
          var x = v[op];
          if (x === null || x === undefined) {
            if (sqlOp === "=") return col + " IS NULL";
            if (sqlOp === "!=") return col + " IS NOT NULL";
            throw new ZikriyonError("cannot compare " + col + " with null using " + op, { code: "invalid_where" });
          }
          params.push(x);
          return col + " " + sqlOp + " ?";
        });
        parts.push("(" + sub.join(" AND ") + ")");
        return;
      }
      params.push(v);
      parts.push(col + " = ?");
    });
    return parts.length ? " WHERE " + parts.join(" AND ") : "";
  }

  function buildOrderBy(orderBy) {
    if (orderBy === undefined || orderBy === null) return "";
    var items;
    if (typeof orderBy === "string") items = [orderBy];
    else if (Array.isArray(orderBy)) items = orderBy;
    else if (isPlainObject(orderBy)) {
      items = Object.keys(orderBy).map(function (k) {
        return (String(orderBy[k]).toLowerCase() === "desc" ? "-" : "") + k;
      });
    } else {
      throw new ZikriyonError("orderBy must be a string, array or object", { code: "invalid_argument" });
    }
    if (items.length === 0) return "";
    return " ORDER BY " + items.map(function (item) {
      var s = String(item);
      var desc = false;
      if (s.charAt(0) === "-") { desc = true; s = s.slice(1); }
      return ident(s) + (desc ? " DESC" : " ASC");
    }).join(", ");
  }

  // ---- results ----------------------------------------------------------

  class Result {
    constructor(data, decodeBlobs) {
      this.columns = data.columns || [];
      this.rows = (data.rows || []).map(function (row) {
        return row.map(function (v) { return decodeValue(v, decodeBlobs); });
      });
      this.rowsAffected = data.rows_affected || 0;
      this.lastInsertId = data.last_insert_id === undefined ? null : data.last_insert_id;
    }
    rowToObject(row) {
      var o = {};
      for (var i = 0; i < this.columns.length; i++) o[this.columns[i]] = row[i];
      return o;
    }
    /** All rows as objects: [{ id: 1, name: "A" }, ...] */
    get objects() {
      var self = this;
      return this.rows.map(function (r) { return self.rowToObject(r); });
    }
    /** The first row as an object, or null. */
    get first() {
      return this.rows.length ? this.rowToObject(this.rows[0]) : null;
    }
  }

  // ---- client -----------------------------------------------------------

  class Client {
    constructor(url, key, options) {
      if (typeof url !== "string" || !url) {
        throw new ZikriyonError("a server URL is required", { code: "invalid_config" });
      }
      if (typeof key !== "string" || !key) {
        throw new ZikriyonError("an API key is required", { code: "invalid_config" });
      }
      var o = options || {};
      this.url = url.replace(/\/+$/, "");
      this.key = key;
      this.timeoutMs = o.timeoutMs === undefined ? 15000 : o.timeoutMs;
      this.decodeBlobs = o.decodeBlobs !== false;
      var f = o.fetch || global.fetch;
      if (typeof f !== "function") {
        throw new ZikriyonError("fetch is not available; use Node 18+ or pass options.fetch", { code: "invalid_config" });
      }
      this._fetch = function (u, init) { return f.call(global, u, init); };
      this._rawFetch = f;
    }

    async _request(method, path, body) {
      var ctl = typeof AbortController === "function" ? new AbortController() : null;
      var timer = ctl && this.timeoutMs > 0 ? setTimeout(function () { ctl.abort(); }, this.timeoutMs) : null;
      var res;
      try {
        res = await this._fetch(this.url + path, {
          method: method,
          headers: { Authorization: "Bearer " + this.key, "Content-Type": "application/json" },
          body: body === undefined ? undefined : JSON.stringify(body),
          signal: ctl ? ctl.signal : undefined
        });
      } catch (e) {
        var timedOut = e && e.name === "AbortError";
        throw new ZikriyonError(
          timedOut ? "the request timed out" : "cannot reach the database server: " + (e && e.message),
          { code: timedOut ? "timeout" : "network_error", status: 0 }
        );
      } finally {
        if (timer) clearTimeout(timer);
      }
      var text = await res.text();
      var data = null;
      try { data = text ? JSON.parse(text) : null; } catch (e) { /* not JSON */ }
      if (!res.ok) {
        var err = data && data.error;
        throw new ZikriyonError(err ? err.message : "HTTP " + res.status, {
          code: err ? err.code : "http_error",
          status: res.status,
          statementIndex: err ? err.statement_index : undefined
        });
      }
      return data;
    }

    /** Run one SQL statement. Returns a Result (rows, columns, rowsAffected, lastInsertId, objects, first). */
    async sql(sql, params) {
      if (params !== undefined && !Array.isArray(params)) {
        throw new ZikriyonError("params must be an array", { code: "invalid_params" });
      }
      var data = await this._request("POST", "/v1/query", {
        sql: sql,
        params: (params || []).map(encodeParam)
      });
      return new Result(data, this.decodeBlobs);
    }

    /** Run a SELECT and return the rows as objects. */
    async query(sql, params) {
      return (await this.sql(sql, params)).objects;
    }

    /** Run several statements as ONE atomic transaction. Items: "sql" | ["sql", params] | { sql, params }. */
    async batch(statements) {
      if (!Array.isArray(statements) || statements.length === 0) {
        throw new ZikriyonError("batch needs a non-empty array of statements", { code: "invalid_argument" });
      }
      var body = {
        statements: statements.map(function (s) {
          var sql, params;
          if (typeof s === "string") { sql = s; params = []; }
          else if (Array.isArray(s)) { sql = s[0]; params = s[1] || []; }
          else { sql = s.sql; params = s.params || []; }
          return { sql: sql, params: params.map(encodeParam) };
        })
      };
      var data = await this._request("POST", "/v1/batch", body);
      var blobs = this.decodeBlobs;
      return data.results.map(function (r) { return new Result(r, blobs); });
    }

    /** Names of the tables this key can see. */
    async tables() {
      return (await this._request("GET", "/v1/tables")).tables;
    }

    /** Schema of one table. */
    async schema(name) {
      return this._request("GET", "/v1/tables/" + ident(name));
    }

    /** Server health (no key needed on the server side). */
    async health() {
      return this._request("GET", "/v1/health");
    }

    /** Create an end-user account (needs an app/API key). Returns { token, user, expires }. */
    async signup(email, password) {
      return this._request("POST", "/v1/auth/signup", { email: email, password: password });
    }

    /** Log an end user in. Returns { token, user, expires }. */
    async login(email, password) {
      return this._request("POST", "/v1/auth/login", { email: email, password: password });
    }

    /** End the current session (call it on a client made with withSession). */
    async logout() {
      return this._request("POST", "/v1/auth/logout", {});
    }

    /** The signed-in user: { user: { id, email } }. */
    async me() {
      return this._request("GET", "/v1/auth/me");
    }

    /** A client that acts as a signed-in user (row-level policies apply). */
    withSession(token) {
      return new Client(this.url, token, {
        timeoutMs: this.timeoutMs,
        decodeBlobs: this.decodeBlobs,
        fetch: this._rawFetch
      });
    }

    /** Helper for simple operations on one table. */
    table(name) {
      return new Table(this, name);
    }
  }

  class Table {
    constructor(db, name) {
      this.db = db;
      this.name = ident(name);
    }

    /** insert({ id: 1, name: "A" }) -> Result (check .lastInsertId) */
    async insert(row) {
      if (!isPlainObject(row)) throw new ZikriyonError("insert needs an object", { code: "invalid_argument" });
      var cols = Object.keys(row).map(ident);
      if (cols.length === 0) throw new ZikriyonError("insert needs at least one column", { code: "invalid_argument" });
      var sql = "INSERT INTO " + this.name + " (" + cols.join(", ") + ") VALUES (" +
        cols.map(function () { return "?"; }).join(", ") + ")";
      return this.db.sql(sql, cols.map(function (c) { return row[c]; }));
    }

    /** insertMany([{...}, {...}]) -> { rowsAffected }. All rows are inserted atomically. */
    async insertMany(rows) {
      if (!Array.isArray(rows) || rows.length === 0) {
        throw new ZikriyonError("insertMany needs a non-empty array", { code: "invalid_argument" });
      }
      var cols = Object.keys(rows[0]).map(ident);
      if (cols.length === 0) throw new ZikriyonError("rows need at least one column", { code: "invalid_argument" });
      rows.forEach(function (r) {
        if (!isPlainObject(r) || Object.keys(r).length !== cols.length ||
            !cols.every(function (c) { return Object.prototype.hasOwnProperty.call(r, c); })) {
          throw new ZikriyonError("every row must have the same columns", { code: "invalid_argument" });
        }
      });
      var perStatement = Math.max(1, Math.floor(MAX_PARAMS_PER_STATEMENT / cols.length));
      var tuple = "(" + cols.map(function () { return "?"; }).join(", ") + ")";
      var head = "INSERT INTO " + this.name + " (" + cols.join(", ") + ") VALUES ";
      var statements = [];
      for (var i = 0; i < rows.length; i += perStatement) {
        var chunk = rows.slice(i, i + perStatement);
        var params = [];
        chunk.forEach(function (r) { cols.forEach(function (c) { params.push(r[c]); }); });
        statements.push({ sql: head + chunk.map(function () { return tuple; }).join(", "), params: params });
      }
      if (statements.length > 100) {
        throw new ZikriyonError("too many rows for one call; insert them in several calls", { code: "invalid_argument" });
      }
      if (statements.length === 1) {
        var r1 = await this.db.sql(statements[0].sql, statements[0].params);
        return { rowsAffected: r1.rowsAffected };
      }
      var results = await this.db.batch(statements);
      return { rowsAffected: results.reduce(function (n, r) { return n + r.rowsAffected; }, 0) };
    }

    /**
     * select({ columns, where, orderBy, limit, offset }) -> array of row objects.
     * where: { id: 1 } | { age: { ">=": 18 } } | { id: [1, 2, 3] } | { deleted: null }
     * orderBy: "name" | "-age" | ["-age", "name"] | { age: "desc" }
     */
    async select(options) {
      var o = options || {};
      var cols = "*";
      if (o.columns !== undefined) {
        if (!Array.isArray(o.columns) || o.columns.length === 0) {
          throw new ZikriyonError("columns must be a non-empty array", { code: "invalid_argument" });
        }
        cols = o.columns.map(ident).join(", ");
      }
      var params = [];
      var sql = "SELECT " + cols + " FROM " + this.name + buildWhere(o.where, params) + buildOrderBy(o.orderBy);
      if (o.limit !== undefined) sql += " LIMIT " + nonNegInt(o.limit, "limit");
      if (o.offset !== undefined) sql += " OFFSET " + nonNegInt(o.offset, "offset");
      return this.db.query(sql, params);
    }

    /** The first matching row, or null. */
    async first(where, options) {
      var o = Object.assign({}, options || {}, { where: where, limit: 1 });
      var rows = await this.select(o);
      return rows.length ? rows[0] : null;
    }

    /** Number of matching rows. */
    async count(where) {
      var params = [];
      var res = await this.db.sql("SELECT COUNT(*) FROM " + this.name + buildWhere(where, params), params);
      return Number(res.rows[0][0]);
    }

    /** update({ id: 1 }, { name: "B" }). An empty `where` is refused unless options.all === true. */
    async update(where, set, options) {
      if (!isPlainObject(set) || Object.keys(set).length === 0) {
        throw new ZikriyonError("update needs the values to set", { code: "invalid_argument" });
      }
      this._requireWhere(where, options, "update");
      var cols = Object.keys(set).map(ident);
      var params = cols.map(function (c) { return set[c]; });
      var sql = "UPDATE " + this.name + " SET " + cols.map(function (c) { return c + " = ?"; }).join(", ") +
        buildWhere(where, params);
      return this.db.sql(sql, params);
    }

    /** delete({ id: 1 }). An empty `where` is refused unless options.all === true. */
    async delete(where, options) {
      this._requireWhere(where, options, "delete");
      var params = [];
      var sql = "DELETE FROM " + this.name + buildWhere(where, params);
      return this.db.sql(sql, params);
    }

    _requireWhere(where, options, what) {
      var empty = where === undefined || where === null || (isPlainObject(where) && Object.keys(where).length === 0);
      if (empty && !(options && options.all === true)) {
        throw new ZikriyonError(
          what + " without a condition would change every row; pass { all: true } if that is what you want",
          { code: "unsafe_operation" }
        );
      }
    }
  }

  // ---- public API ---------------------------------------------------------

  function Zikriyon(url, key, options) {
    return new Client(url, key, options);
  }

  /**
   * Find a running server: tries the local Android/PC app first, then the cloud URL.
   *   const db = await Zikriyon.connect({ key: "zk_pub_...", cloud: "https://myshop.zeaipc.in.net" });
   * Note: browsers on HTTPS pages may block http://localhost (Safari always does);
   * use the cloud URL there.
   */
  Zikriyon.connect = async function (options) {
    var o = options || {};
    var urls = (o.urls && o.urls.length ? o.urls : ["http://localhost:7860", "http://127.0.0.1:7860"])
      .concat(o.cloud ? [o.cloud] : []);
    var f = o.fetch || global.fetch;
    for (var i = 0; i < urls.length; i++) {
      var base = urls[i].replace(/\/+$/, "");
      var ctl = typeof AbortController === "function" ? new AbortController() : null;
      var timer = ctl ? setTimeout(function () { ctl.abort(); }, o.probeMs || 1500) : null;
      try {
        var r = await f.call(global, base + "/v1/health", { signal: ctl ? ctl.signal : undefined });
        if (r.ok) return new Client(base, o.key, o);
      } catch (e) {
        /* try the next URL */
      } finally {
        if (timer) clearTimeout(timer);
      }
    }
    throw new ZikriyonError("no Zikriyon server found at: " + urls.join(", "), { code: "not_found" });
  };

  Zikriyon.Client = Client;
  Zikriyon.Error = ZikriyonError;
  Zikriyon.version = VERSION;

  if (typeof module === "object" && module && module.exports) module.exports = Zikriyon;
  else global.Zikriyon = Zikriyon;
})(typeof globalThis !== "undefined" ? globalThis : typeof self !== "undefined" ? self : this);
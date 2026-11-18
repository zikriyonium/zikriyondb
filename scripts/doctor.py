#!/usr/bin/env python3
# ZikriyonDB doctor: idempotent repair + build + tests + feature report.
# python3 scripts/doctor.py [--fix] [--no-build] [--smoke]
import os, re, subprocess, sys, tarfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIX, NOBUILD, SMOKE = "--fix" in sys.argv, "--no-build" in sys.argv, "--smoke" in sys.argv
os.environ["PATH"] = str(Path.home() / ".cargo/bin") + os.pathsep + os.environ["PATH"]
S, R, E, Q = (ROOT / f"crates/{c}/src" for c in ("zdb-server", "zdb-relay", "zdb-engine", "zdb-sql"))
ICON = {"ok": "  ✓", "fixed": "  ⚙", "warn": "  ⚠", "fail": "  ✗"}
tally = {k: 0 for k in ICON}
SKIP = re.compile(r"(^|/)(target|\.git)(/|$)")

def rep(st, msg):
    tally[st] += 1
    print(ICON[st], msg, flush=True)

def rd(p): return Path(p).read_text(encoding="utf-8")
def wr(p, t): Path(p).write_text(t, encoding="utf-8")

def dedupe(t, block):
    i = t.find(block)
    return t if i < 0 else t[: i + len(block)] + t[i + len(block):].replace(block, "")

def patch(path, name, fn):
    p = Path(path)
    if not p.exists():
        return rep("warn", f"{name}: {p.relative_to(ROOT)} not found")
    t = rd(p)
    new, st = fn(t)
    if st.startswith("fail"):
        return rep("fail", f"{name}: {st[5:]}")
    if new == t:
        return rep("ok", name)
    if FIX:
        wr(p, new); rep("fixed", name)
    else:
        rep("warn", f"{name}: needs repair (run with --fix)")

def add(anchor, lines, before=False, marker=None):
    block = "".join(l + "\n" for l in lines)
    def f(t):
        if (marker or lines[0].strip()) in t:
            return dedupe(t, block), "ok"
        a = anchor + "\n"
        i = t.find(a)
        if i < 0:
            return t, f"fail:anchor not found -> {anchor.strip()}"
        j = i if before else i + len(a)
        return t[:j] + block + t[j:], "ok"
    return f

def sub(old, new):
    def f(t):
        if new in t: return t, "ok"
        if old in t: return t.replace(old, new), "ok"
        return t, f"fail:neither old nor new text found -> {old.strip()[:70]}"
    return f

def rx(pattern, repl, flags=re.M | re.S, need=None):
    def f(t):
        if need and need in t: return t, "ok"
        return re.sub(pattern, repl, t, flags=flags), "ok"
    return f

def mods(src, names, tests=()):
    def f(t):
        out = t
        for n in names:
            exists = (src / f"{n}.rs").exists() or (src / n / "mod.rs").exists()
            line = f"pub mod {n};\n"
            c = out.count(line)
            if c > 1: out = dedupe(out, line)
            elif c == 0 and exists:
                m = list(re.finditer(r"^pub mod \w+;\n", out, re.M))
                pos = m[-1].end() if m else 0
                out = out[:pos] + line + out[pos:]
            elif c == 1 and not exists:
                return t, f"fail:lib.rs declares '{n}' but its file is missing"
        for n in tests:
            if (src / f"{n}.rs").exists():
                if f"mod {n};" not in out: out += f"\n#[cfg(test)]\nmod {n};\n"
                else: out = dedupe(out, f"#[cfg(test)]\nmod {n};\n")
        return out, "ok"
    return f

DRAIN = """    // Plaintext that arrived together with the last handshake messages is
    // already inside rustls; no later socket read would ever bring it out.
    let mut early = Vec::new();
    let mut peer_closed = false;
    let mut scratch = vec![0u8; CHUNK];
    loop {
        match conn.reader().read(&mut scratch) {
            Ok(0) => {
                peer_closed = true;
                break;
            }
            Ok(n) => early.extend_from_slice(&scratch[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        }
    }
    if !early.is_empty() {
        (&bridge_end).write_all(&early)?;
    }
    if peer_closed {
        let _ = bridge_end.shutdown(Shutdown::Write);
    }""".split("\n")

def create_table_unique(t):
    if "create_index_inner" in t: return t, "ok"
    m = re.search(r"fn exec_create_table\(\s*&mut self,\s*(\w+): &(?:zdb_sql::)?CreateTable", t)
    anchor = "        self.create_table(schema)?;\n"
    if not m or anchor not in t:
        return t, "fail:cannot find exec_create_table / `self.create_table(schema)?;`"
    v = m.group(1)
    blk = (f"        for c in {v}.columns.iter().filter(|c| c.unique) {{\n"
           f"            let index_name = format!(\"{{}}_{{}}_key\", {v}.name, c.name);\n"
           f"            self.create_index_inner(&{v}.name, &index_name, &[c.name.as_str()], true)?;\n"
           "        }\n")
    return t.replace(anchor, anchor + blk, 1), "ok"

def repairs():
    print("\n== Repairs (idempotent) ==")
    patch(S / "lib.rs", "server modules", mods(S, ["accounts","auth","authz","cli","config","json","pairing","password","ratelimit","rls","routes","server","site","site_cmds","tls","tls_bridge","tls_reload","tunnel_client","tunnel_cmds","tunnel_http","tunnel_proto","tunnel_tls","util"]))
    patch(R / "lib.rs", "relay modules", mods(R, ["cli","config","pages","relay","server","sessions","tls_cmds","tlscfg","tlsgen","upgrade"], ["tls_e2e_tests", "upgrade_tests"]))
    rt = S / "routes.rs"
    patch(rt, "routes: site field", add("    limiter: Mutex<RateLimiter>,", ["    pub(crate) site: std::sync::OnceLock<crate::site::Site>,"]))
    patch(rt, "routes: site init", add("            limiter: Mutex::new(RateLimiter::new()),", ["            site: std::sync::OnceLock::new(),"]))
    patch(rt, "routes: site hook", add("        let mut reply = self.dispatch(req, now);", ["        if let Some(reply) = self.site.get().and_then(|site| site.serve(req)) {", "            return reply;", "        }"], before=True, marker="self.site.get()"))
    cl = S / "cli.rs"
    patch(cl, "cli: site command", add('        "policy" => cmd_policy(rest),', ['        "site" => crate::site_cmds::run(rest),'], marker='"site" =>'))
    patch(cl, "cli: link command", sub('"link" => cmd_link(rest),', '"link" => crate::tunnel_cmds::link(rest),'))
    patch(cl, "cli: public page on serve", add("    let handle = server::start_with_policies(cfg, db, policies)?;", ["    crate::site::enable_for(&handle.app(), &config_path);"], marker="site::enable_for"))
    patch(cl, "cli: tunnel with TLS", sub("tunnel_client::spawn(handle.app(), s)", "crate::tunnel_cmds::spawn_for_serve(handle.app(), &config_path, s)"))
    patch(cl, "cli: old link fn", rx(r"(?<!#\[allow\(dead_code\)\]\n)^fn cmd_link\(", "#[allow(dead_code)]\nfn cmd_link(", flags=re.M, need="allow(dead_code)]\nfn cmd_link"))
    rc = R / "cli.rs"
    patch(rc, "relay cli: tls-enable", sub('"tls-enable" => cmd_tls_enable(rest),', '"tls-enable" => crate::tls_cmds::tls_enable(rest),'))
    patch(rc, "relay cli: old tls-enable removed", rx(r"^fn cmd_tls_enable\(.*?^\}\n\n?", ""))
    patch(rc, "relay cli: reloading certificate", sub("let config = tls::server_config(&c, &k)?;", "let config = zdb_server::tls_reload::server_config_reloading(&c, &k)?;"))
    patch(rc, "relay cli: pin/webpki in link", rx(r"(let link = format_link\(&TunnelSettings \{.*?\n    \}\);\n)", r"\1    let link = crate::tlscfg::add_pin_to_link(&link, &path);\n", need="add_pin_to_link"))
    rs = R / "server.rs"
    patch(rs, "relay: friendly pages", rx(r"^    send\(req, reply\);\n(?=\}\n)", "    send(req, crate::pages::friendly(&info, reply));\n", flags=re.M, need="pages::friendly"))
    patch(rs, "relay: connection decider", sub("let prepared = prepare_connection(stream, tls2.as_ref());", "let prepared = crate::upgrade::prepare_connection(stream, tls2.as_ref());"))
    patch(rs, "relay: old decider removed", rx(r"^fn prepare_connection\(.*?^\}\n\n?", ""))
    patch(rs, "relay: imports", sub("use zdb_server::tls_bridge::{accept_tls, ServerConfig};", "use zdb_server::tls_bridge::ServerConfig;"))
    tb = S / "tls_bridge.rs"
    patch(tb, "bridge: alpn parameter", sub("fn start(mut conn: Connection, mut sock: TcpStream) -> io::Result<TcpStream> {", "pub(crate) fn start(mut conn: Connection, mut sock: TcpStream, alpn: Option<&[u8]>) -> io::Result<TcpStream> {"))
    patch(tb, "bridge: alpn check", sub("    if conn.alpn_protocol() != Some(TUNNEL_ALPN) {", "    if alpn.is_some_and(|want| conn.alpn_protocol() != Some(want)) {"))
    patch(tb, "bridge: callers", rx(r"start\(Connection::from\(conn\), sock\)", "start(Connection::from(conn), sock, Some(TUNNEL_ALPN))", flags=0))
    patch(tb, "bridge: early data after handshake", add("    let _ = bridge_end.set_nodelay(true);", DRAIN, marker="peer_closed"))
    tc = S / "tunnel_client.rs"
    patch(tc, "client: https transport import", sub("use crate::tls_bridge::{connect_tls, ClientConfig};", "use crate::tls_bridge::ClientConfig;\nuse crate::tunnel_http::connect_stream;"))
    patch(tc, "client: connect", sub("match connect_tls(tcp, Arc::clone(config), name) {", "match connect_stream(tcp, Arc::clone(config), name, &s.relay) {"))
    patch(E / "catalog.rs", "catalog: index access", sub("    tree: KvTree,\n", "    pub(crate) tree: KvTree,\n"))
    d = E / "database.rs"
    patch(d, "db: index module", add("mod exec;", ["mod index;"]))
    patch(d, "db: index tests", add("mod autoinc_tests;", ["", "#[cfg(test)]", "mod index_tests;"], marker="mod index_tests;"))
    patch(d, "db: update wrapper", sub("    pub fn update(&mut self, table: &str, pk: &[Value], row: Row) -> Result<bool> {", "    fn update_raw(&mut self, table: &str, pk: &[Value], row: Row) -> Result<bool> {"))
    patch(d, "db: delete wrapper", sub("    pub fn delete(&mut self, table: &str, pk: &[Value]) -> Result<bool> {", "    fn delete_raw(&mut self, table: &str, pk: &[Value]) -> Result<bool> {"))
    patch(d, "db: index on insert", add("            tree.insert(&mut db.store, &key, &data)?;", ["            db.index_after_insert(&meta, &row, &key)?;"]))
    patch(d, "db: indexes on drop table", add("            KvTree::open(meta.root).destroy(&mut db.store)?;", ["            db.drop_all_indexes(name)?;"], before=True))
    ex = E / "database/exec.rs"
    patch(ex, "exec: old index arm removed", rx(r"^            Statement::CreateIndex\(_\) \| Statement::DropIndex \{ \.\. \} => \{\n.*?^            \}\n", ""))
    patch(ex, "exec: CREATE/DROP INDEX", add("            Statement::Insert(i) => self.exec_insert(&i, params),", ["            Statement::CreateIndex(ci) => self.exec_create_index(&ci),", "            Statement::DropIndex { name, if_exists } => self.exec_drop_index(&name, if_exists),"], before=True, marker="exec_create_index"))
    patch(ex, "exec: index planner", sub("    fn source_rows(\n", "    fn source_rows_scan(\n"))
    patch(ex, "exec: planner module", add("mod join;", ["mod index_plan;"], before=True))
    patch(ex, "exec: column UNIQUE", create_table_unique)
    patch(E / "database/index.rs", "index: visibility", sub("    fn create_index_inner(", "    pub(super) fn create_index_inner("))
    patch(E / "database/index.rs", "index: tree verify", add("                let itree = KvTree::open(ix.root);", ["                itree.verify(&self.store)?;"], marker="itree.verify"))
    patch(E / "database/maintenance.rs", "check: verifies indexes", add("        report.total_pages = self.store.page_count();", ["        self.check_indexes()?;"], before=True))
    def col_unique(t):
        m = re.search(r"pub struct ColumnDef \{.*?\n\}", t, re.S)
        if not m: return t, "fail:ColumnDef not found"
        blk = m.group(0)
        if "pub unique: bool" in blk: return t, "ok"
        if "    pub default_now: bool,\n" not in blk: return t, "fail:ColumnDef.default_now not found"
        return t.replace(blk, blk.replace("    pub default_now: bool,\n", "    pub default_now: bool,\n    /// `UNIQUE`: the column gets a unique index.\n    pub unique: bool,\n")), "ok"
    patch(Q / "ast.rs", "sql: ColumnDef.unique", col_unique)
    patch(Q / "parser.rs", "sql: UNIQUE keyword", rx(r'(                def\.autoincrement = true;\n)(            \} else if self\.accept_kw\("DEFAULT"\) \{)', r'\1            } else if self.accept_kw("UNIQUE") {\n                def.unique = true;\n\2', need="def.unique = true;"))
    lit = r"^(\s*)default_now: (true|false),\n(?!\s*unique:)"
    for f in [Q / "parser.rs"] + sorted((ROOT / "crates/zdb-sql/tests").glob("*.rs")):
        patch(f, f"sql: literals in {f.name}", rx(lit, r"\1default_now: \2,\n\1unique: false,\n", flags=re.M))
    stale = R.parent / "tests/e2e_tls.rs"
    if stale.exists():
        if FIX: stale.unlink(); rep("fixed", "removed crates/zdb-relay/tests/e2e_tls.rs (crashes on Android linker)")
        else: rep("warn", "stale tests/e2e_tls.rs (--fix removes it)")

def statics():
    print("\n== Project checks ==")
    miss = [p for p in (ROOT / "crates").rglob("*.rs") if not SKIP.search(str(p.relative_to(ROOT))) and "SPDX-License-Identifier" not in rd(p).split("\n", 1)[0]]
    if not miss: rep("ok", "SPDX header on every Rust file")
    elif FIX:
        for p in miss: wr(p, "// SPDX-License-Identifier: BUSL-1.1\n" + rd(p))
        rep("fixed", f"SPDX header added to {len(miss)} file(s)")
    else: rep("warn", f"{len(miss)} Rust file(s) without SPDX header (--fix adds it)")
    ct = rd(ROOT / "Cargo.toml") if (ROOT / "Cargo.toml").exists() else ""
    rep("ok" if 'license = "BUSL-1.1"' in ct else "fail", "Cargo.toml: license = BUSL-1.1")
    lic = rd(ROOT / "LICENSE") if (ROOT / "LICENSE").exists() else ""
    ok = all(s in lic for s in ("Business Source License", "ZEAIPC", "Apache License, Version 2.0"))
    rep("ok" if ok else "fail", "LICENSE: BSL 1.1 text, ZEAIPC as licensor, Apache-2.0 change licence")
    pat, hits = re.compile(r"zk_(?:sec|tun|pub|ses)_[0-9a-f]{32,}"), []
    for dp, dn, fn in os.walk(ROOT):
        dn[:] = [x for x in dn if x not in ("target", ".git")]
        for f in fn:
            p = Path(dp) / f
            try:
                if p.stat().st_size < 2_000_000 and pat.search(p.read_text(errors="ignore")): hits.append(str(p.relative_to(ROOT)))
            except OSError: pass
    rep("fail" if hits else "ok", "no real API keys or tunnel tokens in files" if not hits else f"REAL KEYS FOUND in: {', '.join(hits)}")
    for kp in ROOT.rglob("*.jks"):
        if not SKIP.search(str(kp.relative_to(ROOT))): rep("warn", f"keystore inside project: {kp.relative_to(ROOT)} (keep it out of zips and git)")

FEATURES = {
 "Storage: pager, WAL, B+Tree, overflow, KV": ["crates/zdb-storage/src/wal.rs", "crates/zdb-storage/src/btree/mod.rs", "crates/zdb-storage/src/kv.rs"],
 "SQL parser": ["crates/zdb-sql/src/parser.rs"],
 "SQL engine: JOIN, AUTOINCREMENT": ["crates/zdb-engine/src/database/exec/join.rs", "crates/zdb-engine/src/database/autoinc_tests.rs"],
 "Secondary indexes + UNIQUE": ["crates/zdb-engine/src/database/index.rs", "crates/zdb-engine/src/database/exec/index_plan.rs", "crates/zdb-engine/src/database/index_tests.rs"],
 "HTTP server, keys, RLS, accounts": ["crates/zdb-server/src/rls.rs", "crates/zdb-server/src/accounts.rs", "crates/zdb-server/src/routes.rs"],
 "Tunnel: TLS 1.3, reload, HTTPS(443)": ["crates/zdb-server/src/tls.rs", "crates/zdb-server/src/tls_bridge.rs", "crates/zdb-server/src/tls_reload.rs", "crates/zdb-server/src/tunnel_http.rs", "crates/zdb-server/src/tunnel_tls.rs", "crates/zdb-server/src/tunnel_cmds.rs"],
 "Relay: TLS, HTTP upgrade, friendly pages": ["crates/zdb-relay/src/tlscfg.rs", "crates/zdb-relay/src/tls_cmds.rs", "crates/zdb-relay/src/upgrade.rs", "crates/zdb-relay/src/pages.rs"],
 "Public page on every device URL": ["crates/zdb-server/src/site.rs", "crates/zdb-server/src/site_cmds.rs"],
 "JS and PHP clients": ["clients/js/zikriyon.js", "clients/php/zikriyon.php"],
 "Licence files": ["LICENSE", "NOTICE", "licenses/Apache-2.0.txt"],
 "Deploy: Caddy, systemd, certbot, VPS setup": ["deploy/Caddyfile", "deploy/zikriyon-relay.service", "deploy/certbot-deploy-hook.sh", "deploy/vps-setup.sh"],
}
TODO = ["Table-level UNIQUE (a, b) and index range scans / indexes in JOINs", "ALTER TABLE, subqueries, UNION", "Email verification and password reset", "JOIN for signed-in (RLS) users",
        "Binary files (images) on the public page", "Wildcard certificate (DNS-01) once >50 new users per week", "Android app (prompts are ready; the app itself is not built yet)", "Fuzzing and benchmarks"]

def features():
    print("\n== Built as intended? ==")
    for name, files in FEATURES.items():
        gone = [f for f in files if not (ROOT / f).exists()]
        rep("fail" if gone else "ok", name + (f"  (missing: {', '.join(gone)})" if gone else ""))
    print("\n== Not built yet (planned) ==")
    for t in TODO: print("   -", t)

def cargo(args, log):
    env = dict(os.environ)
    try:
        mem = int(re.search(r"MemTotal:\s+(\d+)", open("/proc/meminfo").read()).group(1)) // 1024
        if mem < 3500: env.setdefault("CARGO_BUILD_JOBS", "1" if mem < 2500 else "2")
    except OSError: pass
    with open(log, "w") as fh:
        rc = subprocess.run(["cargo"] + args, cwd=ROOT, stdout=fh, stderr=subprocess.STDOUT, env=env).returncode
    return rc, Path(log).read_text(errors="replace")

def build_and_test():
    print("\n== Build + tests (first run can take 10-25 minutes on a small VPS) ==", flush=True)
    (ROOT / "target").mkdir(exist_ok=True)
    rc, out = cargo(["test", "--workspace", "--no-fail-fast"], str(ROOT / "target/doctor-test.log"))
    rows = []
    for chunk in re.split(r"\n\s+Running ", out)[1:]:
        name = re.search(r"([a-z0-9_]+)-[0-9a-f]{12,}", chunk)
        res = re.search(r"test result: (\w+)\. (\d+) passed; (\d+) failed", chunk)
        if res and int(res.group(2)) + int(res.group(3)) > 0: rows.append((name.group(1) if name else "?", res.group(1), int(res.group(2)), int(res.group(3))))
    for n, st, p, f in rows: print(f"   {n:<22} {p:>4} passed {f:>3} failed")
    failed = re.findall(r"^test (\S+) \.\.\. FAILED", out, re.M)
    errors = re.findall(r"^error(?:\[E\d+\])?: .*\n\s+--> .*", out, re.M)
    total = sum(p for _, _, p, _ in rows)
    if rc == 0 and not failed: rep("ok", f"cargo test: {total} tests passed")
    else:
        rep("fail", f"cargo test failed (log: target/doctor-test.log)")
        for e in errors[:6]: print("      " + e.replace("\n", "\n      "))
        for f in failed[:12]: print("      FAILED:", f)
        print("      Send me:  tail -n 60 target/doctor-test.log")
    rc, out = cargo(["clippy", "--workspace", "--all-targets"], str(ROOT / "target/doctor-clippy.log"))
    warns = [l for l in re.findall(r"^warning: .*(?:\n\s+--> .*)?", out, re.M) if "generated" not in l]
    rep("ok" if rc == 0 and not warns else "warn", f"clippy: {len(warns)} warning(s)" + ("" if rc == 0 else ", did not finish"))
    for w in warns[:5]: print("      " + w)
    if SMOKE and (ROOT / "scripts/smoke.sh").exists():
        r = subprocess.run(["bash", "scripts/smoke.sh"], cwd=ROOT, capture_output=True, text=True, timeout=900)
        print((r.stdout + r.stderr)[-1500:])
        rep("ok" if r.returncode == 0 else "fail", "scripts/smoke.sh")

def host():
    print("\n== This server ==")
    for svc in ("caddy", "zikriyon-relay"):
        r = subprocess.run(["systemctl", "is-active", svc], capture_output=True, text=True)
        print(f"   {svc}: {r.stdout.strip() or 'not installed'}")

def main():
    if not (ROOT / "Cargo.toml").exists() or not (ROOT / "crates").is_dir():
        sys.exit("Run this inside the ZikriyonDB project (scripts/doctor.py).")
    if subprocess.run(["cargo", "--version"], capture_output=True).returncode != 0 and not NOBUILD:
        sys.exit("cargo not found. Install Rust:  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y")
    if FIX:
        out = Path.home() / f"zikriyondb-backup-{time.strftime('%Y%m%d-%H%M%S')}.tgz"
        with tarfile.open(out, "w:gz") as t:
            t.add(ROOT, arcname="zikriyondb", filter=lambda i: None if SKIP.search(i.name) else i)
        print("backup:", out)
    repairs(); statics(); features()
    if not NOBUILD: build_and_test()
    host()
    print(f"\nSummary: {tally['ok']} ok, {tally['fixed']} repaired, {tally['warn']} warnings, {tally['fail']} failures")
    if tally["warn"] and not FIX: print("Run again with --fix to repair the warnings.")
    sys.exit(1 if tally["fail"] else 0)

main()

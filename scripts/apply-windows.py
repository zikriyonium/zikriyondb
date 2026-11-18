#!/usr/bin/env python3
"""Adds the desktop binary and the winres build-dependency to crates/zdb-server/Cargo.toml.
Run once from the repo root:  python3 scripts/apply-windows.py
"""
import pathlib, sys

p = pathlib.Path("crates/zdb-server/Cargo.toml")
t = p.read_text()
changed = False

if 'name = "zikriyondb"' not in t:
    anchor = '[[bin]]\nname = "zikriyon"\npath = "src/main.rs"\n'
    assert anchor in t, "[[bin]] block not found — paste the file to me"
    t = t.replace(anchor, anchor + '\n[[bin]]\nname = "zikriyondb"\npath = "src/bin/zikriyondb.rs"\n', 1)
    changed = True

if "[build-dependencies]" not in t:
    t = t.replace("[dev-dependencies]", '[build-dependencies]\nwinres = "0.1"\n\n[dev-dependencies]', 1)
    changed = True

if changed:
    p.write_text(t)
    print("patched  crates/zdb-server/Cargo.toml")
else:
    print("ok       crates/zdb-server/Cargo.toml (already patched)")

#!/usr/bin/env python3
"""Make ZikriyonDB build and run on Windows.

Only one place blocks it: zdb-server/src/auth.rs generates keys from
/dev/urandom and refuses on non-unix. Everything else is already portable
(zdb-storage/src/fileio.rs has a windows FileExt impl, the relay's 0o600
mode is already behind cfg(unix)).

Run from the repo root:  python3 scripts/port-windows.py
"""
import pathlib, re, sys

def edit(path, fn):
    p = pathlib.Path(path)
    if not p.exists():
        print("MISSING  " + path); sys.exit(1)
    t = p.read_text(); n = fn(t)
    print(("patched  " if n != t else "ok       ") + path)
    if n != t: p.write_text(n)

# 1) auth.rs: one portable random_bytes() instead of unix-only + a stub
def auth(t):
    old = '''/// Cryptographically secure random bytes from the operating system.
#[cfg(unix)]
pub fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("cannot open /dev/urandom: {e}"))?;
    let mut buf = vec![0u8; n];
    f.read_exact(&mut buf)
        .map_err(|e| format!("cannot read random bytes: {e}"))?;
    Ok(buf)
}

/// Cryptographically secure random bytes from the operating system.
#[cfg(not(unix))]
pub fn random_bytes(_n: usize) -> Result<Vec<u8>, String> {
    Err("key generation needs a unix-like system (Linux, macOS, Android)".into())
}'''
    new = '''/// Cryptographically secure random bytes from the operating system.
pub fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom")
            .map_err(|e| format!("cannot open /dev/urandom: {e}"))?;
        let mut buf = vec![0u8; n];
        f.read_exact(&mut buf)
            .map_err(|e| format!("cannot read random bytes: {e}"))?;
        Ok(buf)
    }
    #[cfg(not(unix))]
    {
        // Windows: BCryptGenRandom through getrandom, the same source ring uses.
        let mut buf = vec![0u8; n];
        getrandom::getrandom(&mut buf).map_err(|e| format!("cannot read random bytes: {e}"))?;
        Ok(buf)
    }
}'''
    if "getrandom::getrandom" in t:
        return t
    assert old in t, "random_bytes block not found — paste auth.rs to me"
    return t.replace(old, new, 1)

# 2) zdb-server/Cargo.toml: getrandom is already in the lock file via ring
def dep(t):
    if re.search(r'(?m)^getrandom\s*=', t):
        return t
    assert "[dependencies]" in t, "[dependencies] not found"
    return t.replace("[dependencies]", '[dependencies]\ngetrandom = "0.2"', 1)

edit("crates/zdb-server/src/auth.rs", auth)
edit("crates/zdb-server/Cargo.toml", dep)
print("\nnow:  cargo update -p getrandom --precise 0.2.17 2>/dev/null || true")
print("      rustup target add x86_64-pc-windows-gnu")
print("      cargo build --release --target x86_64-pc-windows-gnu -p zdb-server")

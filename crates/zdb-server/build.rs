// SPDX-License-Identifier: BUSL-1.1
//! Embeds the application icon and version info into the Windows binaries.
//! Uses windres directly (no helper crate), so a failure prints the real reason.
fn main() {
    println!("cargo:rerun-if-changed=assets/logo.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string());
    let icon = format!("{manifest}/assets/logo.ico");
    if !std::path::Path::new(&icon).exists() {
        println!("cargo:warning=icon not found: {icon}");
        return;
    }
    let out = std::env::var("OUT_DIR").unwrap_or_else(|_| ".".to_string());
    let rc_path = format!("{out}/zikriyon.rc");
    let res_path = format!("{out}/zikriyon_res.o");

    let ver = env!("CARGO_PKG_VERSION");
    let nums: Vec<u32> = ver
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .take(4)
        .map(|s| s.parse().unwrap_or(0))
        .collect();
    let mut v = [0u32; 4];
    for (i, n) in nums.iter().take(4).enumerate() {
        v[i] = *n;
    }
    let vnum = format!("{},{},{},{}", v[0], v[1], v[2], v[3]);
    let vdot = format!("{}.{}.{}.{}", v[0], v[1], v[2], v[3]);

    let rc = format!(
        r#"1 ICON "{icon}"
1 VERSIONINFO
FILEVERSION {vnum}
PRODUCTVERSION {vnum}
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "Comments", "https://zeaipc.in"
      VALUE "CompanyName", "ZEAIPC - Zikr-e-Ameen Innovations & Programming Corporation"
      VALUE "FileDescription", "ZikriyonDB - SQL database with an HTTP API"
      VALUE "FileVersion", "{vdot}"
      VALUE "InternalName", "zikriyondb"
      VALUE "LegalCopyright", "Copyright (c) 2026 ZEAIPC. Business Source License 1.1."
      VALUE "OriginalFilename", "ZikriyonDB.exe"
      VALUE "ProductName", "ZikriyonDB"
      VALUE "ProductVersion", "{ver}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#
    );
    if let Err(e) = std::fs::write(&rc_path, rc) {
        println!("cargo:warning=cannot write {rc_path}: {e}");
        return;
    }

    let tool = if cfg!(target_os = "windows") {
        "windres"
    } else {
        "x86_64-w64-mingw32-windres"
    };
    let result = std::process::Command::new(tool)
        .args([
            "--input",
            rc_path.as_str(),
            "--output",
            res_path.as_str(),
            "--output-format=coff",
            "--include-dir",
            manifest.as_str(),
        ])
        .output();

    match result {
        Ok(o) if o.status.success() => {
            println!("cargo:rustc-link-arg={res_path}");
            println!("cargo:warning=icon + version info embedded ({res_path})");
        }
        Ok(o) => println!(
            "cargo:warning=windres failed: {}",
            String::from_utf8_lossy(&o.stderr)
        ),
        Err(e) => println!("cargo:warning=cannot run {tool}: {e}"),
    }
}

// SPDX-License-Identifier: BUSL-1.1
//! ZikriyonDB desktop launcher — one .exe, no other files.
//!
//! Double-click: first run creates the database (and prints the ADMIN key once),
//! then the browser opens the Studio UI at http://127.0.0.1:7860/studio.
//! Ctrl+C stops the server.
//!
//! Built as a second binary of the zdb-server crate (cargo picks up src/bin/*.rs
//! automatically, so Cargo.toml needs no change):
//!   cargo build --release --target x86_64-pc-windows-gnu -p zdb-server --bin zikriyondb

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

const LISTEN: &str = "127.0.0.1:7860";
const URL: &str = "http://127.0.0.1:7860/studio";

/// Where the database, config and backups live.
fn data_dir() -> PathBuf {
    if let Ok(p) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(p).join("ZikriyonDB"); // Windows
    }
    if let Ok(p) = std::env::var("HOME") {
        return PathBuf::from(p).join(".zikriyondb"); // Linux/macOS, useful for testing
    }
    PathBuf::from("zikriyondb-data")
}

/// Open a URL in the user's browser (best effort, never fatal).
fn open_browser(url: &str) {
    #[cfg(windows)]
    {
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

fn main() {
    let dir = data_dir();
    let config = dir.join("zikriyon.json");

    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("cannot create {}: {e}", dir.display());
        eprintln!("press Enter to close");
        let mut s = String::new();
        let _ = std::io::stdin().read_line(&mut s);
        return;
    }

    if !config.exists() {
        println!("ZikriyonDB — first run, creating {}", dir.display());
        let args = vec![
            "init".to_string(),
            "--dir".to_string(),
            dir.display().to_string(),
            "--listen".to_string(),
            LISTEN.to_string(),
        ];
        if let Err(e) = zdb_server::cli::run(&args) {
            eprintln!("setup failed: {e}");
            return;
        }
        println!();
        println!("*** Save the ADMIN key printed above — it is shown only once. ***");
        println!();
    }

    println!("ZikriyonDB starting on {LISTEN}");
    println!("Studio: {URL}   (Ctrl+C stops the server)");
    println!("Data:   {}", dir.display());
    println!();

    // Give the listener a moment, then open the UI.
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(1500));
        open_browser(URL);
    });

    let args = vec![
        "serve".to_string(),
        "--config".to_string(),
        config.display().to_string(),
    ];
    if let Err(e) = zdb_server::cli::run(&args) {
        eprintln!("server stopped: {e}");
        eprintln!("press Enter to close");
        let mut s = String::new();
        let _ = std::io::stdin().read_line(&mut s);
    }
}

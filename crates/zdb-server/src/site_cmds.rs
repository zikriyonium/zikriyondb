// SPDX-License-Identifier: BUSL-1.1
//! `zikriyon site init|check`: the public page of a database.

use std::fs;
use std::path::PathBuf;

use serde_json::{json, Map, Value as Json};

use crate::site::{is_served_file, site_dir, Profile, PROFILE_FILE};

const DEFAULT_CONFIG: &str = "zikriyon.json";

fn help() -> &'static str {
    "zikriyon site: the page visitors see at your database's address\n\
     \n\
     USAGE:\n\
     \x20 zikriyon site init --name TEXT [--tagline TEXT] [--about TEXT] [--email ADDR]\n\
     \x20                    [--link \"Label=https://...\"]... [--force true] [--config FILE]\n\
     \x20 zikriyon site check [--config FILE]\n\
     \n\
     The profile is stored in site/profile.json next to your config file. To use your\n\
     own page instead, put an index.html (and CSS, JS, SVG files) in the site/ folder.\n\
     Set ZIKRIYON_SITE=off to switch the public page off.\n"
}

type Flags = Vec<(String, String)>;

fn parse_flags(args: &[String], allowed: &[&str]) -> Result<Flags, String> {
    let mut values = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let Some(name) = args[i].strip_prefix("--") else {
            return Err(format!("unexpected argument '{}'", args[i]));
        };
        if !allowed.contains(&name) {
            return Err(format!("unknown option --{name}"));
        }
        let Some(value) = args.get(i + 1) else {
            return Err(format!("option --{name} needs a value"));
        };
        values.push((name.to_string(), value.clone()));
        i += 2;
    }
    Ok(values)
}

fn one<'a>(flags: &'a Flags, name: &str) -> Option<&'a str> {
    flags.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

fn all<'a>(flags: &'a Flags, name: &str) -> Vec<&'a str> {
    flags.iter().filter(|(k, _)| k == name).map(|(_, v)| v.as_str()).collect()
}

/// Run a `zikriyon site ...` command (`args` excludes the word `site`).
pub fn run(args: &[String]) -> Result<(), String> {
    match args.split_first() {
        None => {
            print!("{}", help());
            Ok(())
        }
        Some((cmd, rest)) => match cmd.as_str() {
            "init" => cmd_init(rest),
            "check" => cmd_check(rest),
            "help" | "--help" | "-h" => {
                print!("{}", help());
                Ok(())
            }
            other => Err(format!("unknown site command '{other}' (try `zikriyon site help`)")),
        },
    }
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["config", "name", "tagline", "about", "email", "link", "force"])?;
    let name = one(&flags, "name").ok_or("--name is required")?;
    let mut obj = Map::new();
    obj.insert("name".into(), json!(name));
    for key in ["tagline", "about", "email"] {
        if let Some(v) = one(&flags, key) {
            obj.insert(key.into(), json!(v));
        }
    }
    let links: Vec<Json> = all(&flags, "link")
        .into_iter()
        .map(|l| {
            let (label, url) = l.split_once('=').unwrap_or((l, ""));
            json!({ "label": label.trim(), "url": url.trim() })
        })
        .collect();
    if !links.is_empty() {
        obj.insert("links".into(), Json::Array(links));
    }
    let mut text = serde_json::to_string_pretty(&Json::Object(obj)).map_err(|e| e.to_string())?;
    text.push('\n');
    Profile::from_json(&text)?; // refuse a profile that visitors could not see

    let config = PathBuf::from(one(&flags, "config").unwrap_or(DEFAULT_CONFIG));
    let dir = site_dir(&config);
    let file = dir.join(PROFILE_FILE);
    let force = one(&flags, "force") == Some("true");
    if file.exists() && !force {
        return Err(format!("{} already exists (use --force true to replace it)", file.display()));
    }
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    fs::write(&file, &text).map_err(|e| format!("cannot write {}: {e}", file.display()))?;
    println!("Saved {}", file.display());
    println!("Visitors see it at the / of your address. No restart is needed: the file is read on every visit.");
    println!("Edit it any time, or run `zikriyon site check`.");
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["config"])?;
    let config = PathBuf::from(one(&flags, "config").unwrap_or(DEFAULT_CONFIG));
    let dir = site_dir(&config);
    println!("Site folder: {}", dir.display());
    if !dir.is_dir() {
        println!("No site folder yet: visitors see the standard ZikriyonDB page.");
        println!("Make it yours: zikriyon site init --name \"Your Name\" --tagline \"What you do\"");
        return Ok(());
    }
    let profile = dir.join(PROFILE_FILE);
    if profile.is_file() {
        let text = fs::read_to_string(&profile).map_err(|e| format!("cannot read {}: {e}", profile.display()))?;
        let p = Profile::from_json(&text).map_err(|e| format!("{}: {e}", profile.display()))?;
        println!("profile.json: OK ({}, {} link(s))", p.name, p.links.len());
    } else {
        println!("profile.json: none (the standard page is shown)");
    }
    if dir.join("index.html").is_file() {
        println!("index.html: replaces the built-in page at /");
    }
    let mut entries: Vec<_> = fs::read_dir(&dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name().to_string_lossy().into_owned();
        if name == PROFILE_FILE {
            continue;
        }
        let Ok(meta) = e.metadata() else { continue };
        if meta.is_dir() {
            println!("{name}/ (folder)");
        } else if name.starts_with('.') {
            println!("{name}: hidden, never served");
        } else if is_served_file(&name) {
            println!("{name}: served ({} bytes)", meta.len());
        } else {
            println!("{name}: NOT served (only text files: html, css, js, json, svg, txt, xml, csv; use data: URLs for images)");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn init_writes_a_valid_profile_and_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("zikriyon.json");
        let cp = cfg.to_str().unwrap();
        run(&args(&[
            "init", "--config", cp, "--name", "Arman Ansari", "--tagline", "Founder, ZEAIPC",
            "--email", "founder@zeaipc.info", "--link", "Website=https://zeaipc.info",
            "--link", "Zikriyon AI=https://zikriyonai.zeaipc.in",
        ]))
        .unwrap();
        let text = fs::read_to_string(dir.path().join("site/profile.json")).unwrap();
        let p = Profile::from_json(&text).unwrap();
        assert_eq!(p.name, "Arman Ansari");
        assert_eq!(p.links.len(), 2);
        assert_eq!(p.links[1].label, "Zikriyon AI");

        assert!(run(&args(&["init", "--config", cp, "--name", "Other"])).is_err(), "no silent overwrite");
        run(&args(&["init", "--config", cp, "--name", "Other", "--force", "true"])).unwrap();
        let text = fs::read_to_string(dir.path().join("site/profile.json")).unwrap();
        assert_eq!(Profile::from_json(&text).unwrap().name, "Other");
    }

    #[test]
    fn bad_input_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let cp = dir.path().join("zikriyon.json");
        let cp = cp.to_str().unwrap();
        assert!(run(&args(&["init", "--config", cp])).is_err(), "--name is required");
        assert!(run(&args(&["init", "--config", cp, "--name", "A", "--email", "nope"])).is_err());
        assert!(run(&args(&["init", "--config", cp, "--name", "A", "--link", "x=javascript:alert(1)"])).is_err());
        assert!(run(&args(&["init", "--config", cp, "--name", "A", "--link", "https://no-label.example"])).is_err());
        assert!(run(&args(&["init", "--config", cp, "--name", "A", "--bogus", "1"])).is_err());
        assert!(!dir.path().join("site").exists());
    }

    #[test]
    fn check_reports_without_failing_on_a_good_site() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("zikriyon.json");
        let cp = cfg.to_str().unwrap();
        run(&args(&["check", "--config", cp])).unwrap(); // no folder yet
        run(&args(&["init", "--config", cp, "--name", "A"])).unwrap();
        fs::write(dir.path().join("site/photo.png"), [1u8, 2, 3]).unwrap();
        fs::write(dir.path().join("site/style.css"), "body{}").unwrap();
        run(&args(&["check", "--config", cp])).unwrap();
        fs::write(dir.path().join("site/profile.json"), "{ broken").unwrap();
        assert!(run(&args(&["check", "--config", cp])).is_err(), "a broken profile is reported");
    }

    #[test]
    fn unknown_commands_are_reported() {
        assert!(run(&args(&["frobnicate"])).is_err());
        assert!(run(&[]).is_ok());
        assert!(run(&args(&["help"])).is_ok());
    }
}

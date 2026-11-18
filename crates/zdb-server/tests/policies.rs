// SPDX-License-Identifier: BUSL-1.1
//! Integration tests for row-level security policies and the `app` role.
use std::fs;

use zdb_server::cli::run;
use zdb_server::config::{Config, Permissions};
use zdb_server::rls::{PolicySet, Scope};

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn init() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    run(&args(&["init", "--dir", dir.path().to_str().unwrap()])).unwrap();
    let cfg = dir.path().join("zikriyon.json").to_str().unwrap().to_string();
    (dir, cfg)
}

#[test]
fn policy_commands_manage_the_policy_file() {
    let (dir, cp) = init();
    let file = dir.path().join("zikriyon-policies.json");
    run(&args(&["policy", "list", "--config", &cp])).unwrap();

    run(&args(&["policy", "set", "--config", &cp, "--table", "notes", "--owner-column", "user_id"])).unwrap();
    let set = PolicySet::load(&file).unwrap();
    let p = set.get("notes").unwrap();
    assert_eq!(p.owner_column, "user_id");
    assert_eq!((p.select, p.insert, p.update, p.delete), (Scope::Owner, Scope::Owner, Scope::Owner, Scope::Owner));

    run(&args(&[
        "policy", "set", "--config", &cp, "--table", "posts", "--owner-column", "author_id",
        "--select", "all", "--delete", "none",
    ]))
    .unwrap();
    let set = PolicySet::load(&file).unwrap();
    let p = set.get("posts").unwrap();
    assert_eq!((p.select, p.insert, p.update, p.delete), (Scope::All, Scope::Owner, Scope::Owner, Scope::None));

    // Setting a table again replaces its policy.
    run(&args(&["policy", "set", "--config", &cp, "--table", "notes", "--owner-column", "owner_id"])).unwrap();
    let set = PolicySet::load(&file).unwrap();
    assert_eq!(set.policies().len(), 2);
    assert_eq!(set.get("notes").unwrap().owner_column, "owner_id");

    // Mistakes are refused and change nothing.
    let before = fs::read_to_string(&file).unwrap();
    for bad in [
        vec!["policy", "set", "--config", &cp, "--table", "t"],
        vec!["policy", "set", "--config", &cp, "--owner-column", "u"],
        vec!["policy", "set", "--config", &cp, "--table", "t", "--owner-column", "u", "--select", "maybe"],
        vec!["policy", "set", "--config", &cp, "--table", "t", "--owner-column", "u", "--insert", "all"],
        vec!["policy", "set", "--config", &cp, "--table", "_zk_users", "--owner-column", "uid"],
        vec!["policy", "set", "--config", &cp, "--table", "bad name", "--owner-column", "u"],
        vec!["policy", "frobnicate"],
        vec!["policy"],
    ] {
        assert!(run(&args(&bad)).is_err(), "{bad:?}");
    }
    assert_eq!(fs::read_to_string(&file).unwrap(), before);

    run(&args(&["policy", "remove", "--config", &cp, "--table", "notes"])).unwrap();
    assert!(run(&args(&["policy", "remove", "--config", &cp, "--table", "notes"])).is_err());
    assert_eq!(PolicySet::load(&file).unwrap().tables(), vec!["posts"]);
}

#[test]
fn add_key_supports_the_app_role() {
    let (dir, cp) = init();
    run(&args(&["add-key", "--config", &cp, "--name", "web", "--role", "app", "--rate", "10"])).unwrap();
    let text = fs::read_to_string(dir.path().join("zikriyon.json")).unwrap();
    assert!(text.contains("\"role\": \"app\""), "{text}");
    let cfg = Config::from_json(&text).unwrap();
    let key = cfg.keys.iter().find(|k| k.name == "web").unwrap();
    assert_eq!(key.permissions, Permissions::Custom(Vec::new()));
    assert_eq!(key.rate_per_sec, 10);
    assert_eq!(Config::from_json(&cfg.to_json()).unwrap(), cfg, "the app role survives a save");

    assert!(run(&args(&["add-key", "--config", &cp, "--name", "x", "--role", "app", "--allow", "t=select"])).is_err());
}
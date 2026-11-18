// SPDX-License-Identifier: BUSL-1.1
//! The `zikriyon-relay` command line.
//!
//! ```text
//! zikriyon-relay init  [--dir DIR] --domain phone.example.com
//! zikriyon-relay serve [--config FILE]
//! zikriyon-relay add-tunnel [--config FILE] [--subdomain NAME] [--owner TEXT] [--rate N]
//! zikriyon-relay list-tunnels [--config FILE]
//! zikriyon-relay disable-tunnel --subdomain NAME [--config FILE]
//! zikriyon-relay enable-tunnel  --subdomain NAME [--config FILE]
//! zikriyon-relay tls-init --domain relay.example.com [--dir DIR] [--days N]
//! zikriyon-relay tls-fingerprint --cert FILE
//! ```

use std::fs;
use std::path::{Path, PathBuf};

use zdb_server::auth::{generate_key, hash_key, hex, random_bytes};
use zdb_server::pairing::{format_link, valid_subdomain, TunnelSettings};
use zdb_server::tls;

use crate::config::{load_records, save_records, RelayConfig, TunnelRecord, RESERVED};
use crate::server;
use crate::tlsgen::generate_self_signed;

const DEFAULT_CONFIG: &str = "relay.json";

fn help() -> &'static str {
    "ZikriyonDB relay\n\
     \n\
     USAGE:\n\
     \x20 zikriyon-relay init  [--dir DIR] --domain phone.example.com\n\
     \x20 zikriyon-relay serve [--config FILE]\n\
     \x20 zikriyon-relay add-tunnel [--subdomain NAME] [--owner TEXT] [--rate N] [--config FILE]\n\
     \x20 zikriyon-relay list-tunnels [--config FILE]\n\
     \x20 zikriyon-relay disable-tunnel --subdomain NAME [--config FILE]\n\
     \x20 zikriyon-relay enable-tunnel  --subdomain NAME [--config FILE]\n\
     \x20 zikriyon-relay tls-init --domain relay.example.com [--dir DIR] [--days N]\n\
     \x20 zikriyon-relay tls-fingerprint --cert FILE\n\
     \x20 zikriyon-relay tls-enable --cert FILE --key FILE [--required true] [--config FILE]\n\
     \x20 zikriyon-relay tls-disable [--config FILE]\n"
}

/// Run a command (`args` excludes the program name).
pub fn run(args: &[String]) -> Result<(), String> {
    let Some((cmd, rest)) = args.split_first() else {
        print!("{}", help());
        return Ok(());
    };
    match cmd.as_str() {
        "init" => cmd_init(rest),
        "serve" => cmd_serve(rest),
        "add-tunnel" => cmd_add(rest),
        "list-tunnels" => cmd_list(rest),
        "disable-tunnel" => cmd_set_disabled(rest, true),
        "enable-tunnel" => cmd_set_disabled(rest, false),
        "tls-init" => cmd_tls_init(rest),
        "tls-fingerprint" => cmd_tls_fingerprint(rest),
        "tls-enable" => crate::tls_cmds::tls_enable(rest),
        "cloud-key" => crate::cloud::cloud_key_cmd(rest),
        "cloud-serve" => crate::cloud::cloud_serve_cmd(rest),
        "tls-disable" => cmd_tls_disable(rest),
        "help" | "--help" | "-h" => {
            print!("{}", help());
            Ok(())
        }
        other => Err(format!("unknown command '{other}' (try `zikriyon-relay help`)")),
    }
}

struct Flags(Vec<(String, String)>);

impl Flags {
    fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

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
    Ok(Flags(values))
}

fn config_path(flags: &Flags) -> PathBuf {
    PathBuf::from(flags.get("config").unwrap_or(DEFAULT_CONFIG))
}

fn load_config(path: &Path) -> Result<RelayConfig, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e} (run `zikriyon-relay init` first)", path.display()))?;
    RelayConfig::from_json(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["dir", "domain"])?;
    let domain = flags.get("domain").ok_or("--domain is required (for example phone.zeaipc.in.net)")?;
    let cfg = RelayConfig::from_json(&format!("{{\"base_domain\": {domain:?}}}"))?;
    let dir = PathBuf::from(flags.get("dir").unwrap_or("."));
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let path = dir.join(DEFAULT_CONFIG);
    if path.exists() {
        return Err(format!(
            "{} already exists (delete it for a fresh init)",
            path.display()
        ));
    }
    // A deleted `relay.json` is the normal way to start over, so init must work
    // then. Check the tunnel directory *before* writing the config: a corrupt
    // `tunnels.json` should stop us while nothing has changed yet.
    let tunnels_path = cfg.tunnels_path(&path);
    let existing = load_records(&tunnels_path).map_err(|e| {
        format!(
            "{e} (fix or remove {}, then run init again)",
            tunnels_path.display()
        )
    })?;

    fs::write(&path, cfg.to_json()).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    if !tunnels_path.exists() {
        save_records(&tunnels_path, &[])
            .map_err(|e| format!("cannot write {}: {e}", tunnels_path.display()))?;
    }
    println!("Created {}", path.display());
    if existing.is_empty() {
        println!("Tunnel directory: {}", tunnels_path.display());
    } else {
        println!(
            "Kept {} existing tunnel(s) in {}",
            existing.len(),
            tunnels_path.display()
        );
    }
    println!("Next: DNS `*.{domain}` -> this server, a TLS proxy in front, then");
    println!("      zikriyon-relay add-tunnel --config {}", path.display());
    Ok(())
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["config"])?;
    let path = config_path(&flags);
    let cfg = load_config(&path)?;
    let tunnels = cfg.tunnels_path(&path);
    println!(
        "zikriyon-relay: public HTTP on {}, tunnels on {}, devices at *.{}",
        cfg.public_listen, cfg.tunnel_listen, cfg.base_domain
    );
    let tls_file = crate::tlscfg::tls_path(&path);
    let tls_settings = if tls_file.exists() {
        let t = crate::tlscfg::TlsFile::load(&tls_file)?;
        let (c, k) = t.resolve(&tls_file);
        let config = zdb_server::tls_reload::server_config_reloading(&c, &k)?;
        println!(
            "TLS on the tunnel port: {}",
            if t.required {
                "required"
            } else {
                "optional (plain connections are still accepted; set --required true once every device uses TLS)"
            }
        );
        Some(server::TlsSettings {
            config,
            required: t.required,
        })
    } else {
        println!(
            "WARNING: the tunnel port is NOT encrypted (no relay-tls.json). \
             Run `zikriyon-relay tls-enable`, or put a TLS proxy in front."
        );
        None
    };
    let handle = server::start_with_tls(cfg, tunnels, tls_settings)?;
    handle.join();
    Ok(())
}

/// A valid, unused random name such as `p3fa9c01b2e`.
fn random_subdomain() -> Result<String, String> {
    Ok(format!("p{}", &hex(&random_bytes(6)?)[..10]))
}

fn cmd_add(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["config", "subdomain", "owner", "rate"])?;
    let path = config_path(&flags);
    let cfg = load_config(&path)?;
    let tunnels_path = cfg.tunnels_path(&path);
    let mut records = load_records(&tunnels_path)?;

    let subdomain = match flags.get("subdomain") {
        Some(s) => s.to_string(),
        None => random_subdomain()?,
    };
    if !valid_subdomain(&subdomain) {
        return Err(format!("'{subdomain}' is not a valid name (3-40 chars: a-z, 0-9, -)"));
    }
    if RESERVED.contains(&subdomain.as_str()) {
        return Err(format!("'{subdomain}' is reserved"));
    }
    if records.iter().any(|r| r.subdomain == subdomain) {
        return Err(format!("'{subdomain}' is already taken"));
    }
    let rate: u32 = match flags.get("rate") {
        Some(r) => r.parse().map_err(|_| "--rate must be a whole number")?,
        None => 100,
    };

    let token = generate_key("tun")?;
    records.push(TunnelRecord {
        subdomain: subdomain.clone(),
        token_hash: hash_key(&token),
        owner: flags.get("owner").unwrap_or("").to_string(),
        rate_per_sec: rate,
        burst: rate.saturating_mul(2),
        disabled: false,
    });
    save_records(&tunnels_path, &records)
        .map_err(|e| format!("cannot write {}: {e}", tunnels_path.display()))?;

    let link = format_link(&TunnelSettings {
        relay: cfg.tunnel_public_addr.clone(),
        subdomain: subdomain.clone(),
        token: token.clone(),
    });
    let link = crate::tlscfg::add_pin_to_link(&link, &path);
    println!("Tunnel created (no restart needed).");
    println!("  Public URL : {}://{}.{}", cfg.scheme, subdomain, cfg.base_domain);
    println!("  Token      : {token}    (shown only once)");
    println!("  Pair link  : {link}");
    println!();
    println!("On the device:  zikriyon link --uri '{link}'   then restart `zikriyon serve`");
    Ok(())
}

fn cmd_list(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["config"])?;
    let path = config_path(&flags);
    let cfg = load_config(&path)?;
    let records = load_records(&cfg.tunnels_path(&path))?;
    if records.is_empty() {
        println!("No tunnels yet.");
    }
    for r in records {
        println!(
            "{}.{}  owner={}  rate={}/s  {}",
            r.subdomain,
            cfg.base_domain,
            if r.owner.is_empty() { "-" } else { &r.owner },
            r.rate_per_sec,
            if r.disabled { "DISABLED" } else { "active" }
        );
    }
    Ok(())
}

fn cmd_set_disabled(args: &[String], disabled: bool) -> Result<(), String> {
    let flags = parse_flags(args, &["config", "subdomain"])?;
    let sub = flags.get("subdomain").ok_or("--subdomain is required")?;
    let path = config_path(&flags);
    let cfg = load_config(&path)?;
    let tunnels_path = cfg.tunnels_path(&path);
    let mut records = load_records(&tunnels_path)?;
    let Some(r) = records.iter_mut().find(|r| r.subdomain == sub) else {
        return Err(format!("no tunnel named '{sub}'"));
    };
    r.disabled = disabled;
    save_records(&tunnels_path, &records)
        .map_err(|e| format!("cannot write {}: {e}", tunnels_path.display()))?;
    println!("'{sub}' is now {}.", if disabled { "disabled" } else { "enabled" });
    Ok(())
}

/// Write a file that only the owner can read (the private key).
fn write_private(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    f.write_all(text.as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn cmd_tls_init(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["dir", "domain", "days"])?;
    let names: Vec<String> = flags
        .get("domain")
        .ok_or("--domain is required (for example relay.zeaipc.in.net)")?
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if names.is_empty() {
        return Err("--domain needs at least one name".into());
    }
    let days: u32 = match flags.get("days") {
        Some(d) => d.parse().map_err(|_| "--days must be a whole number")?,
        None => 825,
    };
    if !(1..=3650).contains(&days) {
        return Err("--days must be between 1 and 3650".into());
    }
    let dir = PathBuf::from(flags.get("dir").unwrap_or("."));
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let cert_path = dir.join("relay-cert.pem");
    let key_path = dir.join("relay-key.pem");
    if cert_path.exists() || key_path.exists() {
        return Err("relay-cert.pem or relay-key.pem already exists here; refusing to overwrite".into());
    }

    let generated = generate_self_signed(&names, days)?;
    write_private(&key_path, &generated.key_pem)?;
    fs::write(&cert_path, &generated.cert_pem)
        .map_err(|e| format!("cannot write {}: {e}", cert_path.display()))?;

    let certs = tls::load_certs(&cert_path)?;
    let pin = tls::format_fingerprint(&tls::fingerprint(certs[0].as_ref()));
    println!("Created {} and {}", cert_path.display(), key_path.display());
    println!("  names       : {}", names.join(", "));
    println!("  valid for   : {days} days (renewing means a new fingerprint)");
    println!("  fingerprint : {pin}");
    println!();
    println!("Keep the key file secret. Devices that should trust this relay need the");
    println!("fingerprint above (or a copy of {}).", cert_path.display());
    Ok(())
}

fn cmd_tls_fingerprint(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["cert"])?;
    let cert = PathBuf::from(flags.get("cert").ok_or("--cert is required")?);
    let certs = tls::load_certs(&cert)?;
    println!("{}", tls::format_fingerprint(&tls::fingerprint(certs[0].as_ref())));
    Ok(())
}


fn cmd_tls_disable(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["config"])?;
    let file = crate::tlscfg::tls_path(&config_path(&flags));
    if !file.exists() {
        return Err(format!("{} does not exist; TLS is not enabled", file.display()));
    }
    fs::remove_file(&file).map_err(|e| format!("cannot remove {}: {e}", file.display()))?;
    println!("TLS settings removed. Restart `zikriyon-relay serve` to apply it.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn init_add_list_disable() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_str().unwrap();
        run(&args(&["init", "--dir", d, "--domain", "phone.test"])).unwrap();
        let cfg = dir.path().join("relay.json");
        let cp = cfg.to_str().unwrap();
        assert!(run(&args(&["init", "--dir", d, "--domain", "phone.test"])).is_err());

        run(&args(&["add-tunnel", "--config", cp, "--subdomain", "myshop", "--owner", "arman", "--rate", "7"])).unwrap();
        run(&args(&["add-tunnel", "--config", cp])).unwrap(); // random name
        run(&args(&["list-tunnels", "--config", cp])).unwrap();

        let tunnels = dir.path().join("tunnels.json");
        let records = load_records(&tunnels).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].subdomain, "myshop");
        assert_eq!(records[0].rate_per_sec, 7);
        assert_eq!(records[0].owner, "arman");
        assert!(valid_subdomain(&records[1].subdomain), "{}", records[1].subdomain);
        assert_ne!(records[0].token_hash, records[1].token_hash);

        assert!(run(&args(&["add-tunnel", "--config", cp, "--subdomain", "myshop"])).is_err(), "taken");
        assert!(run(&args(&["add-tunnel", "--config", cp, "--subdomain", "admin"])).is_err(), "reserved");
        assert!(run(&args(&["add-tunnel", "--config", cp, "--subdomain", "No"])).is_err(), "invalid");

        run(&args(&["disable-tunnel", "--config", cp, "--subdomain", "myshop"])).unwrap();
        assert!(load_records(&tunnels).unwrap()[0].disabled);
        run(&args(&["enable-tunnel", "--config", cp, "--subdomain", "myshop"])).unwrap();
        assert!(!load_records(&tunnels).unwrap()[0].disabled);
        assert!(run(&args(&["disable-tunnel", "--config", cp, "--subdomain", "ghost"])).is_err());
    }

    #[test]
    fn tls_init_creates_a_usable_protected_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_str().unwrap();
        run(&args(&["tls-init", "--dir", d, "--domain", "relay.test, 127.0.0.1", "--days", "30"])).unwrap();
        let (cert, key) = (dir.path().join("relay-cert.pem"), dir.path().join("relay-key.pem"));
        assert!(cert.exists() && key.exists());
        tls::server_config(&cert, &key).expect("the generated pair must work");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "the private key must be readable only by its owner");
        }

        assert!(
            run(&args(&["tls-init", "--dir", d, "--domain", "relay.test"])).is_err(),
            "existing files are never overwritten"
        );
        run(&args(&["tls-fingerprint", "--cert", cert.to_str().unwrap()])).unwrap();
        assert!(run(&args(&["tls-fingerprint", "--cert", "/no/such.pem"])).is_err());
        assert!(run(&args(&["tls-fingerprint"])).is_err());
    }

    #[test]
    fn tls_init_rejects_bad_input() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_str().unwrap();
        assert!(run(&args(&["tls-init", "--dir", d])).is_err());
        assert!(run(&args(&["tls-init", "--dir", d, "--domain", " , "])).is_err());
        assert!(run(&args(&["tls-init", "--dir", d, "--domain", "a.test", "--days", "0"])).is_err());
        assert!(run(&args(&["tls-init", "--dir", d, "--domain", "a.test", "--days", "x"])).is_err());
        assert!(!dir.path().join("relay-key.pem").exists());
    }

    #[test]
    fn bad_invocations() {
        assert!(run(&args(&["frobnicate"])).is_err());
        assert!(run(&args(&["init"])).is_err(), "--domain is required");
        assert!(run(&args(&["init", "--domain", "nodots"])).is_err());
        assert!(run(&args(&["add-tunnel", "--config", "/no/such/relay.json"])).is_err());
        assert!(run(&[]).is_ok());
    }

    #[test]
    fn init_works_again_after_the_config_is_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_str().unwrap();
        run(&args(&["init", "--dir", d, "--domain", "phone.test"])).unwrap();

        let cfg = dir.path().join("relay.json");
        let cp = cfg.to_str().unwrap();
        let tunnels = dir.path().join("tunnels.json");
        assert!(tunnels.exists(), "init creates an empty tunnel directory");
        assert!(load_records(&tunnels).unwrap().is_empty());

        run(&args(&["add-tunnel", "--config", cp, "--subdomain", "myshop"])).unwrap();

        // `/var/lib/zikriyon-relay/relay.json` was deleted: init must recover.
        fs::remove_file(&cfg).unwrap();
        run(&args(&["init", "--dir", d, "--domain", "phone.test"])).unwrap();
        assert!(cfg.exists());
        assert_eq!(
            load_records(&tunnels).unwrap().len(),
            1,
            "existing tunnels survive a fresh init"
        );
        run(&args(&["list-tunnels", "--config", cp])).unwrap();
        run(&args(&["add-tunnel", "--config", cp, "--subdomain", "beta-2"])).unwrap();
        assert_eq!(load_records(&tunnels).unwrap().len(), 2);
    }

    #[test]
    fn init_refuses_a_corrupt_tunnel_directory() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_str().unwrap();
        fs::write(dir.path().join("tunnels.json"), "not json").unwrap();
        assert!(run(&args(&["init", "--dir", d, "--domain", "phone.test"])).is_err());
        assert!(!dir.path().join("relay.json").exists(), "nothing was written");
    }
}
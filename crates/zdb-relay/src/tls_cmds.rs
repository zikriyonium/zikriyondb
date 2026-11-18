// SPDX-License-Identifier: BUSL-1.1
//! `zikriyon-relay tls-enable`.

use std::fs;
use std::path::PathBuf;

use zdb_server::tls;

use crate::config::RelayConfig;
use crate::tlscfg::{tls_path, LinkMode, TlsFile};

const DEFAULT_CONFIG: &str = "relay.json";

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

fn get<'a>(flags: &'a Flags, name: &str) -> Option<&'a str> {
    flags.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

/// `zikriyon-relay tls-enable --cert FILE --key FILE [--required true]
/// [--link pin|webpki] [--config FILE]`
pub fn tls_enable(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["config", "cert", "key", "required", "link"])?;
    let cert = get(&flags, "cert").ok_or("--cert is required")?;
    let key = get(&flags, "key").ok_or("--key is required")?;
    let required = match get(&flags, "required") {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return Err("--required must be true or false".into()),
    };
    let link = match get(&flags, "link") {
        None | Some("pin") => LinkMode::Pin,
        Some("webpki") => LinkMode::WebPki,
        Some(_) => return Err("--link must be pin or webpki".into()),
    };

    let config = PathBuf::from(get(&flags, "config").unwrap_or(DEFAULT_CONFIG));
    let text = fs::read_to_string(&config).map_err(|e| {
        format!("cannot read {}: {e} (run `zikriyon-relay init` first)", config.display())
    })?;
    RelayConfig::from_json(&text).map_err(|e| format!("{}: {e}", config.display()))?;
    let file = tls_path(&config);

    // Store absolute paths so that the relay can be started from anywhere.
    let abs = |p: &str| {
        fs::canonicalize(p)
            .map(|c| c.to_string_lossy().into_owned())
            .map_err(|e| format!("cannot find {p}: {e}"))
    };
    let entry = TlsFile {
        cert: abs(cert)?,
        key: abs(key)?,
        required,
        link,
    };
    let (c, k) = entry.resolve(&file);
    tls::server_config(&c, &k)?; // the files must load and belong together
    entry.save(&file)?;

    let certs = tls::load_certs(&c)?;
    println!("TLS enabled for the tunnel port ({}).", if required { "required" } else { "optional" });
    println!("  settings    : {}", file.display());
    println!("  fingerprint : {}", tls::format_fingerprint(&tls::fingerprint(certs[0].as_ref())));
    match link {
        LinkMode::Pin => println!("  pairing     : links pin this exact certificate (a renewal changes the fingerprint)"),
        LinkMode::WebPki => println!(
            "  pairing     : links say tls=webpki (the certificate must come from a public authority\n                and be valid for the host in tunnel_public_addr)"
        ),
    }
    println!("The certificate files are re-read automatically when they change (renewals need no restart).");
    println!("Restart `zikriyon-relay serve` to apply these settings.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlsgen::generate_self_signed;
    use std::path::Path;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn init_relay(dir: &Path) -> PathBuf {
        let cfg = RelayConfig::from_json(r#"{"base_domain": "phone.test"}"#).unwrap();
        let p = dir.join("relay.json");
        fs::write(&p, cfg.to_json()).unwrap();
        p
    }

    fn pair(dir: &Path, name: &str) -> (String, String) {
        let g = generate_self_signed(&["relay.test".to_string()], 30).unwrap();
        let (c, k) = (dir.join(format!("{name}-c.pem")), dir.join(format!("{name}-k.pem")));
        fs::write(&c, &g.cert_pem).unwrap();
        fs::write(&k, &g.key_pem).unwrap();
        (c.to_string_lossy().into_owned(), k.to_string_lossy().into_owned())
    }

    #[test]
    fn defaults_and_options_are_stored() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = init_relay(dir.path());
        let cp = cfg.to_str().unwrap();
        let (c, k) = pair(dir.path(), "a");

        tls_enable(&args(&["--config", cp, "--cert", &c, "--key", &k])).unwrap();
        let t = TlsFile::load(&tls_path(&cfg)).unwrap();
        assert!(!t.required);
        assert_eq!(t.link, LinkMode::Pin);

        tls_enable(&args(&["--config", cp, "--cert", &c, "--key", &k, "--required", "true", "--link", "webpki"])).unwrap();
        let t = TlsFile::load(&tls_path(&cfg)).unwrap();
        assert!(t.required);
        assert_eq!(t.link, LinkMode::WebPki);
    }

    #[test]
    fn bad_input_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = init_relay(dir.path());
        let cp = cfg.to_str().unwrap();
        let (c, k) = pair(dir.path(), "a");
        let (_, other_key) = pair(dir.path(), "b");

        assert!(tls_enable(&args(&["--config", cp, "--cert", &c, "--key", &other_key])).is_err(), "mismatched key");
        assert!(tls_enable(&args(&["--config", cp, "--cert", &c, "--key", &k, "--link", "foo"])).is_err());
        assert!(tls_enable(&args(&["--config", cp, "--cert", &c, "--key", &k, "--required", "maybe"])).is_err());
        assert!(tls_enable(&args(&["--config", cp, "--cert", &c])).is_err(), "--key missing");
        assert!(tls_enable(&args(&["--config", cp, "--cert", "/no/such.pem", "--key", &k])).is_err());
        let missing = dir.path().join("nope.json");
        assert!(tls_enable(&args(&["--config", missing.to_str().unwrap(), "--cert", &c, "--key", &k])).is_err());
        assert!(!tls_path(&cfg).exists());
    }
}
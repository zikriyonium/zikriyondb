// SPDX-License-Identifier: BUSL-1.1
//! Command-line glue for the tunnel: `zikriyon link` and starting the tunnel
//! client from `zikriyon serve`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::pairing::{parse_link, TunnelSettings};
use crate::routes::App;
use crate::tunnel_client::{spawn_with_tls, TunnelHandle};
use crate::tunnel_tls::{from_settings_json, settings_to_json, tls_from_link, TlsMode};

const TUNNEL_FILE: &str = "zikriyon-tunnel.json";
const DEFAULT_CONFIG: &str = "zikriyon.json";

/// Where the tunnel settings live: next to the config file.
pub fn tunnel_file(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .join(TUNNEL_FILE)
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

fn get<'a>(flags: &'a Flags, name: &str) -> Option<&'a str> {
    flags.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

/// `zikriyon link --uri '...'` or `--relay H:P --subdomain S --token T`,
/// each optionally with `--tls off|webpki|pin:sha256:HEX|ca:FILE`.
pub fn link(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["uri", "relay", "subdomain", "token", "config", "tls"])?;
    let (settings, mut mode) = if let Some(uri) = get(&flags, "uri") {
        if get(&flags, "relay").is_some()
            || get(&flags, "subdomain").is_some()
            || get(&flags, "token").is_some()
        {
            return Err("use either --uri or --relay/--subdomain/--token, not both".into());
        }
        (parse_link(uri)?, tls_from_link(uri)?)
    } else {
        let s = TunnelSettings {
            relay: get(&flags, "relay").ok_or("--relay (or --uri) is required")?.to_string(),
            subdomain: get(&flags, "subdomain").ok_or("--subdomain is required")?.to_string(),
            token: get(&flags, "token").ok_or("--token is required")?.to_string(),
        };
        s.validate()?;
        (s, TlsMode::Off)
    };
    if let Some(t) = get(&flags, "tls") {
        mode = TlsMode::parse(t)?; // an explicit flag wins over the link
    }
    if let TlsMode::CaFile(p) = mode.clone() {
        let abs = fs::canonicalize(&p).map_err(|e| format!("cannot find {}: {e}", p.display()))?;
        mode = TlsMode::CaFile(abs);
    }
    let _ = mode.client_config()?; // refuse unusable settings now, not at start-up

    let config_path = PathBuf::from(get(&flags, "config").unwrap_or(DEFAULT_CONFIG));
    let file = tunnel_file(&config_path);
    fs::write(&file, settings_to_json(&settings, &mode))
        .map_err(|e| format!("cannot write {}: {e}", file.display()))?;

    println!("Linked to the relay {} as '{}'.", settings.relay, settings.subdomain);
    println!("Saved {} (it contains the secret token).", file.display());
    if mode == TlsMode::Off {
        println!("WARNING: the tunnel will NOT be encrypted. Use a pairing link from a relay with");
        println!("         TLS enabled, or add --tls pin:sha256:... / --tls webpki.");
    } else {
        println!("Tunnel encryption: {}", mode.describe());
    }
    println!("Restart `zikriyon serve` to connect.");
    Ok(())
}

/// Start the tunnel client for `zikriyon serve`, with the TLS mode stored in
/// the settings file.
pub fn spawn_for_serve(
    app: Arc<App>,
    config_path: &Path,
    settings: TunnelSettings,
) -> io::Result<TunnelHandle> {
    let file = tunnel_file(config_path);
    let text = fs::read_to_string(&file)
        .map_err(|e| io::Error::new(e.kind(), format!("cannot read {}: {e}", file.display())))?;
    let base = file.parent().unwrap_or_else(|| Path::new(""));
    let mode = from_settings_json(&text)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", file.display())))?
        .resolve_paths(base);
    if mode == TlsMode::Off {
        println!("WARNING: the tunnel is NOT encrypted. Re-link with a pairing link that carries");
        println!("         `tls=` (relay: `zikriyon-relay tls-enable`), or use `zikriyon link --tls ...`.");
    } else {
        println!("Tunnel encryption: {}", mode.describe());
    }
    spawn_with_tls(app, settings, mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::format_link;
    use crate::tunnel_tls::add_tls_to_link;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn sample() -> TunnelSettings {
        TunnelSettings {
            relay: "h.example:1".into(),
            subdomain: "abc".into(),
            token: "t".into(),
        }
    }

    fn read_mode(dir: &Path) -> (TunnelSettings, TlsMode) {
        let text = fs::read_to_string(dir.join(TUNNEL_FILE)).unwrap();
        (TunnelSettings::from_json(&text).unwrap(), from_settings_json(&text).unwrap())
    }

    #[test]
    fn a_pairing_link_brings_its_pin() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("zikriyon.json");
        let pin = TlsMode::Pin([0xAB; 32]);
        let uri = add_tls_to_link(&format_link(&sample()), &pin);
        link(&args(&["--config", cfg.to_str().unwrap(), "--uri", &uri])).unwrap();
        assert_eq!(read_mode(dir.path()), (sample(), pin));
    }

    #[test]
    fn the_flag_wins_and_plain_stays_plain() {
        let dir = tempfile::tempdir().unwrap();
        let cp = dir.path().join("zikriyon.json");
        let cp = cp.to_str().unwrap();

        link(&args(&["--config", cp, "--relay", "h.example:1", "--subdomain", "abc", "--token", "t"])).unwrap();
        assert_eq!(read_mode(dir.path()), (sample(), TlsMode::Off));
        assert!(!fs::read_to_string(dir.path().join(TUNNEL_FILE)).unwrap().contains("tls"));

        link(&args(&["--config", cp, "--relay", "h.example:1", "--subdomain", "abc", "--token", "t", "--tls", "webpki"])).unwrap();
        assert_eq!(read_mode(dir.path()).1, TlsMode::WebPki);

        let uri = add_tls_to_link(&format_link(&sample()), &TlsMode::Pin([1; 32]));
        link(&args(&["--config", cp, "--uri", &uri, "--tls", "off"])).unwrap();
        assert_eq!(read_mode(dir.path()).1, TlsMode::Off, "--tls overrides the link");
    }

    #[test]
    fn a_ca_file_is_stored_with_an_absolute_path() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.pem");
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["relay.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        fs::write(&ca, cert.pem()).unwrap();
        let cp = dir.path().join("zikriyon.json");
        let cp = cp.to_str().unwrap();

        link(&args(&["--config", cp, "--relay", "h.example:1", "--subdomain", "abc", "--token", "t",
            "--tls", &format!("ca:{}", ca.display())])).unwrap();
        match read_mode(dir.path()).1 {
            TlsMode::CaFile(p) => assert!(p.is_absolute()),
            other => panic!("unexpected mode {other:?}"),
        }
    }

    #[test]
    fn bad_input_is_refused_and_nothing_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let cp = dir.path().join("zikriyon.json");
        let cp = cp.to_str().unwrap();
        let base = ["--config", cp, "--relay", "h.example:1", "--subdomain", "abc", "--token", "t"];
        let with = |extra: &[&str]| {
            let mut v: Vec<&str> = base.to_vec();
            v.extend_from_slice(extra);
            args(&v)
        };
        assert!(link(&with(&["--tls", "bogus"])).is_err());
        assert!(link(&with(&["--tls", "pin:abc"])).is_err());
        assert!(link(&with(&["--tls", "ca:/no/such/ca.pem"])).is_err());
        assert!(link(&args(&["--config", cp, "--uri", "https://nope"])).is_err());
        assert!(link(&args(&["--config", cp, "--uri", "zikriyon://link?relay=h:1&sub=abc&token=t", "--token", "x"])).is_err());
        assert!(link(&args(&["--config", cp, "--relay", "h:1"])).is_err());
        assert!(!dir.path().join(TUNNEL_FILE).exists());
    }
}
// SPDX-License-Identifier: BUSL-1.1
//! The `relay-tls.json` file: where the tunnel port's certificate and key
//! are, whether plain (unencrypted) tunnel connections are still allowed,
//! and what pairing links tell devices to trust.
//!
//! ```json
//! { "cert": "/etc/zikriyon/relay-cert.pem", "key": "/etc/zikriyon/relay-key.pem",
//!   "required": true, "link": "webpki" }
//! ```

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value as Json};
use zdb_server::tls::{fingerprint, load_certs};
use zdb_server::tunnel_tls::{add_tls_to_link, TlsMode};

/// The file name, next to `relay.json`.
pub const TLS_FILE: &str = "relay-tls.json";

/// Path of the TLS settings file for a relay config file.
pub fn tls_path(config_file: &Path) -> PathBuf {
    config_file
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .join(TLS_FILE)
}

/// What a pairing link tells a device to trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkMode {
    /// Exactly this certificate (self-signed or private certificates).
    /// Renewing the certificate changes the fingerprint.
    Pin,
    /// Public authorities (a Let's Encrypt certificate). Renewals are invisible to devices.
    WebPki,
}

impl LinkMode {
    fn text(self) -> &'static str {
        match self {
            LinkMode::Pin => "pin",
            LinkMode::WebPki => "webpki",
        }
    }
}

/// Contents of `relay-tls.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFile {
    /// Certificate chain (PEM).
    pub cert: String,
    /// Private key (PEM).
    pub key: String,
    /// Refuse plain connections.
    pub required: bool,
    /// What pairing links carry.
    pub link: LinkMode,
}

impl TlsFile {
    /// The file contents.
    pub fn to_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(&json!({
            "cert": self.cert,
            "key": self.key,
            "required": self.required,
            "link": self.link.text(),
        }))
        .unwrap_or_default();
        s.push('\n');
        s
    }

    /// Parse the file contents.
    pub fn from_json(text: &str) -> Result<TlsFile, String> {
        let j: Json = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
        let o = j.as_object().ok_or("the file must be a JSON object")?;
        for k in o.keys() {
            if !["cert", "key", "required", "link"].contains(&k.as_str()) {
                return Err(format!("unknown setting \"{k}\""));
            }
        }
        let text = |k: &str| {
            o.get(k)
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .ok_or_else(|| format!("\"{k}\" must be a non-empty string"))
        };
        let required = match o.get("required") {
            None => false,
            Some(Json::Bool(b)) => *b,
            Some(_) => return Err("\"required\" must be true or false".into()),
        };
        let link = match o.get("link") {
            None => LinkMode::Pin,
            Some(Json::String(s)) if s == "pin" => LinkMode::Pin,
            Some(Json::String(s)) if s == "webpki" => LinkMode::WebPki,
            Some(_) => return Err("\"link\" must be \"pin\" or \"webpki\"".into()),
        };
        Ok(TlsFile {
            cert: text("cert")?,
            key: text("key")?,
            required,
            link,
        })
    }

    /// Read the file.
    pub fn load(path: &Path) -> Result<TlsFile, String> {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        TlsFile::from_json(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Write the file.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        fs::write(path, self.to_json()).map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    /// The certificate and key paths; relative ones are relative to the
    /// folder that holds `file`.
    pub fn resolve(&self, file: &Path) -> (PathBuf, PathBuf) {
        let base = file.parent().unwrap_or_else(|| Path::new(""));
        (base.join(&self.cert), base.join(&self.key))
    }
}

/// If TLS is enabled for the relay at `config_file`, add the matching trust
/// information (`&tls=pin:sha256:...` or `&tls=webpki`) to a pairing link, so
/// that a device that pairs with it verifies this relay. Otherwise the link
/// is returned unchanged.
pub fn add_pin_to_link(link: &str, config_file: &Path) -> String {
    let file = tls_path(config_file);
    let Ok(settings) = TlsFile::load(&file) else {
        return link.to_string();
    };
    let mode = match settings.link {
        LinkMode::WebPki => TlsMode::WebPki,
        LinkMode::Pin => {
            let (cert, _) = settings.resolve(&file);
            let Ok(certs) = load_certs(&cert) else {
                return link.to_string();
            };
            TlsMode::Pin(fingerprint(certs[0].as_ref()))
        }
    };
    add_tls_to_link(link, &mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zdb_server::tunnel_tls::tls_from_link;

    fn file(link: LinkMode) -> TlsFile {
        TlsFile { cert: "c.pem".into(), key: "k.pem".into(), required: true, link }
    }

    #[test]
    fn roundtrip_and_defaults() {
        for link in [LinkMode::Pin, LinkMode::WebPki] {
            let t = file(link);
            assert_eq!(TlsFile::from_json(&t.to_json()).unwrap(), t);
        }
        let d = TlsFile::from_json(r#"{"cert": "c.pem", "key": "k.pem"}"#).unwrap();
        assert!(!d.required, "plain connections stay allowed unless required is set");
        assert_eq!(d.link, LinkMode::Pin, "files written before this setting keep pinning");
    }

    #[test]
    fn mistakes_are_reported() {
        for bad in [
            "nope",
            "[]",
            r#"{"cert": "c"}"#,
            r#"{"key": "k"}"#,
            r#"{"cert": "", "key": "k"}"#,
            r#"{"cert": "c", "key": "k", "required": "yes"}"#,
            r#"{"cert": "c", "key": "k", "link": "maybe"}"#,
            r#"{"cert": "c", "key": "k", "link": 1}"#,
            r#"{"cert": "c", "key": "k", "typo": 1}"#,
        ] {
            assert!(TlsFile::from_json(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn paths_resolve_against_the_settings_folder() {
        let t = TlsFile { cert: "c.pem".into(), key: "/abs/k.pem".into(), required: false, link: LinkMode::Pin };
        let (c, k) = t.resolve(Path::new("/etc/zik/relay-tls.json"));
        assert_eq!(c, PathBuf::from("/etc/zik/c.pem"));
        assert_eq!(k, PathBuf::from("/abs/k.pem"));
        assert_eq!(tls_path(Path::new("/etc/zik/relay.json")), PathBuf::from("/etc/zik/relay-tls.json"));
    }

    #[test]
    fn save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(TLS_FILE);
        let t = TlsFile { cert: "a".into(), key: "b".into(), required: false, link: LinkMode::WebPki };
        t.save(&p).unwrap();
        assert_eq!(TlsFile::load(&p).unwrap(), t);
        assert!(TlsFile::load(&dir.path().join("missing.json")).is_err());
    }

    #[test]
    fn links_carry_a_pin_or_webpki_only_when_tls_is_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("relay.json");
        let link = "zikriyon://link?relay=h.example%3A7861&sub=abc&token=t";
        assert_eq!(add_pin_to_link(link, &config), link, "no TLS settings: unchanged");

        let g = crate::tlsgen::generate_self_signed(&["relay.test".to_string()], 30).unwrap();
        fs::write(dir.path().join("c.pem"), &g.cert_pem).unwrap();
        fs::write(dir.path().join("k.pem"), &g.key_pem).unwrap();

        file(LinkMode::Pin).save(&tls_path(&config)).unwrap();
        let out = add_pin_to_link(link, &config);
        assert!(out.starts_with(link) && out.contains("&tls=pin%3Asha256%3A"));
        let certs = load_certs(&dir.path().join("c.pem")).unwrap();
        assert_eq!(tls_from_link(&out).unwrap(), TlsMode::Pin(fingerprint(certs[0].as_ref())));
        assert_eq!(zdb_server::pairing::parse_link(&out).unwrap().subdomain, "abc");

        file(LinkMode::WebPki).save(&tls_path(&config)).unwrap();
        let out = add_pin_to_link(link, &config);
        assert_eq!(tls_from_link(&out).unwrap(), TlsMode::WebPki);
    }
}
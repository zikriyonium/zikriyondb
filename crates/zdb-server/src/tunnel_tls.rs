// SPDX-License-Identifier: BUSL-1.1
//! How a device checks the relay's identity when it opens the tunnel.
//!
//! One text form is used in the tunnel settings file, on the command line
//! (`zikriyon link --tls ...`) and in pairing links (`&tls=...`):
//!
//! | Text | Meaning |
//! |---|---|
//! | `off` | plain TCP (only for local tests) |
//! | `webpki` | a certificate from a public authority (Let's Encrypt, ...) |
//! | `pin:sha256:<64 hex digits>` | exactly this certificate |
//! | `ca:<file>` | certificates in this PEM file (your own CA) |

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value as Json;

use crate::pairing::TunnelSettings;
use crate::tls::{client_config, format_fingerprint, parse_fingerprint, ClientTrust};
use crate::tls_bridge::ClientConfig;

/// Whom the device trusts as the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsMode {
    /// No TLS.
    Off,
    /// Certificates from public authorities.
    WebPki,
    /// Exactly the certificate with this SHA-256 fingerprint.
    Pin([u8; 32]),
    /// Certificates in this PEM file.
    CaFile(PathBuf),
}

impl TlsMode {
    /// Parse the text form.
    pub fn parse(text: &str) -> Result<TlsMode, String> {
        let t = text.trim();
        match t {
            "off" => return Ok(TlsMode::Off),
            "webpki" => return Ok(TlsMode::WebPki),
            _ => {}
        }
        if let Some(fp) = t.strip_prefix("pin:") {
            return parse_fingerprint(fp).map(TlsMode::Pin);
        }
        if let Some(path) = t.strip_prefix("ca:") {
            if path.is_empty() {
                return Err("ca: needs a file name".into());
            }
            return Ok(TlsMode::CaFile(PathBuf::from(path)));
        }
        Err(format!(
            "unknown TLS mode '{t}' (use off, webpki, pin:sha256:<64 hex digits> or ca:<file>)"
        ))
    }

    /// The text form.
    pub fn to_text(&self) -> String {
        match self {
            TlsMode::Off => "off".to_string(),
            TlsMode::WebPki => "webpki".to_string(),
            TlsMode::Pin(fp) => format!("pin:{}", format_fingerprint(fp)),
            TlsMode::CaFile(p) => format!("ca:{}", p.display()),
        }
    }

    /// A short description for messages.
    pub fn describe(&self) -> &'static str {
        match self {
            TlsMode::Off => "none (plain TCP)",
            TlsMode::WebPki => "TLS 1.3, public certificate",
            TlsMode::Pin(_) => "TLS 1.3, pinned certificate",
            TlsMode::CaFile(_) => "TLS 1.3, private CA",
        }
    }

    /// Make a relative CA file path relative to `base`.
    pub fn resolve_paths(self, base: &Path) -> TlsMode {
        match self {
            TlsMode::CaFile(p) if p.is_relative() => TlsMode::CaFile(base.join(p)),
            other => other,
        }
    }

    /// The rustls configuration (`None` for [`TlsMode::Off`]). Fails early if,
    /// for example, the CA file cannot be read.
    pub fn client_config(&self) -> Result<Option<Arc<ClientConfig>>, String> {
        let trust = match self {
            TlsMode::Off => return Ok(None),
            TlsMode::WebPki => ClientTrust::WebPki,
            TlsMode::Pin(fp) => ClientTrust::Pin(*fp),
            TlsMode::CaFile(path) => ClientTrust::CaFile(path.clone()),
        };
        client_config(&trust).map(Some)
    }
}

/// The mode stored in a tunnel settings file (a missing `"tls"` means `off`).
pub fn from_settings_json(text: &str) -> Result<TlsMode, String> {
    let j: Json = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
    match j.get("tls") {
        None | Some(Json::Null) => Ok(TlsMode::Off),
        Some(Json::String(s)) => TlsMode::parse(s),
        Some(_) => Err("\"tls\" must be a text such as \"pin:sha256:...\"".into()),
    }
}

/// The settings file contents: the usual fields, plus `"tls"` unless it is `off`.
pub fn settings_to_json(settings: &TunnelSettings, mode: &TlsMode) -> String {
    let mut value: Json = serde_json::from_str(&settings.to_json()).unwrap_or(Json::Null);
    if *mode != TlsMode::Off {
        if let Some(obj) = value.as_object_mut() {
            obj.insert("tls".to_string(), Json::String(mode.to_text()));
        }
    }
    let mut text = serde_json::to_string_pretty(&value).unwrap_or_default();
    text.push('\n');
    text
}

fn pct_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn pct_decode(s: &str) -> Result<String, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s
                .get(i + 1..i + 3)
                .ok_or("a '%' in the link is not followed by two hex digits")?;
            let v = u8::from_str_radix(hex, 16)
                .map_err(|_| "a '%' in the link is not followed by two hex digits".to_string())?;
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "the link is not valid UTF-8".to_string())
}

/// The mode carried by a pairing link (`&tls=...`); `off` if it has none.
pub fn tls_from_link(uri: &str) -> Result<TlsMode, String> {
    let query = uri.trim().split_once('?').map_or("", |(_, q)| q);
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == "tls" {
            let mode = TlsMode::parse(&pct_decode(v)?)?;
            if matches!(mode, TlsMode::CaFile(_)) {
                return Err("a pairing link cannot carry a certificate file path".into());
            }
            return Ok(mode);
        }
    }
    Ok(TlsMode::Off)
}

/// Append `&tls=...` to a pairing link (unchanged for `off` and `ca:`).
pub fn add_tls_to_link(link: &str, mode: &TlsMode) -> String {
    match mode {
        TlsMode::Off | TlsMode::CaFile(_) => link.to_string(),
        other => format!("{link}&tls={}", pct_encode(&other.to_text())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::{format_link, parse_link};

    const FP: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn sample() -> TunnelSettings {
        TunnelSettings {
            relay: "relay.example.com:7861".into(),
            subdomain: "myshop".into(),
            token: "zk_tun_abc".into(),
        }
    }

    #[test]
    fn modes_roundtrip_through_text() {
        let pin = TlsMode::parse(&format!("pin:{FP}")).unwrap();
        assert!(matches!(pin, TlsMode::Pin(_)));
        for mode in [
            TlsMode::Off,
            TlsMode::WebPki,
            pin,
            TlsMode::CaFile(PathBuf::from("/etc/zik/ca.pem")),
        ] {
            assert_eq!(TlsMode::parse(&mode.to_text()).unwrap(), mode);
        }
        assert_eq!(TlsMode::parse("  webpki ").unwrap(), TlsMode::WebPki);
    }

    #[test]
    fn bad_modes_are_rejected() {
        for bad in ["", "on", "tls", "pin:", "pin:abc", "pin:sha256:zz", "ca:", "WEBPKI"] {
            assert!(TlsMode::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn relative_ca_paths_are_resolved() {
        let m = TlsMode::CaFile(PathBuf::from("ca.pem")).resolve_paths(Path::new("/etc/zik"));
        assert_eq!(m, TlsMode::CaFile(PathBuf::from("/etc/zik/ca.pem")));
        let abs = TlsMode::CaFile(PathBuf::from("/x/ca.pem")).resolve_paths(Path::new("/etc/zik"));
        assert_eq!(abs, TlsMode::CaFile(PathBuf::from("/x/ca.pem")));
        assert_eq!(TlsMode::WebPki.resolve_paths(Path::new("/etc")), TlsMode::WebPki);
    }

    #[test]
    fn settings_files_carry_the_mode_and_stay_readable_by_old_code() {
        let pin = TlsMode::parse(&format!("pin:{FP}")).unwrap();
        let text = settings_to_json(&sample(), &pin);
        assert!(text.contains("\"tls\""));
        assert_eq!(TunnelSettings::from_json(&text).unwrap(), sample(), "old readers ignore tls");
        assert_eq!(from_settings_json(&text).unwrap(), pin);

        let plain = settings_to_json(&sample(), &TlsMode::Off);
        assert!(!plain.contains("tls"));
        assert_eq!(from_settings_json(&plain).unwrap(), TlsMode::Off);
        assert!(from_settings_json(r#"{"tls": 5}"#).is_err());
        assert!(from_settings_json(r#"{"tls": "bogus"}"#).is_err());
        assert!(from_settings_json("nope").is_err());
    }

    #[test]
    fn links_carry_the_mode_and_stay_readable_by_old_code() {
        let pin = TlsMode::parse(&format!("pin:{FP}")).unwrap();
        let base = format_link(&sample());
        let link = add_tls_to_link(&base, &pin);
        assert!(link.starts_with(&base) && link.contains("&tls=pin%3Asha256%3A"));
        assert_eq!(tls_from_link(&link).unwrap(), pin);
        assert_eq!(parse_link(&link).unwrap(), sample(), "the pairing parser ignores tls=");

        assert_eq!(tls_from_link(&base).unwrap(), TlsMode::Off);
        assert_eq!(add_tls_to_link(&base, &TlsMode::Off), base);
        assert_eq!(tls_from_link(&add_tls_to_link(&base, &TlsMode::WebPki)).unwrap(), TlsMode::WebPki);
        assert!(tls_from_link(&format!("{base}&tls=ca%3A%2Fx.pem")).is_err());
        assert!(tls_from_link(&format!("{base}&tls=%ZZ")).is_err());
        assert!(tls_from_link(&format!("{base}&tls=bogus")).is_err());
    }

    #[test]
    fn client_configs() {
        assert!(TlsMode::Off.client_config().unwrap().is_none());
        assert!(TlsMode::WebPki.client_config().unwrap().is_some());
        assert!(TlsMode::Pin([3u8; 32]).client_config().unwrap().is_some());
        assert!(TlsMode::CaFile(PathBuf::from("/no/such/ca.pem")).client_config().is_err());
    }
}
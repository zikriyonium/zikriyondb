// SPDX-License-Identifier: BUSL-1.1
//! Pairing a server with a relay: the `zikriyon://link?...` URI and the
//! `zikriyon-tunnel.json` settings file.
//!
//! ```text
//! zikriyon://link?relay=relay.zeaipc.in.net%3A7861&sub=myshop&token=zk_tun_...
//! ```
//!
//! The Android app registers the `zikriyon://` scheme so that scanning or
//! tapping such a link pairs the phone. (Browsers cannot `fetch()` a custom
//! scheme; data always travels over the `https://` URL.)

use serde_json::{json, Value as Json};

/// Where to connect and how to authenticate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelSettings {
    /// The relay's tunnel address, `host:port`.
    pub relay: String,
    /// The unique name, giving `https://<subdomain>.<relay base domain>`.
    pub subdomain: String,
    /// The secret tunnel token.
    pub token: String,
}

/// 3 to 40 characters: lowercase letters, digits and `-`, not starting or
/// ending with `-`.
pub fn valid_subdomain(s: &str) -> bool {
    (3..=40).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// `host:port` with a plain hostname or IPv4 address.
pub fn valid_relay_addr(s: &str) -> bool {
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

fn valid_token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 200 && s.chars().all(|c| c.is_ascii_graphic())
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

impl TunnelSettings {
    /// Check that every field looks right.
    pub fn validate(&self) -> Result<(), String> {
        if !valid_relay_addr(&self.relay) {
            return Err(format!("'{}' is not a valid relay address (host:port)", self.relay));
        }
        if !valid_subdomain(&self.subdomain) {
            return Err(format!(
                "'{}' is not a valid subdomain (3-40 chars: a-z, 0-9, -)",
                self.subdomain
            ));
        }
        if !valid_token(&self.token) {
            return Err("the tunnel token is not valid".into());
        }
        Ok(())
    }

    /// The settings file contents.
    pub fn to_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(&json!({
            "relay": self.relay,
            "subdomain": self.subdomain,
            "token": self.token,
        }))
        .unwrap_or_default();
        s.push('\n');
        s
    }

    /// Parse the settings file.
    pub fn from_json(text: &str) -> Result<TunnelSettings, String> {
        let j: Json = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
        let get = |k: &str| {
            j[k].as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("\"{k}\" is missing"))
        };
        let s = TunnelSettings {
            relay: get("relay")?,
            subdomain: get("subdomain")?,
            token: get("token")?,
        };
        s.validate()?;
        Ok(s)
    }
}

/// Build the pairing link for these settings.
pub fn format_link(s: &TunnelSettings) -> String {
    format!(
        "zikriyon://link?relay={}&sub={}&token={}",
        pct_encode(&s.relay),
        pct_encode(&s.subdomain),
        pct_encode(&s.token)
    )
}

/// Parse a pairing link.
pub fn parse_link(uri: &str) -> Result<TunnelSettings, String> {
    let rest = uri
        .trim()
        .strip_prefix("zikriyon://link")
        .ok_or("a pairing link must start with zikriyon://link")?;
    let rest = rest.strip_prefix('/').unwrap_or(rest);
    let query = rest
        .strip_prefix('?')
        .ok_or("the pairing link has no parameters")?;
    let (mut relay, mut sub, mut token) = (None, None, None);
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = pct_decode(v)?;
        match k {
            "relay" => relay = Some(v),
            "sub" => sub = Some(v),
            "token" => token = Some(v),
            _ => {} // unknown parameters are ignored (forward compatible)
        }
    }
    let s = TunnelSettings {
        relay: relay.ok_or("the pairing link is missing relay=")?,
        subdomain: sub.ok_or("the pairing link is missing sub=")?,
        token: token.ok_or("the pairing link is missing token=")?,
    };
    s.validate()?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> TunnelSettings {
        TunnelSettings {
            relay: "relay.zeaipc.in.net:7861".into(),
            subdomain: "my-shop-1".into(),
            token: "zk_tun_abc123".into(),
        }
    }

    #[test]
    fn link_roundtrip() {
        let link = format_link(&sample());
        assert_eq!(
            link,
            "zikriyon://link?relay=relay.zeaipc.in.net%3A7861&sub=my-shop-1&token=zk_tun_abc123"
        );
        assert_eq!(parse_link(&link).unwrap(), sample());
        assert_eq!(parse_link(&format!("  {link}  ")).unwrap(), sample());
    }

    #[test]
    fn parser_is_tolerant_but_strict_about_content() {
        let ok = "zikriyon://link/?token=t1&sub=abc&relay=h.example%3A9&extra=1";
        let s = parse_link(ok).unwrap();
        assert_eq!((s.relay.as_str(), s.subdomain.as_str(), s.token.as_str()), ("h.example:9", "abc", "t1"));

        for bad in [
            "https://link?relay=a:1&sub=abc&token=t",
            "zikriyon://open?port=7860",
            "zikriyon://link",
            "zikriyon://link?relay=h:1&sub=abc",
            "zikriyon://link?relay=h:1&sub=AB&token=t",
            "zikriyon://link?relay=nohostport&sub=abc&token=t",
            "zikriyon://link?relay=h:1&sub=abc&token=%ZZ",
            "zikriyon://link?relay=h:1&sub=abc&token=%",
            "zikriyon://link?relay=h:0&sub=abc&token=t",
        ] {
            assert!(parse_link(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn name_validation() {
        for ok in ["abc", "my-shop", "a1b2c3", &"a".repeat(40)] {
            assert!(valid_subdomain(ok), "{ok}");
        }
        for bad in ["ab", "-abc", "abc-", "ABC", "a_b", "a.b", "", &"a".repeat(41)] {
            assert!(!valid_subdomain(bad), "{bad}");
        }
        assert!(valid_relay_addr("relay.example.com:7861"));
        assert!(valid_relay_addr("127.0.0.1:1"));
        assert!(!valid_relay_addr("relay.example.com"));
        assert!(!valid_relay_addr("a b:1"));
        assert!(!valid_relay_addr("a:99999"));
    }

    #[test]
    fn settings_file_roundtrip() {
        let s = sample();
        assert_eq!(TunnelSettings::from_json(&s.to_json()).unwrap(), s);
        assert!(TunnelSettings::from_json("{}").is_err());
        assert!(TunnelSettings::from_json("nope").is_err());
        assert!(TunnelSettings::from_json(r#"{"relay":"x","subdomain":"abc","token":"t"}"#).is_err());
    }

    #[test]
    fn percent_coding_handles_unicode() {
        let s = "a b/ü?&=";
        assert_eq!(pct_decode(&pct_encode(s)).unwrap(), s);
    }
}
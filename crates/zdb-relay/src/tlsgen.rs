// SPDX-License-Identifier: BUSL-1.1
//! Self-signed certificates for the relay's tunnel port. Good for development
//! and for private deployments where devices pin the certificate's
//! fingerprint. For a public relay use a certificate from a public authority
//! (for example Let's Encrypt) instead.

use std::net::IpAddr;

use rcgen::{CertificateParams, KeyPair};
use time::{Duration, OffsetDateTime};

/// A freshly generated certificate and its private key, both as PEM text.
pub struct GeneratedCert {
    /// The certificate.
    pub cert_pem: String,
    /// The private key (keep it secret).
    pub key_pem: String,
}

fn valid_dns_name(name: &str) -> bool {
    let n = name.strip_prefix("*.").unwrap_or(name);
    !n.is_empty()
        && n.len() <= 253
        && n.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

fn valid_name(name: &str) -> bool {
    name.parse::<IpAddr>().is_ok() || valid_dns_name(name)
}

/// Create a self-signed certificate valid for `names` (DNS names or IP
/// addresses) for `days` days.
pub fn generate_self_signed(names: &[String], days: u32) -> Result<GeneratedCert, String> {
    if names.is_empty() {
        return Err("at least one name is required".into());
    }
    for n in names {
        if !valid_name(n) {
            return Err(format!("'{n}' is not a valid DNS name or IP address"));
        }
    }
    let key_pair = KeyPair::generate().map_err(|e| format!("cannot generate a key: {e}"))?;
    let mut params =
        CertificateParams::new(names.to_vec()).map_err(|e| format!("invalid name: {e}"))?;
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(i64::from(days));
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("cannot create the certificate: {e}"))?;
    Ok(GeneratedCert {
        cert_pem: cert.pem(),
        key_pem: key_pair.serialize_pem(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zdb_server::tls::{
        client_config, fingerprint, load_certs, load_private_key, server_config, ClientTrust,
    };

    #[test]
    fn generated_certificates_are_usable_by_the_tls_layer() {
        let g = generate_self_signed(&["relay.test".to_string(), "127.0.0.1".to_string()], 30).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (cp, kp) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        std::fs::write(&cp, &g.cert_pem).unwrap();
        std::fs::write(&kp, &g.key_pem).unwrap();

        assert!(g.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(g.key_pem.contains("PRIVATE KEY"));
        let certs = load_certs(&cp).unwrap();
        assert_eq!(certs.len(), 1);
        load_private_key(&kp).unwrap();
        server_config(&cp, &kp).unwrap();
        client_config(&ClientTrust::CaFile(cp.clone())).unwrap();
        client_config(&ClientTrust::Pin(fingerprint(certs[0].as_ref()))).unwrap();
    }

    #[test]
    fn every_certificate_is_different() {
        let names = vec!["relay.test".to_string()];
        let a = generate_self_signed(&names, 30).unwrap();
        let b = generate_self_signed(&names, 30).unwrap();
        assert_ne!(a.cert_pem, b.cert_pem);
        assert_ne!(a.key_pem, b.key_pem);
    }

    #[test]
    fn names_are_validated() {
        assert!(generate_self_signed(&[], 30).is_err());
        for bad in ["not a valid\0name", "a b", "-bad.test", "bad-.test", "a..b", "", "*.", "under_score.test"] {
            assert!(
                generate_self_signed(&[bad.to_string()], 30).is_err(),
                "{bad:?} should be refused"
            );
        }
        for good in ["relay.test", "*.phone.test", "127.0.0.1", "::1", "a-b.c-d.example.com"] {
            assert!(generate_self_signed(&[good.to_string()], 30).is_ok(), "{good:?}");
        }
    }
}
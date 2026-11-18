// SPDX-License-Identifier: BUSL-1.1
//! ZikriyonDB Studio: a spreadsheet-like graphical app, served at `/studio`.
//!
//! The whole app is one self-contained HTML page (`studio.html`, compiled into
//! the binary): no external scripts, fonts or images, so it also works offline.
//! Every response carries a fresh Content-Security-Policy nonce; the page
//! builds its interface with `textContent` only. The page itself is public, but
//! it can do nothing without an API key. Set `ZIKRIYON_STUDIO=off` to disable it.

use std::sync::OnceLock;

use crate::auth::{hex, random_bytes};
use crate::routes::{Reply, Request};

const PAGE: &str = include_str!("studio.html");

fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| !std::env::var("ZIKRIYON_STUDIO").is_ok_and(|v| v.eq_ignore_ascii_case("off")))
}

/// Answer `GET /studio`, or `None` for every other request.
pub fn serve(req: &Request) -> Option<Reply> {
    let head = match req.method.as_str() {
        "GET" => false,
        "HEAD" => true,
        _ => return None,
    };
    if req.path.trim_end_matches('/') != "/studio" || !enabled() {
        return None;
    }
    let nonce = match random_bytes(16) {
        Ok(b) => hex(&b),
        Err(_) => return Some(Reply::error(500, "internal_error", "internal error")),
    };
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; \
         img-src data: blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
    Some(Reply {
        status: 200,
        body: if head { String::new() } else { PAGE.replace("__NONCE__", &nonce) },
        headers: vec![
            ("Content-Type".into(), "text/html; charset=utf-8".into()),
            ("Cache-Control".into(), "no-store".into()),
            ("Content-Security-Policy".into(), csp),
            ("X-Content-Type-Options".into(), "nosniff".into()),
            ("X-Frame-Options".into(), "DENY".into()),
            ("Referrer-Policy".into(), "no-referrer".into()),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::hash_key;
    use crate::config::{ApiKey, Config, Permissions};
    use std::time::Instant;
    use zdb_engine::Database;

    fn req(method: &str, path: &str) -> Request {
        Request { method: method.into(), path: path.into(), headers: vec![], body: vec![] }
    }

    fn header<'a>(r: &'a Reply, name: &str) -> &'a str {
        r.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map_or("", |(_, v)| v.as_str())
    }

    fn nonce_of(r: &Reply) -> String {
        let csp = header(r, "content-security-policy");
        let start = csp.find("script-src 'nonce-").unwrap() + "script-src 'nonce-".len();
        csp[start..].split('\'').next().unwrap().to_string()
    }

    #[test]
    fn the_page_carries_a_fresh_nonce_that_matches_its_policy() {
        let a = serve(&req("GET", "/studio")).unwrap();
        let b = serve(&req("GET", "/studio/")).unwrap();
        assert_eq!(a.status, 200);
        assert!(a.body.contains("ZikriyonDB Studio"));
        assert!(!a.body.contains("__NONCE__"));
        let (na, nb) = (nonce_of(&a), nonce_of(&b));
        assert_eq!(na.len(), 32);
        assert_ne!(na, nb, "a new nonce for every response");
        assert_eq!(a.body.matches(&format!("nonce=\"{na}\"")).count(), 2, "one style and one script block");
        assert!(header(&a, "content-security-policy").contains(&format!("style-src 'nonce-{na}'")));
        assert!(header(&a, "content-security-policy").contains("connect-src 'self'"));
        assert!(!header(&a, "content-security-policy").contains("unsafe-inline"));
        assert_eq!(header(&a, "x-frame-options"), "DENY");
        assert_eq!(header(&a, "cache-control"), "no-store");
    }

    #[test]
    fn only_get_and_head_on_exactly_this_path() {
        assert!(serve(&req("POST", "/studio")).is_none());
        assert!(serve(&req("GET", "/studio/extra")).is_none());
        assert!(serve(&req("GET", "/")).is_none());
        assert!(serve(&req("GET", "/v1/health")).is_none());
        let head = serve(&req("HEAD", "/studio")).unwrap();
        assert_eq!(head.status, 200);
        assert!(head.body.is_empty());
    }

    #[test]
    fn the_page_stays_safe_and_offline() {
        assert!(!PAGE.contains("innerHTML"), "build the interface with textContent only");
        assert!(!PAGE.contains("outerHTML") && !PAGE.contains("insertAdjacentHTML") && !PAGE.contains("document.write"));
        assert!(!PAGE.contains("eval(") && !PAGE.contains("new Function"));
        assert!(!PAGE.contains(" onclick=") && !PAGE.contains(" onload=") && !PAGE.contains("javascript:"));
        assert!(!PAGE.contains("src=\"http") && !PAGE.contains("href=\"http") && !PAGE.contains("url(http"));
        assert!(!PAGE.contains("setAttribute('style'") && !PAGE.contains("style=\""), "inline styles are blocked by the policy");
        assert!(PAGE.len() < 200_000);
    }

    #[test]
    fn the_app_serves_studio_next_to_its_api() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::create(dir.path().join("t.zdb")).unwrap();
        let cfg = Config::with_keys(vec![ApiKey {
            name: "admin".into(),
            hash: hash_key("k"),
            permissions: Permissions::Admin,
            rate_per_sec: 0,
            burst: 0,
        }]);
        let app = crate::routes::App::new(cfg, db);
        let now = Instant::now();
        assert_eq!(app.handle(&req("GET", "/studio"), now).status, 200);
        assert_eq!(app.handle(&req("GET", "/v1/health"), now).status, 200);
        assert_eq!(app.handle(&req("GET", "/v1/tables"), now).status, 401);
    }
}

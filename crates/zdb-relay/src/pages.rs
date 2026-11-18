// SPDX-License-Identifier: BUSL-1.1
//! Friendly HTML pages for errors the relay itself makes, shown to people who
//! open a device address in a browser. API clients keep the JSON errors.

use serde_json::Value as Json;
use zdb_server::routes::{Reply, Request};

const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; \
                   form-action 'none'; frame-ancestors 'none'";

const CSS: &str = r#"
:root{--bg:#f5f7fb;--card:#fff;--text:#1b2433;--muted:#5b6678;--line:#e3e8f0;--accent:#2563eb}
@media (prefers-color-scheme:dark){:root{--bg:#0e131b;--card:#161d29;--text:#e8edf5;--muted:#9aa6b8;--line:#263044;--accent:#3b82f6}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:var(--bg);color:var(--text);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;display:flex;align-items:center;justify-content:center;padding:16px}
main{width:100%;max-width:30rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:28px 22px;text-align:center}
.code{display:inline-block;padding:2px 12px;border:1px solid var(--line);border-radius:999px;font-size:.85rem;color:var(--muted)}
h1{margin:12px 0 0;font-size:1.5rem;line-height:1.25}
p{margin:10px 0 0;color:var(--muted)}
footer{margin:18px 0 0;text-align:center;font-size:.8rem;color:var(--muted)}
footer a{color:inherit}
"#;

struct Page {
    heading: &'static str,
    text: &'static str,
}

fn page_for(code: &str) -> Option<Page> {
    Some(match code {
        "phone_offline" => Page {
            heading: "This address is offline",
            text: "The device behind this address is not connected right now. If it is yours, open ZikriyonDB on the device and check its internet connection. It reconnects on its own.",
        },
        "unknown_tunnel" => Page {
            heading: "No database here",
            text: "Nothing is registered at this address. Check the spelling of the link, or ask its owner for the right one.",
        },
        "unknown_host" => Page {
            heading: "This address is not served",
            text: "The name you opened does not belong to any ZikriyonDB device.",
        },
        "rate_limited" => Page {
            heading: "Too many requests",
            text: "Please wait a few seconds and try again.",
        },
        "phone_timeout" => Page {
            heading: "The device is not answering",
            text: "It is connected but took too long to respond. Try again in a moment.",
        },
        "too_busy" => Page {
            heading: "The device is busy",
            text: "It is handling many requests right now. Try again shortly.",
        },
        _ => return None,
    })
}

fn wants_html(req: &Request) -> bool {
    matches!(req.method.as_str(), "GET" | "HEAD")
        && req.header("accept").is_some_and(|a| a.to_ascii_lowercase().contains("text/html"))
}

fn error_code(body: &str) -> Option<String> {
    let j: Json = serde_json::from_str(body).ok()?;
    j.get("error")?.get("code")?.as_str().map(str::to_string)
}

fn render(page: &Page, status: u16) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"color-scheme\" content=\"light dark\">\n<title>{}</title>\n<style>{}</style>\n</head>\n<body>\n<main>\n\
         <div class=\"card\"><span class=\"code\">{}</span><h1>{}</h1><p>{}</p></div>\n\
         <footer>Powered by <a href=\"https://zikriyondb.zeaipc.in\">ZikriyonDB</a> · \
         <a href=\"https://zeaipc.info\">ZEAIPC</a></footer>\n</main>\n</body>\n</html>\n",
        page.heading, CSS, status, page.heading, page.text
    )
}

/// Turn a relay-made JSON error into a readable page when a browser asked for
/// HTML. Every other reply passes through unchanged.
pub fn friendly(req: &Request, reply: Reply) -> Reply {
    if reply.status < 400 || !wants_html(req) {
        return reply;
    }
    let Some(code) = error_code(&reply.body) else {
        return reply;
    };
    let Some(page) = page_for(&code) else {
        return reply;
    };
    let mut headers = vec![
        ("Content-Type".to_string(), "text/html; charset=utf-8".to_string()),
        ("Cache-Control".to_string(), "no-store".to_string()),
        ("Content-Security-Policy".to_string(), CSP.to_string()),
        ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
    ];
    if let Some(retry) = reply.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("retry-after")) {
        headers.push(retry.clone());
    }
    Reply { status: reply.status, body: render(&page, reply.status), headers }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, accept: Option<&str>) -> Request {
        Request {
            method: method.into(),
            path: "/".into(),
            headers: accept.map(|a| vec![("accept".to_string(), a.to_string())]).unwrap_or_default(),
            body: vec![],
        }
    }

    const BROWSER: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

    #[test]
    fn browsers_get_a_readable_page_and_keep_the_status() {
        let r = friendly(&req("GET", Some(BROWSER)), Reply::error(502, "phone_offline", "offline"));
        assert_eq!(r.status, 502);
        assert!(r.body.starts_with("<!doctype html>") && r.body.contains("This address is offline"));
        assert!(r.headers.iter().any(|(k, v)| k == "Content-Type" && v.starts_with("text/html")));
        assert!(!r.body.contains("\"error\""));
        for (code, status) in [("unknown_tunnel", 404), ("unknown_host", 404), ("phone_timeout", 504), ("too_busy", 503)] {
            let r = friendly(&req("GET", Some(BROWSER)), Reply::error(status, code, "x"));
            assert!(r.body.starts_with("<!doctype html>"), "{code}");
            assert_eq!(r.status, status);
        }
    }

    #[test]
    fn api_clients_keep_the_json() {
        for accept in [None, Some("application/json"), Some("*/*")] {
            let original = Reply::error(502, "phone_offline", "offline");
            let r = friendly(&req("GET", accept), original.clone());
            assert_eq!(r.body, original.body, "{accept:?}");
        }
        let original = Reply::error(502, "phone_offline", "offline");
        assert_eq!(friendly(&req("POST", Some(BROWSER)), original.clone()).body, original.body);
    }

    #[test]
    fn other_replies_pass_through() {
        let ok = Reply::json(200, serde_json::json!({"fine": true}));
        assert_eq!(friendly(&req("GET", Some(BROWSER)), ok.clone()).body, ok.body);
        let unknown = Reply::error(404, "something_else", "x");
        assert_eq!(friendly(&req("GET", Some(BROWSER)), unknown.clone()).body, unknown.body);
        let not_json = Reply { status: 502, body: "plain text".into(), headers: vec![] };
        assert_eq!(friendly(&req("GET", Some(BROWSER)), not_json).body, "plain text");
    }

    #[test]
    fn retry_after_is_kept() {
        let mut limited = Reply::error(429, "rate_limited", "slow down");
        limited.headers.push(("Retry-After".into(), "3".into()));
        let r = friendly(&req("GET", Some(BROWSER)), limited);
        assert!(r.headers.iter().any(|(k, v)| k == "Retry-After" && v == "3"));
        assert!(r.body.contains("Too many requests"));
    }
}

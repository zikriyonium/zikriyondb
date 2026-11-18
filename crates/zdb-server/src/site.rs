// SPDX-License-Identifier: BUSL-1.1
//! The public page of a database: what a browser sees at the device's own
//! address (`https://myshop.phone.zeaipc.in.net/`).
//!
//! * `GET /` shows the owner's `site/index.html` if there is one, otherwise a
//!   built-in profile page made from `site/profile.json`, or a plain
//!   "this database is online" page when there is no profile.
//! * Other `GET`/`HEAD` paths (outside `/v1/`) serve **text** files from the
//!   `site/` folder: HTML, CSS, JavaScript, JSON, SVG and similar. Images in
//!   other formats can be embedded in a page as `data:` URLs.
//! * Everything else (the API, other methods) is left to the API router.
//!
//! The built-in pages use only inline CSS, no scripts, and a strict
//! Content-Security-Policy.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value as Json};

use crate::routes::{App, Reply, Request};

/// Folder (next to the config file) that holds the public page.
pub const SITE_DIR: &str = "site";
/// The profile file inside the site folder.
pub const PROFILE_FILE: &str = "profile.json";

const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_NAME: usize = 80;
const MAX_TAGLINE: usize = 200;
const MAX_ABOUT: usize = 600;
const MAX_EMAIL: usize = 120;
const MAX_LINKS: usize = 8;
const MAX_LABEL: usize = 40;
const MAX_URL: usize = 300;

const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; \
                   base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const ICON: &str = r#"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%232563eb'/%3E%3Ctext x='32' y='45' font-size='38' text-anchor='middle' fill='white' font-family='sans-serif' font-weight='700'%3EZ%3C/text%3E%3C/svg%3E"#;

const STATUS: &str = r#"<div class="status"><span class="dot"></span>Online now</div>"#;

const CSS: &str = r#"
:root{--bg:#f5f7fb;--card:#fff;--text:#1b2433;--muted:#5b6678;--line:#e3e8f0;--accent:#2563eb;--accent2:#7c3aed;--ok:#16a34a}
@media (prefers-color-scheme:dark){:root{--bg:#0e131b;--card:#161d29;--text:#e8edf5;--muted:#9aa6b8;--line:#263044;--accent:#3b82f6;--accent2:#8b5cf6;--ok:#4ade80}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;min-height:100vh;background:var(--bg);color:var(--text);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;display:flex;align-items:center;justify-content:center;padding:max(16px,env(safe-area-inset-top)) 16px max(16px,env(safe-area-inset-bottom))}
main{width:100%;max-width:30rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:28px 22px;box-shadow:0 10px 30px rgba(15,23,42,.08);text-align:center}
.avatar{width:84px;height:84px;margin:0 auto 14px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:36px;font-weight:700;color:#fff;background:linear-gradient(135deg,var(--accent),var(--accent2))}
h1{margin:0;font-size:1.6rem;line-height:1.2;overflow-wrap:anywhere}
.tag{margin:6px 0 0;color:var(--muted);overflow-wrap:anywhere}
.status{display:inline-flex;align-items:center;gap:6px;margin:14px 0 0;padding:4px 12px;border:1px solid var(--line);border-radius:999px;font-size:.85rem;color:var(--muted)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--ok)}
.about{margin:18px 0 0;text-align:left;white-space:pre-line;overflow-wrap:anywhere}
.links{display:grid;gap:10px;margin:22px 0 0}
.btn{display:block;padding:14px 16px;border-radius:14px;border:1px solid var(--line);background:var(--bg);color:var(--text);text-decoration:none;font-weight:600;overflow-wrap:anywhere}
.btn.primary{background:var(--accent);border-color:var(--accent);color:#fff}
.btn:active{transform:scale(.99)}
.dev{margin:22px 0 0;padding:14px;border-radius:14px;background:var(--bg);text-align:left;font-size:.9rem;color:var(--muted)}
.dev code{font-family:ui-monospace,Menlo,Consolas,monospace;color:var(--text)}
.dev a{color:var(--accent)}
footer{margin:18px 0 0;text-align:center;font-size:.8rem;color:var(--muted)}
footer a{color:inherit}
"#;

// ---- profile -------------------------------------------------------------------

/// One button on the profile page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// The text on the button.
    pub label: String,
    /// `https://`, `http://` or `mailto:` address.
    pub url: String,
}

/// The owner's profile, read from `site/profile.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Profile {
    /// Display name (required).
    pub name: String,
    /// One line under the name.
    pub tagline: String,
    /// A short paragraph.
    pub about: String,
    /// Contact e-mail address.
    pub email: String,
    /// Buttons.
    pub links: Vec<Link>,
}

fn text_field(o: &Map<String, Json>, key: &str, max: usize, multiline: bool) -> Result<String, String> {
    match o.get(key) {
        None | Some(Json::Null) => Ok(String::new()),
        Some(Json::String(s)) => {
            let s = s.trim();
            if s.chars().count() > max {
                return Err(format!("\"{key}\" is longer than {max} characters"));
            }
            if s.chars().any(|c| c.is_control() && !(multiline && c == '\n')) {
                return Err(format!("\"{key}\" contains control characters"));
            }
            Ok(s.to_string())
        }
        Some(_) => Err(format!("\"{key}\" must be text")),
    }
}

fn valid_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains('@')
        && s.chars().all(|c| c.is_ascii_graphic())
        && !s.contains(['<', '>', '"', '\'', '\\', ',', ';'])
}

fn valid_url(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let rest = ["https://", "http://", "mailto:"]
        .iter()
        .find_map(|p| lower.strip_prefix(p));
    rest.is_some_and(|r| !r.is_empty())
        && s.len() <= MAX_URL
        && s.chars().all(|c| c.is_ascii_graphic())
        && !s.contains(['<', '>', '"', '\'', '\\'])
}

impl Profile {
    /// Parse and check `profile.json`.
    pub fn from_json(text: &str) -> Result<Profile, String> {
        let j: Json = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
        let o = j.as_object().ok_or("the profile must be a JSON object")?;
        for k in o.keys() {
            if !["name", "tagline", "about", "email", "links"].contains(&k.as_str()) {
                return Err(format!("unknown field \"{k}\""));
            }
        }
        let name = text_field(o, "name", MAX_NAME, false)?;
        if name.is_empty() {
            return Err("\"name\" is required".into());
        }
        let tagline = text_field(o, "tagline", MAX_TAGLINE, false)?;
        let about = text_field(o, "about", MAX_ABOUT, true)?;
        let email = text_field(o, "email", MAX_EMAIL, false)?;
        if !email.is_empty() && !valid_email(&email) {
            return Err("\"email\" is not a valid e-mail address".into());
        }
        let mut links = Vec::new();
        match o.get("links") {
            None | Some(Json::Null) => {}
            Some(Json::Array(items)) => {
                if items.len() > MAX_LINKS {
                    return Err(format!("at most {MAX_LINKS} links are allowed"));
                }
                for (i, item) in items.iter().enumerate() {
                    let obj = item
                        .as_object()
                        .ok_or_else(|| format!("links[{i}] must be an object with \"label\" and \"url\""))?;
                    let label = text_field(obj, "label", MAX_LABEL, false)
                        .map_err(|e| format!("links[{i}]: {e}"))?;
                    if label.is_empty() {
                        return Err(format!("links[{i}]: \"label\" is required"));
                    }
                    let url = text_field(obj, "url", MAX_URL, false)
                        .map_err(|e| format!("links[{i}]: {e}"))?;
                    if !valid_url(&url) {
                        return Err(format!(
                            "links[{i}]: \"url\" must start with https://, http:// or mailto: and use plain ASCII"
                        ));
                    }
                    links.push(Link { label, url });
                }
            }
            Some(_) => return Err("\"links\" must be a list".into()),
        }
        Ok(Profile { name, tagline, about, email, links })
    }
}

// ---- pages ---------------------------------------------------------------------

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn shell(title: &str, inner: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1, viewport-fit=cover\">\n\
         <meta name=\"color-scheme\" content=\"light dark\">\n<title>{}</title>\n\
         <link rel=\"icon\" href=\"{}\">\n<style>{}</style>\n</head>\n<body>\n<main>\n{}\n\
         <footer>Powered by <a href=\"https://zikriyondb.zeaipc.in\">ZikriyonDB</a> · \
         <a href=\"https://zeaipc.info\">ZEAIPC</a></footer>\n</main>\n</body>\n</html>\n",
        esc(title),
        ICON,
        CSS,
        inner
    )
}

fn profile_page(p: &Profile) -> String {
    let initial = p
        .name
        .chars()
        .next()
        .map(|c| c.to_uppercase().collect::<String>())
        .unwrap_or_else(|| "Z".to_string());
    let mut b = String::from("<div class=\"card\">");
    b.push_str(&format!("<div class=\"avatar\" aria-hidden=\"true\">{}</div>", esc(&initial)));
    b.push_str(&format!("<h1>{}</h1>", esc(&p.name)));
    if !p.tagline.is_empty() {
        b.push_str(&format!("<p class=\"tag\">{}</p>", esc(&p.tagline)));
    }
    b.push_str(STATUS);
    if !p.about.is_empty() {
        b.push_str(&format!("<p class=\"about\">{}</p>", esc(&p.about)));
    }
    if !p.email.is_empty() || !p.links.is_empty() {
        b.push_str("<nav class=\"links\">");
        if !p.email.is_empty() {
            let e = esc(&p.email);
            b.push_str(&format!("<a class=\"btn primary\" href=\"mailto:{e}\">{e}</a>"));
        }
        for l in &p.links {
            b.push_str(&format!(
                "<a class=\"btn\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">{}</a>",
                esc(&l.url),
                esc(&l.label)
            ));
        }
        b.push_str("</nav>");
    }
    b.push_str("</div>");
    shell(&p.name, &b)
}

fn standard_page() -> String {
    let body = format!(
        "<div class=\"card\"><div class=\"avatar\" aria-hidden=\"true\">Z</div><h1>ZikriyonDB</h1>\
         <p class=\"tag\">This address is served by a ZikriyonDB database.</p>{STATUS}\
         <div class=\"dev\"><strong>For developers</strong><br>The API lives under <code>/v1</code>. \
         Check <a href=\"/v1/health\"><code>/v1/health</code></a>; every other request needs an API key.</div></div>"
    );
    shell("ZikriyonDB", &body)
}

fn not_found_page() -> String {
    shell(
        "Page not found",
        "<div class=\"card\"><h1>Page not found</h1><p class=\"tag\">There is nothing at this address.</p>\
         <nav class=\"links\"><a class=\"btn primary\" href=\"/\">Go to the home page</a></nav></div>",
    )
}

// ---- replies -------------------------------------------------------------------

fn html(status: u16, body: String) -> Reply {
    let cache = if status == 200 { "public, max-age=60" } else { "no-store" };
    Reply {
        status,
        body,
        headers: vec![
            ("Content-Type".into(), "text/html; charset=utf-8".into()),
            ("Cache-Control".into(), cache.into()),
            ("Content-Security-Policy".into(), CSP.into()),
            ("X-Content-Type-Options".into(), "nosniff".into()),
            ("Referrer-Policy".into(), "strict-origin-when-cross-origin".into()),
        ],
    }
}

fn file_reply(body: String, mime: &str, max_age: u32) -> Reply {
    Reply {
        status: 200,
        body,
        headers: vec![
            ("Content-Type".into(), mime.into()),
            ("Cache-Control".into(), format!("public, max-age={max_age}")),
            ("X-Content-Type-Options".into(), "nosniff".into()),
            ("Referrer-Policy".into(), "strict-origin-when-cross-origin".into()),
        ],
    }
}

fn not_found() -> Reply {
    html(404, not_found_page())
}

fn no_content() -> Reply {
    Reply {
        status: 204,
        body: String::new(),
        headers: vec![("Cache-Control".into(), "public, max-age=86400".into())],
    }
}

// ---- files ---------------------------------------------------------------------

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            if !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The safe path segments of a request path, or `None` if it tries anything odd.
fn segments(path: &str) -> Option<Vec<String>> {
    let decoded = percent_decode(path)?;
    if decoded.contains('\0') || decoded.contains('\\') {
        return None;
    }
    let mut out = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg.starts_with('.') || seg.contains(':') {
            return None; // ".", "..", hidden files, drive letters
        }
        out.push(seg.to_string());
    }
    Some(out)
}

fn mime_of(p: &Path) -> Option<&'static str> {
    let ext = p.extension()?.to_str()?.to_ascii_lowercase();
    Some(match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "webmanifest" => "application/json; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        "svg" => "image/svg+xml; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        _ => return None,
    })
}

/// Whether a file of this name would be served.
pub fn is_served_file(name: &str) -> bool {
    mime_of(Path::new(name)).is_some()
}

/// The site folder for a config file: `<config folder>/site`.
pub fn site_dir(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .join(SITE_DIR)
}

/// The public page of one database.
#[derive(Debug, Clone)]
pub struct Site {
    dir: PathBuf,
}

impl Site {
    /// A site whose files live in `dir` (the folder need not exist).
    pub fn new(dir: PathBuf) -> Site {
        Site { dir }
    }

    /// Answer a page request, or `None` if the API router should handle it.
    pub fn serve(&self, req: &Request) -> Option<Reply> {
        let head = match req.method.as_str() {
            "GET" => false,
            "HEAD" => true,
            _ => return None,
        };
        let path = req.path.as_str();
        if path == "/v1" || path.starts_with("/v1/") {
            return None;
        }
        let mut reply = self.page(path);
        if head {
            reply.body.clear();
        }
        Some(reply)
    }

    fn page(&self, path: &str) -> Reply {
        if path == "/favicon.ico" {
            return no_content();
        }
        let Some(segs) = segments(path) else {
            return not_found();
        };
        if segs.is_empty() || (segs.len() == 1 && segs[0] == "index.html") {
            return self.home();
        }
        match self.file(&segs) {
            Some((body, mime)) => file_reply(body, mime, 300),
            None => not_found(),
        }
    }

    fn home(&self) -> Reply {
        if let Some((body, mime)) = self.file(&["index.html".to_string()]) {
            return file_reply(body, mime, 60);
        }
        match self.profile() {
            Some(p) => html(200, profile_page(&p)),
            None => html(200, standard_page()),
        }
    }

    fn profile(&self) -> Option<Profile> {
        let text = fs::read_to_string(self.dir.join(PROFILE_FILE)).ok()?;
        Profile::from_json(&text).ok()
    }

    fn file(&self, segs: &[String]) -> Option<(String, &'static str)> {
        if !self.dir.is_dir() {
            return None;
        }
        let mut p = self.dir.clone();
        for s in segs {
            p.push(s);
        }
        if p.is_dir() {
            p.push("index.html");
        }
        let mime = mime_of(&p)?;
        let meta = fs::metadata(&p).ok()?;
        if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
            return None;
        }
        // Symbolic links must not lead out of the site folder.
        let real = fs::canonicalize(&p).ok()?;
        let root = fs::canonicalize(&self.dir).ok()?;
        if !real.starts_with(&root) {
            return None;
        }
        let body = fs::read_to_string(&real).ok()?;
        Some((body, mime))
    }
}

impl App {
    /// Turn the public page on. Only the first call has an effect.
    pub fn set_site(&self, site: Site) {
        let _ = self.site.set(site);
    }
}

/// Turn the public page on for `zikriyon serve` and say what visitors will see.
/// Set the environment variable `ZIKRIYON_SITE=off` to switch it off.
pub fn enable_for(app: &App, config_path: &Path) {
    if std::env::var("ZIKRIYON_SITE").is_ok_and(|v| v.eq_ignore_ascii_case("off")) {
        println!("Public page: off (ZIKRIYON_SITE=off)");
        return;
    }
    let dir = site_dir(config_path);
    let index = dir.join("index.html");
    let profile = dir.join(PROFILE_FILE);
    if index.is_file() {
        println!("Public page: / shows {}", index.display());
    } else if profile.is_file() {
        match fs::read_to_string(&profile).map_err(|e| e.to_string()).and_then(|t| Profile::from_json(&t)) {
            Ok(p) => println!("Public page: / shows the profile of {} ({})", p.name, profile.display()),
            Err(e) => println!(
                "WARNING: {} is not valid ({e}); visitors see the standard page",
                profile.display()
            ),
        }
    } else {
        println!("Public page: the standard ZikriyonDB page at / (make it yours: zikriyon site init --name ...)");
    }
    app.set_site(Site::new(dir));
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

    fn get(site: &Site, path: &str) -> Reply {
        site.serve(&req("GET", path)).expect("a page request")
    }

    fn header<'a>(r: &'a Reply, name: &str) -> Option<&'a str> {
        r.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn site_in(dir: &Path) -> Site {
        fs::create_dir_all(dir.join("site")).unwrap();
        Site::new(dir.join("site"))
    }

    const PROFILE: &str = r#"{
        "name": "Arman Ansari",
        "tagline": "Founder, ZEAIPC",
        "about": "I build databases.\nFrom a phone.",
        "email": "founder@zeaipc.info",
        "links": [{"label": "Website", "url": "https://zeaipc.info"}]
    }"#;

    #[test]
    fn without_any_files_the_standard_page_is_shown() {
        let dir = tempfile::tempdir().unwrap();
        let site = Site::new(dir.path().join("site")); // the folder does not exist
        let r = get(&site, "/");
        assert_eq!(r.status, 200);
        assert_eq!(header(&r, "content-type"), Some("text/html; charset=utf-8"));
        assert_eq!(header(&r, "content-security-policy"), Some(CSP));
        assert!(r.body.contains("ZikriyonDB") && r.body.contains("Online now"));
        assert!(!r.body.contains("<script"), "the built-in pages never use scripts");
        assert!(r.body.contains("viewport"), "mobile friendly");
    }

    #[test]
    fn a_profile_makes_a_personal_page() {
        let dir = tempfile::tempdir().unwrap();
        let site = site_in(dir.path());
        fs::write(dir.path().join("site/profile.json"), PROFILE).unwrap();
        let r = get(&site, "/");
        assert_eq!(r.status, 200);
        assert!(r.body.contains("<h1>Arman Ansari</h1>"));
        assert!(r.body.contains("Founder, ZEAIPC"));
        assert!(r.body.contains("mailto:founder@zeaipc.info"));
        assert!(r.body.contains("https://zeaipc.info"));
        assert!(r.body.contains(">A</div>"), "avatar initial");
        assert_eq!(get(&site, "/index.html").body, r.body);
    }

    #[test]
    fn profile_text_is_escaped() {
        let dir = tempfile::tempdir().unwrap();
        let site = site_in(dir.path());
        let text = r#"{"name": "<img src=x onerror=alert(1)>", "about": "a \"quote\" & <b>bold</b>"}"#;
        fs::write(dir.path().join("site/profile.json"), text).unwrap();
        let r = get(&site, "/");
        assert!(r.body.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(!r.body.contains("<img"));
        assert!(!r.body.contains("<b>bold"));
        assert!(r.body.contains("&amp;") && r.body.contains("&quot;quote&quot;"));
    }

    #[test]
    fn bad_profiles_are_rejected_and_never_break_the_page() {
        assert!(Profile::from_json(PROFILE).is_ok());
        let long = "x".repeat(81);
        let nine: Vec<String> = (0..9).map(|i| format!(r#"{{"label": "L{i}", "url": "https://a.example"}}"#)).collect();
        let too_many = format!(r#"{{"name": "A", "links": [{}]}}"#, nine.join(","));
        let long_name = format!(r#"{{"name": "{long}"}}"#);
        for bad in [
            "nope",
            "[]",
            r#"{"tagline": "no name"}"#,
            r#"{"name": ""}"#,
            r#"{"name": "A", "extra": 1}"#,
            r#"{"name": "A", "email": "not-an-email"}"#,
            r#"{"name": "A", "email": "a@b"}"#,
            r#"{"name": "A\u0007"}"#,
            r#"{"name": "A", "links": [{"label": "x", "url": "javascript:alert(1)"}]}"#,
            r#"{"name": "A", "links": [{"label": "x", "url": "data:text/html,hi"}]}"#,
            r#"{"name": "A", "links": [{"label": "", "url": "https://a.example"}]}"#,
            r#"{"name": "A", "links": [{"label": "x", "url": "https://a b.example"}]}"#,
            r#"{"name": "A", "links": "none"}"#,
            too_many.as_str(),
            long_name.as_str(),
        ] {
            assert!(Profile::from_json(bad).is_err(), "{bad}");
        }

        let dir = tempfile::tempdir().unwrap();
        let site = site_in(dir.path());
        fs::write(dir.path().join("site/profile.json"), "{ garbage").unwrap();
        let r = get(&site, "/");
        assert_eq!(r.status, 200, "a broken profile falls back to the standard page");
        assert!(r.body.contains("served by a ZikriyonDB database"));
    }

    #[test]
    fn owner_files_are_served_with_the_right_type() {
        let dir = tempfile::tempdir().unwrap();
        let site = site_in(dir.path());
        let root = dir.path().join("site");
        fs::write(root.join("index.html"), "<h1>MY CUSTOM PAGE</h1>").unwrap();
        fs::write(root.join("style.css"), "body{}").unwrap();
        fs::create_dir_all(root.join("a")).unwrap();
        fs::write(root.join("a/app.js"), "console.log(1)").unwrap();
        fs::create_dir_all(root.join("blog")).unwrap();
        fs::write(root.join("blog/index.html"), "BLOG HOME").unwrap();
        fs::write(root.join("data.bin"), "x").unwrap();

        assert!(get(&site, "/").body.contains("MY CUSTOM PAGE"), "index.html replaces the built-in page");
        let css = get(&site, "/style.css");
        assert_eq!(header(&css, "content-type"), Some("text/css; charset=utf-8"));
        assert_eq!(header(&css, "x-content-type-options"), Some("nosniff"));
        assert_eq!(header(&get(&site, "/a/app.js"), "content-type"), Some("text/javascript; charset=utf-8"));
        assert_eq!(get(&site, "/blog/").body, "BLOG HOME");
        assert_eq!(get(&site, "/blog").body, "BLOG HOME");
        assert_eq!(get(&site, "/data.bin").status, 404, "unknown file types are not served");
        assert_eq!(get(&site, "/nothing.html").status, 404);
        assert!(get(&site, "/nothing.html").body.contains("Page not found"));
    }

    #[test]
    fn paths_cannot_escape_the_site_folder() {
        let dir = tempfile::tempdir().unwrap();
        let site = site_in(dir.path());
        fs::write(dir.path().join("secret.txt"), "TOP SECRET").unwrap();
        fs::write(dir.path().join("site/.hidden.txt"), "TOP SECRET").unwrap();
        fs::create_dir_all(dir.path().join("site/a")).unwrap();
        for path in [
            "/../secret.txt",
            "/%2e%2e/secret.txt",
            "/%2E%2E%2Fsecret.txt",
            "/a/../../secret.txt",
            "/..%5csecret.txt",
            "/.hidden.txt",
            "/a%00.txt",
            "/a\\b.txt",
            "/%zz.txt",
            "/c:/secret.txt",
        ] {
            let r = get(&site, path);
            assert_eq!(r.status, 404, "{path}");
            assert!(!r.body.contains("TOP SECRET"), "{path}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path().join("secret.txt"), dir.path().join("site/link.txt")).unwrap();
            let r = get(&site, "/link.txt");
            assert_eq!(r.status, 404, "a link out of the folder");
            assert!(!r.body.contains("TOP SECRET"));
        }
    }

    #[test]
    fn the_api_and_other_methods_are_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let site = site_in(dir.path());
        assert!(site.serve(&req("GET", "/v1/health")).is_none());
        assert!(site.serve(&req("GET", "/v1")).is_none());
        assert!(site.serve(&req("POST", "/")).is_none());
        assert!(site.serve(&req("OPTIONS", "/")).is_none());
        assert!(site.serve(&req("DELETE", "/x")).is_none());
        let head = site.serve(&req("HEAD", "/")).unwrap();
        assert_eq!(head.status, 200);
        assert!(head.body.is_empty());
    }

    #[test]
    fn big_and_binary_files_are_not_served() {
        let dir = tempfile::tempdir().unwrap();
        let site = site_in(dir.path());
        fs::write(dir.path().join("site/big.txt"), vec![b'a'; (MAX_FILE_BYTES + 1) as usize]).unwrap();
        fs::write(dir.path().join("site/bin.txt"), [0xff, 0xfe, 0x00]).unwrap();
        fs::write(dir.path().join("site/ok.txt"), "fine").unwrap();
        assert_eq!(get(&site, "/big.txt").status, 404);
        assert_eq!(get(&site, "/bin.txt").status, 404);
        assert_eq!(get(&site, "/ok.txt").body, "fine");
    }

    #[test]
    fn the_favicon_request_is_quiet() {
        let dir = tempfile::tempdir().unwrap();
        let r = get(&site_in(dir.path()), "/favicon.ico");
        assert_eq!(r.status, 204);
        assert!(r.body.is_empty());
    }

    #[test]
    fn the_app_serves_the_page_and_keeps_its_api() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::create(dir.path().join("t.zdb")).unwrap();
        let cfg = Config::with_keys(vec![ApiKey {
            name: "admin".into(),
            hash: hash_key("k"),
            permissions: Permissions::Admin,
            rate_per_sec: 0,
            burst: 0,
        }]);
        let app = App::new(cfg, db);
        let now = Instant::now();

        // before the page is switched on, `/` is an API request
        assert_eq!(app.handle(&req("GET", "/"), now).status, 401);

        app.set_site(Site::new(dir.path().join("site")));
        app.set_site(Site::new(dir.path().join("other"))); // ignored
        let home = app.handle(&req("GET", "/"), now);
        assert_eq!(home.status, 200);
        assert!(home.body.contains("ZikriyonDB"));
        let health = app.handle(&req("GET", "/v1/health"), now);
        assert_eq!(health.status, 200);
        assert!(health.body.contains("\"ok\""));
        assert_eq!(app.handle(&req("GET", "/v1/tables"), now).status, 401);
        assert_eq!(app.handle(&req("GET", "/nope"), now).status, 404);
    }
}

//! Transport to the UniFi Network integration API and the typed reads and writes built on it.

use crate::util::read_secret;
use serde_json::Value;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub body: String,
}

pub trait Transport {
    fn send(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Response, String>;
}

/// Talks HTTP through the console's own `curl`, so the program carries no TLS stack.
/// The API key goes to curl on stdin and never appears in a process listing.
pub struct CurlTransport {
    base: String,
    key: String,
    scratch: PathBuf,
}

/// Accepts only `http(s)://127.0.0.1` or `localhost`, an optional numeric port and a plain path. The
/// key is sent with certificate checks off, so the host must be exact, and the URL lands inside
/// curl's config text, so nothing that could end its quoted string may appear.
pub fn check_loopback_url(url: &str) -> Result<(), String> {
    let bad = || format!("apiUrl {url:?} must be http(s)://127.0.0.1 or localhost, an optional port and a plain path");
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).ok_or_else(bad)?;
    let (authority, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
    let (host, port) = authority.split_once(':').map_or((authority, None), |(h, p)| (h, Some(p)));
    let port_ok = port.map_or(true, |p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()));
    let path_ok = path.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~/".contains(&b));
    if (host == "127.0.0.1" || host == "localhost") && port_ok && path_ok {
        Ok(())
    } else {
        Err(bad())
    }
}

impl CurlTransport {
    pub fn new(base: &str, key_file: &std::path::Path, scratch: PathBuf) -> Result<Self, String> {
        let key = read_secret(key_file)?;
        if !key.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
            return Err(format!("{} holds characters an API key never has", key_file.display()));
        }
        check_loopback_url(base)?;
        let base = base.trim_end_matches('/').to_string();
        Ok(CurlTransport { base, key, scratch })
    }
}

impl Transport for CurlTransport {
    fn send(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Response, String> {
        let url = format!("{}{}", self.base, path);
        let mut cmd = Command::new("curl");
        cmd.args(["--silent", "--show-error", "--max-time", "30", "--request", method]);
        // The console serves a self-signed certificate; the target is always loopback.
        if self.base.starts_with("https://") {
            cmd.arg("--insecure");
        }
        let mut body_file = None;
        if let Some(b) = body {
            std::fs::create_dir_all(&self.scratch).map_err(|e| e.to_string())?;
            let f = self.scratch.join(format!("body-{}-{}", std::process::id(), crate::util::now_unix()));
            crate::util::write_private(&f, b.to_string().as_bytes()).map_err(|e| e.to_string())?;
            cmd.args(["--header", "Content-Type: application/json", "--data-binary"]);
            cmd.arg(format!("@{}", f.display()));
            body_file = Some(f);
        }
        cmd.args(["--write-out", "\n%{http_code}", "--config", "-"]);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| format!("cannot run curl: {e}"))?;
        let config =
            format!("header = \"X-API-Key: {}\"\nheader = \"Accept: application/json\"\nurl = \"{}\"\n", self.key, url);
        child.stdin.take().unwrap().write_all(config.as_bytes()).map_err(|e| e.to_string())?;
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if let Some(f) = body_file {
            let _ = std::fs::remove_file(f);
        }
        if !out.status.success() {
            return Err(format!("curl failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let (body, code) = text.rsplit_once('\n').ok_or("curl returned no status")?;
        let status = code.trim().parse().map_err(|_| format!("bad status {code:?}"))?;
        Ok(Response { status, body: body.to_string() })
    }
}

pub struct Api<'a> {
    pub t: &'a dyn Transport,
    pub site: String,
}

pub type Res<T> = Result<T, String>;

impl<'a> Api<'a> {
    pub fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Res<Value> {
        let r = self.t.send(method, path, body)?;
        if !(200..300).contains(&r.status) {
            let msg: String = r.body.chars().take(300).collect();
            return Err(format!("{method} {path} returned {}: {msg}", r.status));
        }
        if r.body.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&r.body).map_err(|e| format!("{method} {path}: bad JSON: {e}"))
    }

    pub fn status_of(&self, method: &str, path: &str) -> Res<u16> {
        Ok(self.t.send(method, path, None)?.status)
    }

    fn site_path(&self, rest: &str) -> String {
        format!("/v1/sites/{}{}", self.site, rest)
    }

    /// Follows offset paging until every item is read.
    pub fn list(&self, rest: &str) -> Res<Vec<Value>> {
        let mut out = vec![];
        loop {
            let sep = if rest.contains('?') { '&' } else { '?' };
            let page =
                self.call("GET", &format!("{}{sep}offset={}&limit=200", self.site_path(rest), out.len()), None)?;
            let data = page["data"].as_array().cloned().unwrap_or_default();
            let total = page["totalCount"].as_u64().unwrap_or(0) as usize;
            let got = data.len();
            out.extend(data);
            if got == 0 || out.len() >= total {
                return Ok(out);
            }
        }
    }

    pub fn get(&self, rest: &str) -> Res<Value> {
        self.call("GET", &self.site_path(rest), None)
    }
    pub fn get_status(&self, rest: &str) -> Res<u16> {
        self.status_of("GET", &self.site_path(rest))
    }
    pub fn post(&self, rest: &str, body: &Value) -> Res<Value> {
        self.call("POST", &self.site_path(rest), Some(body))
    }
    pub fn put(&self, rest: &str, body: &Value) -> Res<Value> {
        self.call("PUT", &self.site_path(rest), Some(body))
    }
    pub fn delete(&self, rest: &str) -> Res<Value> {
        self.call("DELETE", &self.site_path(rest), None)
    }
}

/// Resolves the site name (such as "default") to the site id the API paths use.
pub fn resolve_site(t: &dyn Transport, name: &str) -> Res<String> {
    let r = Api { t, site: String::new() }.call("GET", "/v1/sites?limit=200", None)?;
    let sites = r["data"].as_array().cloned().unwrap_or_default();
    for s in &sites {
        if s["internalReference"].as_str() == Some(name) || s["name"].as_str() == Some(name) {
            return s["id"].as_str().map(String::from).ok_or_else(|| "site without id".to_string());
        }
    }
    Err(format!("no site named {name:?} on the console"))
}

pub fn check_version(t: &dyn Transport) -> Res<String> {
    let info = Api { t, site: String::new() }.call("GET", "/v1/info", None)?;
    let v = info["applicationVersion"].as_str().ok_or("/v1/info has no applicationVersion")?.to_string();
    let mut it = v.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    let (major, minor) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
    if (major, minor) < (10, 1) {
        return Err(format!("UniFi Network {v} is older than 10.1; the zone-based firewall API is missing"));
    }
    Ok(v)
}

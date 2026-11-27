//! Website discovery: which domains this server's web servers are configured for.
//!
//! Reads the configuration files directly (nothing is executed; `nginx -T` / `apachectl -S` would
//! need write access the hardened service does not have): nginx.conf and Apache's main config with
//! their includes, the host's /etc/caddy/Caddyfile and Caddyfiles mounted into running Caddy
//! containers (caddy.rs). Sends only the domain names, which web server has them, whether TLS is
//! configured and which main domain each name is grouped under (sitegroup.rs). No paths, no other
//! configuration. Turn off with `discover_sites = false`.

use super::caddy;
use super::sitegroup::{self, redirect_kind, Block, Kind};
use crate::report::Site;
use crate::util::now;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Re-read the configs this often; send when the list changed, and at least once a day.
const CHECK_EVERY: i64 = 1800;
const SEND_EVERY: i64 = 86400;
const MAX_SITES: usize = 500;

pub struct SitesCollector {
    enabled: bool,
    checked_at: i64,
    sent_at: i64,
    last: Vec<Site>,
}

impl SitesCollector {
    pub fn new(enabled: bool) -> Self {
        SitesCollector { enabled, checked_at: 0, sent_at: 0, last: vec![] }
    }

    pub fn collect(&mut self) -> Option<Vec<Site>> {
        let ts = now();
        if !self.enabled || (self.checked_at != 0 && ts - self.checked_at < CHECK_EVERY) {
            return None;
        }
        self.checked_at = ts;
        let found = discover();
        if found == self.last && ts - self.sent_at < SEND_EVERY {
            return None;
        }
        self.sent_at = ts;
        self.last = found.clone();
        Some(found)
    }
}

/// All web servers on this host, grouped by config block, merged (one row per domain; TLS if any
/// server has it).
pub fn discover() -> Vec<Site> {
    let mut all: Vec<Block> = vec![];
    for main in ["/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf"] {
        if Path::new(main).exists() {
            let dir = Path::new(main).parent().unwrap_or(Path::new("/"));
            let text = read_with_includes(Path::new(main), dir, false, 0);
            all.extend(nginx_blocks(&text));
            break;
        }
    }
    for (main, root) in [("/etc/apache2/apache2.conf", "/etc/apache2"), ("/etc/httpd/conf/httpd.conf", "/etc/httpd")] {
        if Path::new(main).exists() {
            let text = read_with_includes(Path::new(main), Path::new(root), true, 0);
            all.extend(apache_blocks(&text));
            break;
        }
    }
    all.extend(caddy::discover());
    merge(sitegroup::group(all))
}

/// A file followed by the files its include directives name (nginx `include x;`, Apache `Include` /
/// `IncludeOptional`), each appended after the file. Relative paths resolve against `root`; a `*` in
/// the last path component is expanded. Depth-limited.
pub fn read_with_includes(file: &Path, root: &Path, apache: bool, depth: usize) -> String {
    let Ok(text) = std::fs::read_to_string(file) else { return String::new() };
    let mut out = text.clone();
    if depth >= 6 {
        return out;
    }
    for line in text.lines() {
        let l = line.split('#').next().unwrap_or("").trim();
        let mut w = l.split_whitespace();
        let (Some(k), Some(arg)) = (w.next(), w.next()) else { continue };
        let is_inc = if apache { k.eq_ignore_ascii_case("include") || k.eq_ignore_ascii_case("includeoptional") } else { k == "include" };
        if !is_inc {
            continue;
        }
        let arg = arg.trim_end_matches(';').trim_matches('"');
        let p = if arg.starts_with('/') { PathBuf::from(arg) } else { root.join(arg) };
        for f in glob(&p) {
            if f.is_file() {
                out.push('\n');
                out.push_str(&read_with_includes(&f, root, apache, depth + 1));
            } else if apache && f.is_dir() {
                // Apache: "Include dir" includes every file in it.
                for g in glob(&f.join("*")) {
                    out.push('\n');
                    out.push_str(&read_with_includes(&g, root, apache, depth + 1));
                }
            }
        }
    }
    out
}

/// Files matching a path whose last component may contain one `*` (sorted).
pub fn glob(p: &Path) -> Vec<PathBuf> {
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
    let Some((pre, suf)) = name.split_once('*') else { return if p.exists() { vec![p.to_path_buf()] } else { vec![] } };
    let parent = p.parent().unwrap_or(Path::new("/"));
    let mut files: Vec<PathBuf> = std::fs::read_dir(parent)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|f| f.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(pre) && n.ends_with(suf) && !n.starts_with('.')))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
}

pub fn merge(all: Vec<Site>) -> Vec<Site> {
    let mut by: BTreeMap<String, Site> = BTreeMap::new();
    for s in all {
        // TLS if any block has it; a wildcard only if the plain name never appears on its own.
        by.entry(s.domain.clone())
            .and_modify(|e| {
                e.tls |= s.tls;
                e.wildcard &= s.wildcard;
            })
            .or_insert(s);
    }
    by.into_values().take(MAX_SITES).collect()
}

/// A usable domain: lower-cased, no regex / placeholder / IP / localhost / bare "_". Wildcards are
/// reported without the "*." and flagged.
pub fn clean(name: &str) -> Option<(String, bool)> {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if n.is_empty() || n == "_" || n.starts_with('~') || n.contains(['{', '}', '$', '/', '"', '\'']) {
        return None;
    }
    let (n, wildcard) = match n.strip_prefix("*.").or_else(|| n.strip_prefix('.')) {
        Some(rest) => (rest.to_string(), true),
        None => (n, false),
    };
    if !n.contains('.') || n == "localhost" || n.ends_with(".localhost") || n.ends_with(".local") || n.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_') {
        return None;
    }
    Some((n, wildcard))
}

pub fn site(name: &str, server: &str, tls: bool) -> Option<Site> {
    clean(name).map(|(domain, wildcard)| Site { domain, server: server.to_string(), tls, wildcard, primary: None })
}

// Flat lists (no grouping), used by the parser tests.
#[cfg(test)]
fn flat(blocks: Vec<Block>) -> Vec<Site> {
    blocks.into_iter().flat_map(|b| b.sites).collect()
}

#[cfg(test)]
pub fn parse_nginx(conf: &str) -> Vec<Site> {
    flat(nginx_blocks(conf))
}

#[cfg(test)]
pub fn parse_apache_conf(text: &str) -> Vec<Site> {
    flat(apache_blocks(text))
}

/// Directives that make an nginx block serve something.
const NGINX_CONTENT: [&str; 8] = ["root", "alias", "proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass", "try_files"];

/// One open nginx server block while parsing.
#[derive(Default)]
struct NgBlock {
    depth: usize,
    names: Vec<String>,
    tls: bool,
    /// `return` / `rewrite … permanent` at server level: the whole block redirects or answers.
    server_redirect: Option<Kind>,
    /// `location / { return 30x URL; }`
    root_location_redirect: Option<Kind>,
    content: bool,
    /// Ports from `listen` (80 when a listen has no port).
    ports: Vec<u16>,
    /// First `proxy_pass` to this host (127.0.0.1 / localhost / [::1]): the local port it hands requests to.
    proxy_port: Option<u16>,
}

/// Port of a `listen` argument: "8080", "[::]:8080", "127.0.0.1:443", "unix:..." (none), "443" ...
fn listen_port(a: &str) -> Option<u16> {
    if a.starts_with("unix:") {
        return None;
    }
    let p = a.rsplit(':').next().unwrap_or(a);
    if p.chars().all(|c| c.is_ascii_digit()) {
        return p.parse().ok();
    }
    // A bare address without a port ("127.0.0.1", "[::]") listens on 80.
    if a.contains('.') || a.starts_with('[') { Some(80) } else { None }
}

/// Local port of `proxy_pass http://127.0.0.1:8080/...` (also localhost, [::1]); None for anything else.
fn local_proxy_port(url: &str) -> Option<u16> {
    let rest = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://"))?;
    let hostport = rest.split('/').next()?;
    let (host, port) = hostport.rsplit_once(':')?;
    if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        return None;
    }
    port.parse().ok()
}

/// Kind of an nginx `return` statement's arguments: `return 301 URL`, `return URL`, `return 404`.
fn nginx_return(args: &[String]) -> Kind {
    match args {
        [code, url, ..] if matches!(code.as_str(), "301" | "302" | "303" | "307" | "308") => redirect_kind(url),
        [url] if url.contains("://") => redirect_kind(url),
        _ => Kind::SelfRedirect,
    }
}

/// nginx config text: server blocks at the top of a file or directly in `http {}` (not `stream {}`).
pub fn nginx_blocks(conf: &str) -> Vec<Block> {
    // Tokens: words, "{", "}", ";". Comments (# … end of line) are dropped.
    let mut tokens: Vec<String> = vec![];
    for line in conf.lines() {
        let line = line.find('#').map_or(line, |i| &line[..i]);
        let mut word = String::new();
        for c in line.chars() {
            if c == '{' || c == '}' || c == ';' || c.is_whitespace() {
                if !word.is_empty() {
                    tokens.push(std::mem::take(&mut word));
                }
                if !c.is_whitespace() {
                    tokens.push(c.to_string());
                }
            } else {
                word.push(c);
            }
        }
        if !word.is_empty() {
            tokens.push(word);
        }
    }
    let mut out = vec![];
    // Open blocks: their statement words ("server", "location /", "if ($host = x)", ...).
    let mut stack: Vec<Vec<String>> = vec![];
    let mut stmt: Vec<String> = vec![];
    let mut cur: Option<NgBlock> = None;
    for t in tokens {
        match t.as_str() {
            "{" => {
                let name = stmt.first().cloned().unwrap_or_default();
                let parent = stack.last().and_then(|s| s.first()).map(String::as_str).unwrap_or("");
                if name == "server" && (parent.is_empty() || parent == "http") && cur.is_none() {
                    cur = Some(NgBlock { depth: stack.len() + 1, ..Default::default() });
                }
                stack.push(std::mem::take(&mut stmt));
            }
            "}" => {
                if cur.as_ref().is_some_and(|b| b.depth == stack.len()) {
                    let b = cur.take().unwrap();
                    let kind = match (b.server_redirect, b.root_location_redirect) {
                        (Some(k), _) => k,
                        (None, Some(k)) if !b.content => k,
                        _ => Kind::Content,
                    };
                    let sites = b.names.iter().filter_map(|n| site(n, "nginx", b.tls)).collect();
                    out.push(Block { sites, kind, ports: b.ports, proxy_port: b.proxy_port });
                }
                stack.pop();
                stmt.clear();
            }
            ";" => {
                if let Some(b) = cur.as_mut() {
                    let key = stmt.first().map(String::as_str).unwrap_or("");
                    let args = &stmt[stmt.len().min(1)..];
                    // Blocks between the server block and this statement (location, if, ...).
                    let inner = &stack[b.depth.min(stack.len())..];
                    let in_acme = inner.iter().any(|s| s.iter().any(|w| w.contains("/.well-known")));
                    if NGINX_CONTENT.contains(&key) && !in_acme {
                        b.content = true;
                    }
                    if key == "proxy_pass" && !in_acme && b.proxy_port.is_none() {
                        b.proxy_port = args.first().and_then(|u| local_proxy_port(u));
                    }
                    if key == "listen" && inner.is_empty() {
                        if let Some(p) = args.first().and_then(|a| listen_port(a)) {
                            b.ports.push(p);
                        }
                    }
                    if inner.is_empty() {
                        match key {
                            "server_name" => b.names.extend(args.iter().cloned()),
                            "listen" if args.iter().any(|x| x == "ssl" || x == "quic" || x == "443" || x.ends_with(":443")) => b.tls = true,
                            "return" if b.server_redirect.is_none() => b.server_redirect = Some(nginx_return(args)),
                            // rewrite <regex> <URL> permanent|redirect
                            "rewrite" if b.server_redirect.is_none() && args.len() >= 3 && matches!(args[2].as_str(), "permanent" | "redirect") => {
                                b.server_redirect = Some(redirect_kind(&args[1]));
                            }
                            _ => {}
                        }
                    } else if key == "return" && inner.len() == 1 && inner[0].len() == 2 && inner[0][0] == "location" && inner[0][1] == "/" {
                        b.root_location_redirect = Some(nginx_return(args));
                    }
                }
                stmt.clear();
            }
            _ => stmt.push(t),
        }
    }
    out
}

/// Regexes that match every path, for RedirectMatch / RewriteRule.
fn matches_all(re: &str) -> bool {
    matches!(re, "^" | "^/" | "(.*)" | "^(.*)$" | "^(.*)" | "^/(.*)$" | "^/(.*)" | "^/?(.*)$" | ".*" | "^.*$" | "^/.*$")
}

/// Apache config text (main file + includes): `ServerName` / `ServerAlias` inside `<VirtualHost …>`;
/// TLS when the vhost listens on :443 or has `SSLEngine on`. A vhost redirects as a whole with
/// `Redirect [code] / URL`, `RedirectMatch [code] ^/(.*)$ URL` or an unconditional `RewriteRule ^ URL [R]`.
pub fn apache_blocks(text: &str) -> Vec<Block> {
    let mut blocks = vec![];
    // Open vhost: (names, tls, redirect, had RewriteCond, ProxyPass)
    let mut cur: Option<(Vec<String>, bool, Option<Kind>, bool, bool)> = None;
    for line in text.lines() {
        let l = line.split('#').next().unwrap_or("").trim();
        let low = l.to_ascii_lowercase();
        if low.starts_with("<virtualhost") {
            let tls = low.trim_end_matches('>').split_whitespace().skip(1).any(|a| a.ends_with(":443"));
            cur = Some((vec![], tls, None, false, false));
        } else if low.starts_with("</virtualhost") {
            if let Some((names, tls, redirect, _, proxy)) = cur.take() {
                let kind = redirect.filter(|_| !proxy).unwrap_or_default();
                blocks.push(Block { sites: names.iter().filter_map(|n| site(n, "apache", tls)).collect(), kind, ..Default::default() });
            }
        } else if let Some((names, tls, redirect, cond, proxy)) = cur.as_mut() {
            let w: Vec<&str> = l.split_whitespace().collect();
            let args: Vec<&str> = w.iter().skip(1).copied().filter(|a| !a.chars().all(|c| c.is_ascii_digit()) && !matches!(a.to_ascii_lowercase().as_str(), "permanent" | "temp" | "seeother")).collect();
            match w.first().map(|k| k.to_ascii_lowercase()).as_deref() {
                Some("servername") => names.extend(w.get(1).map(|n| n.split(':').next().unwrap_or(n).to_string())),
                Some("serveralias") => names.extend(w[1..].iter().map(|s| s.to_string())),
                Some("sslengine") if low.ends_with(" on") => *tls = true,
                Some("proxypass") => *proxy = true,
                Some("rewritecond") => *cond = true,
                Some("redirect") | Some("redirectpermanent") if redirect.is_none() && args.len() >= 2 && args[0] == "/" => {
                    *redirect = Some(redirect_kind(args[1]));
                }
                Some("redirectmatch") if redirect.is_none() && args.len() >= 2 && matches_all(args[0].trim_matches('"')) => {
                    *redirect = Some(redirect_kind(args[1]));
                }
                Some("rewriterule") if redirect.is_none() && !*cond && w.len() >= 4 && matches_all(w[1]) && w[3].to_ascii_uppercase().contains('R') && w[2].contains("://") => {
                    *redirect = Some(redirect_kind(w[2]));
                }
                _ => {}
            }
        }
    }
    blocks
}

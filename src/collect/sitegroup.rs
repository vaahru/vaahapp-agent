//! Grouping discovered website names by config block (0.8.0+), so the dashboard can show aliases
//! (www, www1, ...) under their main domain instead of as separate websites.
//!
//! - All names of one content block (nginx `server {}`, Apache `<VirtualHost>`, Caddy site block) are
//!   one group; blocks sharing a name join.
//! - A block that redirects as a whole to a literal domain on this server joins that domain's group.
//! - Blocks that only redirect to the same host (http → https) or answer with a bare status unite
//!   nothing: their names belong to whatever content block also has them.
//! - The main (`primary`) name is chosen among the group's content names: fewest labels, then
//!   shortest, then alphabetical.

use super::sites::clean;
use crate::report::Site;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Default)]
pub enum Kind {
    /// Serves something (root, proxy, ...), or unknown.
    #[default]
    Content,
    /// Unconditional redirect of the whole block to this host.
    Redirect(String),
    /// Unconditional redirect to the same host ($host, {host}, %{HTTP_HOST}) or a bare `return 404`.
    SelfRedirect,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Block {
    pub sites: Vec<Site>,
    pub kind: Kind,
    /// Ports the block listens on (nginx only).
    pub ports: Vec<u16>,
    /// Local port the block proxies to (nginx `proxy_pass http://127.0.0.1:N`), if any.
    pub proxy_port: Option<u16>,
}

/// A redirect target URL → Kind: a literal host is Redirect, a variable / relative target is SelfRedirect.
pub fn redirect_kind(url: &str) -> Kind {
    let u = url.trim_matches(|c| c == '"' || c == '\'');
    let host: Option<String> = u.strip_prefix("https://").or_else(|| u.strip_prefix("http://")).map(|rest| {
        rest.chars().take_while(|c| !matches!(c, '/' | ':' | '$' | '{' | '%' | '?' | '\\')).collect()
    });
    match host.as_deref().and_then(clean) {
        Some((h, false)) => Kind::Redirect(h),
        _ => Kind::SelfRedirect,
    }
}

struct Uf(Vec<usize>);

impl Uf {
    fn find(&mut self, i: usize) -> usize {
        let mut r = i;
        while self.0[r] != r {
            r = self.0[r];
        }
        let mut j = i;
        while self.0[j] != r {
            let n = self.0[j];
            self.0[j] = r;
            j = n;
        }
        r
    }
    fn union(&mut self, a: usize, b: usize) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            self.0[rb] = ra;
        }
    }
}

fn rank(d: &str) -> (usize, usize, String) {
    (d.split('.').count(), d.len(), d.to_string())
}

/// Every site of every block with `primary` set (not merged: one name may still appear twice).
pub fn group(blocks: Vec<Block>) -> Vec<Site> {
    let mut idx: HashMap<String, usize> = HashMap::new();
    let mut names: Vec<String> = vec![];
    for b in &blocks {
        for s in &b.sites {
            if !idx.contains_key(&s.domain) {
                idx.insert(s.domain.clone(), names.len());
                names.push(s.domain.clone());
            }
        }
    }
    let mut uf = Uf((0..names.len()).collect());
    let unite = |uf: &mut Uf, list: &[usize]| {
        for w in list.windows(2) {
            uf.union(w[0], w[1]);
        }
    };
    let ids = |b: &Block| b.sites.iter().map(|s| idx[&s.domain]).collect::<Vec<_>>();
    // Two-tier setups (CloudPanel: a :443 front block proxies to 127.0.0.1:8080, where backend blocks pick the
    // site by Host): a front name that no block on that port lists is served by the port's default block,
    // i.e. by another site. It is not an alias of the front block's other names.
    let mut on_port: HashMap<u16, HashSet<usize>> = HashMap::new();
    for b in &blocks {
        for p in &b.ports {
            on_port.entry(*p).or_default().extend(ids(b));
        }
    }
    let mut content: HashSet<usize> = HashSet::new();
    let mut grouped: HashSet<usize> = HashSet::new();
    for b in blocks.iter().filter(|b| b.kind == Kind::Content) {
        let l = ids(b);
        content.extend(&l);
        grouped.extend(&l);
        let backend = b.proxy_port.and_then(|p| on_port.get(&p)).filter(|_| !b.ports.contains(&b.proxy_port.unwrap_or(0)));
        let joined: Vec<usize> = l.into_iter().filter(|i| backend.map_or(true, |s| s.contains(i))).collect();
        unite(&mut uf, &joined);
    }
    for b in &blocks {
        if let Kind::Redirect(t) = &b.kind {
            let mut l = ids(b);
            grouped.extend(&l);
            // Off-server targets (not configured here): the block's names stay a group of their own.
            if let Some(&ti) = idx.get(t) {
                l.push(ti);
            }
            unite(&mut uf, &l);
        }
    }
    for b in blocks.iter().filter(|b| b.kind == Kind::SelfRedirect) {
        let l: Vec<usize> = ids(b).into_iter().filter(|i| !grouped.contains(i)).collect();
        unite(&mut uf, &l);
        grouped.extend(&l);
    }
    // Main name per group: among its content names when it has any.
    let mut best: HashMap<usize, usize> = HashMap::new();
    for i in 0..names.len() {
        let r = uf.find(i);
        let better = match best.get(&r) {
            None => true,
            Some(&cur) => {
                let (ci, cc) = (content.contains(&i), content.contains(&cur));
                (ci && !cc) || (ci == cc && rank(&names[i]) < rank(&names[cur]))
            }
        };
        if better {
            best.insert(r, i);
        }
    }
    let mut out = vec![];
    for b in blocks {
        for mut s in b.sites {
            let r = uf.find(idx[&s.domain]);
            s.primary = Some(names[best[&r]].clone());
            out.push(s);
        }
    }
    out
}

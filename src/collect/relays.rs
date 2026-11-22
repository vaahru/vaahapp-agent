//! Relay pool health from the relaypool kit: `/var/lib/vaah-relaypool/<profile>/health.json`, written by
//! the kit's health timer every 5 min. Read only, nothing executed. The file holds display names, host:port
//! and pass marks, never keys or links. Sent only when a pool has a newer check than last sent (all pools
//! then), so the server sees each check once; absent hosts send nothing.

use crate::report::RelayPool;
use crate::util::now;
use std::path::Path;

const DIR: &str = "/var/lib/vaah-relaypool";
const CHECK_EVERY: i64 = 60;
const MAX_POOLS: usize = 10;
const MAX_RELAYS: usize = 100;
const MAX_TEXT: usize = 120;

pub struct RelaysCollector {
    checked_at: i64,
    last_ts: Vec<(String, i64)>,
}

impl RelaysCollector {
    pub fn new() -> Self {
        RelaysCollector { checked_at: 0, last_ts: vec![] }
    }

    pub fn collect(&mut self) -> Option<Vec<RelayPool>> {
        let ts = now();
        if self.checked_at != 0 && ts - self.checked_at < CHECK_EVERY {
            return None;
        }
        self.checked_at = ts;
        let pools = read_dir(Path::new(DIR));
        let stamps: Vec<(String, i64)> = pools.iter().map(|p| (p.profile.clone(), p.ts)).collect();
        if pools.is_empty() || stamps == self.last_ts {
            return None;
        }
        self.last_ts = stamps;
        Some(pools)
    }
}

/// Every `<dir>/<profile>/health.json` that parses, sorted by profile.
pub fn read_dir(dir: &Path) -> Vec<RelayPool> {
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    let mut out: Vec<RelayPool> = rd
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| std::fs::read_to_string(e.path().join("health.json")).ok())
        .filter_map(|t| parse(&t))
        .collect();
    out.sort_by(|a, b| a.profile.cmp(&b.profile));
    out.truncate(MAX_POOLS);
    out
}

/// One health.json; `None` when it doesn't parse or has no profile.
pub fn parse(text: &str) -> Option<RelayPool> {
    let mut p: RelayPool = serde_json::from_str(text).ok()?;
    if p.profile.is_empty() {
        return None;
    }
    p.profile = cut(&p.profile);
    p.engine = cut(&p.engine);
    p.relays.truncate(MAX_RELAYS);
    for r in p.relays.iter_mut() {
        r.name = cut(&r.name);
        r.addr = cut(&r.addr);
    }
    Some(p)
}

fn cut(s: &str) -> String {
    s.chars().take(MAX_TEXT).collect()
}

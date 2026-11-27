//! Remote actions (0.6.0+, PROTOCOL.md "Remote actions"). The server may return signed actions in the
//! ingest response. The agent runs only the fixed kinds compiled in below, and only when:
//! `remote_actions` is on in agent.toml, the ed25519 signature verifies with the actions key from the
//! signed endpoint list, the action names this server (token hash prefix), it is within its time window
//! and its id was never seen. Everything else becomes a `rejected` result. Nothing here builds a shell
//! string: commands are fixed argument vectors (run.rs).

pub mod run;

use crate::endpoints::verify_signed;
use crate::report::ActionResult;
use crate::util::log;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const STATE: &str = "/var/lib/vaahapp/actions.json";
/// Seen ids kept for replay protection.
const SEEN_MAX: usize = 500;
/// Undelivered results kept at most (oldest dropped first) and sent per report.
const RESULTS_MAX: usize = 200;
const PER_REPORT: usize = 20;
/// Actions taken from one response.
pub const PER_RESPONSE: usize = 10;
/// Allowed clock difference around `issued` / `expires`.
const SKEW: i64 = 300;
/// A reboot further ahead than this is refused.
const REBOOT_MAX_AHEAD: i64 = 31 * 86400;

/// One signed action as it arrives in the response: `{"payload": b64(json), "sig": b64}`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Signed {
    pub payload: String,
    pub sig: String,
}

#[derive(Deserialize)]
struct Payload {
    v: u32,
    id: u64,
    server: String,
    kind: String,
    #[serde(default)]
    args: serde_json::Value,
    issued: i64,
    expires: i64,
}

/// A checked action, ready to run.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// Reboot in `delay` seconds (>= 60).
    Reboot { delay: i64 },
    RebootCancel,
    Restart { unit: String },
    Updates,
    Refresh,
    /// Benchmark (0.8.0+): `tests` from disk / cpu / net, run by `--bench` in a transient unit.
    Bench { tests: Vec<String> },
}

/// An `updates` run in progress (transient unit), polled on later cycles.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Running {
    pub id: u64,
    pub unit: String,
    pub started: i64,
}

/// Persisted in /var/lib/vaahapp/actions.json.
#[derive(Serialize, Deserialize, Debug, Default, Clone)]
struct State {
    #[serde(default)]
    seen: Vec<u64>,
    #[serde(default)]
    results: Vec<ActionResult>,
    #[serde(default)]
    running: Vec<Running>,
}

/// What the collector must refresh for the next report.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct Force {
    pub packages: bool,
    pub all: bool,
}

pub struct Actions {
    enabled: bool,
    key: Option<String>,
    server: String,
    path: String,
    st: State,
    /// agent.toml path, passed on to `--bench` runs.
    pub config: String,
}

/// Hex of the first 16 bytes of sha256(token): how an action names the server it is meant for.
pub fn server_id(token: &str) -> String {
    Sha256::digest(token.trim().as_bytes())[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// `^[A-Za-z0-9@._:-]+\.service$`
pub fn valid_unit(u: &str) -> bool {
    u.len() <= 256
        && u.strip_suffix(".service").map(|s| !s.is_empty()).unwrap_or(false)
        && u.chars().all(|c| c.is_ascii_alphanumeric() || "@._:-".contains(c))
}

/// Best-effort id from a payload that has not been verified (only used to label a rejection).
fn unverified_id(s: &Signed) -> Option<u64> {
    let raw = base64::engine::general_purpose::STANDARD.decode(&s.payload).ok()?;
    serde_json::from_slice::<serde_json::Value>(&raw).ok()?.get("id")?.as_u64()
}

fn obj_or_null(a: &serde_json::Value) -> bool {
    a.is_object() || a.is_null()
}

impl Actions {
    pub fn new(enabled: bool, token: &str, path: &str) -> Self {
        let st = match std::fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str(&raw).unwrap_or_else(|e| {
                log(&format!("{path} unreadable, starting empty: {e}"));
                State::default()
            }),
            Err(_) => State::default(),
        };
        Actions { enabled, key: None, server: server_id(token), path: path.to_string(), st, config: crate::config::DEFAULT_PATH.to_string() }
    }

    /// The verified actions key from the endpoint list (None = no list, or a list without one).
    pub fn set_key(&mut self, key: Option<String>) {
        if key.is_some() != self.key.is_some() {
            log(if key.is_some() { "remote actions: verified actions key loaded" } else { "remote actions: no verified actions key" });
        }
        self.key = key;
    }

    /// Value of `remote_actions` in reports: on in agent.toml and a verified key held.
    pub fn active(&self) -> bool {
        self.enabled && self.key.is_some()
    }

    /// Undelivered results for the next report, oldest first, at most 20.
    pub fn pending_results(&self) -> Option<Vec<ActionResult>> {
        if self.st.results.is_empty() {
            return None;
        }
        Some(self.st.results.iter().take(PER_REPORT).cloned().collect())
    }

    /// Drops results that a report carrying them delivered (HTTP 200). Matched by id and state, so a
    /// later `done` for the same id is kept when only the earlier `running` was delivered.
    pub fn ack(&mut self, delivered: &[ActionResult]) {
        let before = self.st.results.len();
        self.st.results.retain(|r| !delivered.iter().any(|d| d.id == r.id && d.state == r.state));
        if self.st.results.len() != before {
            self.save();
        }
    }

    pub fn push_result(&mut self, id: u64, state: &str, msg: &str, ts: i64) {
        let mut msg: String = msg.trim().chars().take(300).collect();
        if msg.is_empty() {
            msg = state.to_string();
        }
        log(&format!("action {id}: {state}: {msg}"));
        self.st.results.retain(|r| !(r.id == id && r.state == state));
        self.st.results.push(ActionResult { id, state: state.into(), msg, ts });
        if self.st.results.len() > RESULTS_MAX {
            let cut = self.st.results.len() - RESULTS_MAX;
            self.st.results.drain(..cut);
        }
    }

    /// Runs every check from PROTOCOL.md in order. `Err((id, reason))` = reject (id None when the
    /// payload is too broken to name one). A fresh, authentic id is recorded as seen even if the kind
    /// or args are then refused, so it can never be retried.
    pub fn check(&mut self, s: &Signed, now: i64, known_units: &[String]) -> Result<(u64, Action), (Option<u64>, String)> {
        let uid = unverified_id(s);
        if !self.enabled {
            return Err((uid, "remote actions are disabled in agent.toml".into()));
        }
        let Some(key) = self.key.clone() else {
            return Err((uid, "no verified actions key".into()));
        };
        let raw = serde_json::to_string(s).map_err(|e| (uid, format!("bad action: {e}")))?;
        let payload = verify_signed(&raw, &key).map_err(|e| (uid, format!("bad signature: {e}")))?;
        let p: Payload = serde_json::from_slice(&payload).map_err(|e| (uid, format!("bad payload: {e}")))?;
        let id = Some(p.id);
        if p.v != 1 {
            return Err((id, format!("unsupported version {}", p.v)));
        }
        if !p.server.eq_ignore_ascii_case(&self.server) {
            return Err((id, "wrong server".into()));
        }
        if now < p.issued - SKEW || now > p.expires + SKEW {
            return Err((id, "expired or not yet valid".into()));
        }
        if self.st.seen.contains(&p.id) {
            return Err((id, "already seen (replay)".into()));
        }
        self.st.seen.push(p.id);
        if self.st.seen.len() > SEEN_MAX {
            let cut = self.st.seen.len() - SEEN_MAX;
            self.st.seen.drain(..cut);
        }
        let a = &p.args;
        let action = match p.kind.as_str() {
            "reboot" => {
                let at = a.get("at").and_then(|v| v.as_i64()).filter(|v| *v >= 0).ok_or((id, "bad args: at".to_string()))?;
                if at > 0 && at - now > REBOOT_MAX_AHEAD {
                    return Err((id, "bad args: at is more than 31 days ahead".into()));
                }
                Action::Reboot { delay: if at == 0 { 60 } else { (at - now).max(60) } }
            }
            "reboot_cancel" | "updates" | "refresh" if !obj_or_null(a) => return Err((id, "bad args".into())),
            "reboot_cancel" => Action::RebootCancel,
            "updates" => Action::Updates,
            "refresh" => Action::Refresh,
            "restart" => {
                let unit = a.get("unit").and_then(|v| v.as_str()).ok_or((id, "bad args: unit".to_string()))?;
                if !valid_unit(unit) {
                    return Err((id, "bad unit name".into()));
                }
                if unit.starts_with("vaahapp-agent") {
                    return Err((id, "the agent does not restart itself".into()));
                }
                if !known_units.iter().any(|u| u == unit) {
                    return Err((id, "unit not allowed (not in the reported services or failed units)".into()));
                }
                Action::Restart { unit: unit.to_string() }
            }
            "bench" => {
                let list: Vec<String> = a
                    .get("tests")
                    .and_then(|v| v.as_array())
                    .ok_or((id, "bad args: tests".to_string()))?
                    .iter()
                    .map(|t| t.as_str().unwrap_or("?").to_string())
                    .collect();
                let tests = crate::bench::parse_tests(&list).map_err(|e| (id, format!("bad args: {e}")))?;
                Action::Bench { tests }
            }
            k => return Err((id, format!("unknown kind {k:?}"))),
        };
        Ok((p.id, action))
    }

    /// Checks and runs the actions from one response; results go into the next report.
    pub fn handle(&mut self, list: Vec<Signed>, now: i64, known_units: &[String]) -> Force {
        let mut force = Force::default();
        if list.len() > PER_RESPONSE {
            log(&format!("response carried {} actions, only the first {PER_RESPONSE} are handled", list.len()));
        }
        for s in list.into_iter().take(PER_RESPONSE) {
            match self.check(&s, now, known_units) {
                Err((Some(id), why)) => self.push_result(id, "rejected", &why, now),
                Err((None, why)) => log(&format!("action without a readable id ignored: {why}")),
                Ok((id, action)) => {
                    // Persist "seen" before running anything, so a crash mid-action cannot replay it.
                    self.save();
                    let f = run::execute(self, id, action, now);
                    force.packages |= f.packages;
                    force.all |= f.all;
                }
            }
            self.save();
        }
        force
    }

    /// Follows running `updates` units; a finished one yields done / failed and a package re-collect.
    pub fn poll(&mut self, now: i64) -> Force {
        if self.st.running.is_empty() {
            return Force::default();
        }
        let force = run::poll(self, now);
        self.save();
        force
    }

    fn save(&self) {
        let Ok(data) = serde_json::to_string(&self.st) else { return };
        if let Some(dir) = std::path::Path::new(&self.path).parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let tmp = format!("{}.tmp", self.path);
        match std::fs::write(&tmp, data).and_then(|_| std::fs::rename(&tmp, &self.path)) {
            Ok(()) => {}
            Err(e) => log(&format!("cannot write {}: {e}", self.path)),
        }
    }
}

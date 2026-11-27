//! Benchmark (0.8.0+, PROTOCOL.md "Benchmark"). Runs a pinned copy of YABS (Yet Another Bench Script by
//! Mason Rowe, WTFPL, https://github.com/masonr/yet-another-bench-script) that is compiled into this
//! binary, so no script is ever downloaded. fio and iperf3 come from `<endpoint>/dl/bench/` and must
//! match the sha256 values below; YABS finds them first on PATH and never fetches its own copies.
//! Geekbench is downloaded by YABS from cdn.geekbench.com (it cannot be redistributed) and uploads its
//! result to browser.geekbench.com, which is how Geekbench works.
//!
//! A run is a separate process (`--bench`), started in a transient systemd unit by the `bench` action
//! or by install.sh, because the agent's own unit caps CPU at 10 % and memory at 128 MB. It writes
//! `<id>.running.json` at start and `<id>.json` when finished; the service picks those files up
//! (`pending`) and sends them in the `bench` report field until a report carrying them gets a 200.

pub mod parse;

use crate::util::{log, now, which};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

pub const DIR: &str = "/var/lib/vaahapp/bench";
const YABS: &str = include_str!("yabs.sh");
pub const YABS_VERSION: &str = "v2026-10-31";
/// (tool, arch as std::env::consts::ARCH, YABS name suffix, sha256) - fio 3.43, iperf3 3.22.1 releases.
const BINS: &[(&str, &str, &str, &str)] = &[
    ("fio", "x86_64", "x64", "cb7c6570da16df37328d9acdd613d5ff48317cf6b5122bfafe97b4d85038d5a9"),
    ("fio", "aarch64", "aarch64", "3054eb476d0b70e8e0b3ee0109d1d2ad057b5443411510d825775a4b79d518e4"),
    ("iperf3", "x86_64", "x64", "5ccd40e2275dd1d9e4645caa7d803b23f1bf677ac4a1a95125c9003557f0429a"),
    ("iperf3", "aarch64", "aarch64", "8fc3b8840367a2816d0d0a7f812fbe6a8b6f33f5b8a3d392e1176194f42ea52f"),
];
/// YABS is killed after 45 min; a run without a result after 1 h is reported failed.
const RUN_LIMIT: &str = "2700";
pub const STALE_SECS: i64 = 3600;
const MAX_JSON: u64 = 256 << 10;
const MAX_BIN: u64 = 16 << 20;
pub const TESTS: [&str; 3] = ["disk", "cpu", "net"];

/// One run as sent in `report.bench`. state: running | done | failed. `yabs` = YABS's JSON output.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Bench {
    pub id: String,
    pub state: String,
    pub started: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished: Option<i64>,
    pub tests: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yabs: Option<serde_json::Value>,
    /// Local only (running file): the bench process, to notice one that died. Never sent.
    #[serde(default, skip_serializing)]
    pub pid: Option<u32>,
}

/// `^[A-Za-z0-9-]{1,40}$`: the id becomes part of file and unit names.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 40 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Known test names, deduplicated, in canonical order. Empty or unknown → error.
pub fn parse_tests<S: AsRef<str>>(list: &[S]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for t in list {
        let t = t.as_ref().trim();
        if !TESTS.contains(&t) {
            return Err(format!("unknown test {t:?}"));
        }
    }
    for k in TESTS {
        if list.iter().any(|t| t.as_ref().trim() == k) {
            out.push(k.to_string());
        }
    }
    if out.is_empty() {
        return Err("no tests".into());
    }
    Ok(out)
}

/// YABS flags for the chosen tests: -f no fio, -g no Geekbench, -i -n no iperf and no IP lookup.
pub fn yabs_flags(tests: &[String], json_out: &str) -> Vec<String> {
    let has = |t: &str| tests.iter().any(|x| x == t);
    let mut f = Vec::new();
    if !has("disk") {
        f.push("-f".to_string());
    }
    if !has("cpu") {
        f.push("-g".to_string());
    }
    if !has("net") {
        f.extend(["-i".to_string(), "-n".to_string()]);
    }
    f.extend(["-w".to_string(), json_out.to_string()]);
    f
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

fn path(id: &str, running: bool) -> String {
    format!("{DIR}/{id}{}.json", if running { ".running" } else { "" })
}

fn write_json(p: &str, b: &Bench) {
    if let Some(parent) = Path::new(p).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // Running files keep the pid; serialize through a Value so `pid` survives skip_serializing.
    let mut v = serde_json::to_value(b).unwrap_or_default();
    if let (Some(pid), Some(o)) = (b.pid, v.as_object_mut()) {
        o.insert("pid".into(), pid.into());
    }
    let tmp = format!("{p}.tmp");
    if let Err(e) = std::fs::write(&tmp, v.to_string()).and_then(|_| std::fs::rename(&tmp, p)) {
        log(&format!("cannot write {p}: {e}"));
    }
}

fn read_bench(p: &Path) -> Option<Bench> {
    serde_json::from_str(&std::fs::read_to_string(p).ok()?).ok()
}

fn alive(pid: Option<u32>) -> bool {
    pid.map(|p| Path::new(&format!("/proc/{p}")).exists()).unwrap_or(false)
}

/// A run in progress whose process still exists (one at a time per server).
pub fn running_now() -> Option<Bench> {
    let rd = std::fs::read_dir(DIR).ok()?;
    rd.flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".running.json"))
        .filter_map(|e| read_bench(&e.path()))
        .find(|b| alive(b.pid) && now() - b.started < STALE_SECS)
}

/// What the next report carries: the oldest finished run, else the run in progress. A running file
/// whose process is gone (or older than 1 h) becomes a failed result.
pub fn pending(dir: &str, t: i64) -> Option<Bench> {
    let mut done: Vec<Bench> = Vec::new();
    let mut running: Option<Bench> = None;
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.ends_with(".json") || name.ends_with(".tmp") {
            continue;
        }
        let Some(mut b) = read_bench(&e.path()) else { continue };
        if !name.ends_with(".running.json") {
            done.push(b);
            continue;
        }
        if !alive(b.pid) || t - b.started > STALE_SECS {
            b.state = "failed".into();
            b.finished = Some(t);
            b.msg = Some(if alive(b.pid) { "no result within 1 h" } else { "benchmark process ended without a result" }.into());
            b.pid = None;
            write_json(&format!("{dir}/{}.json", b.id), &b);
            let _ = std::fs::remove_file(e.path());
            done.push(b);
        } else {
            running = Some(b);
        }
    }
    done.sort_by_key(|b| b.started);
    done.into_iter().next().or(running).map(|mut b| {
        b.pid = None;
        b
    })
}

/// A delivered finished run is removed; a delivered `running` entry stays until it finishes.
pub fn ack(dir: &str, b: &Bench) {
    if b.state != "running" && valid_id(&b.id) {
        let _ = std::fs::remove_file(format!("{dir}/{}.json", b.id));
    }
}

/// Our verified copy of fio / iperf3 in DIR/bin (downloaded if missing or changed), else the
/// system's own binary. Never lets YABS download one.
fn ensure_bin(tool: &str, agent: &ureq::Agent, endpoints: &[String]) -> Result<(), String> {
    let arch = std::env::consts::ARCH;
    let Some((_, _, suffix, want)) = BINS.iter().find(|b| b.0 == tool && b.1 == arch) else {
        return which(tool).map(|_| ()).ok_or(format!("no {tool} build for {arch} and none installed"));
    };
    let dest = format!("{DIR}/bin/{tool}");
    if std::fs::read(&dest).map(|d| sha256_hex(&d) == *want).unwrap_or(false) {
        return Ok(());
    }
    let mut errs: Vec<String> = vec![];
    for base in endpoints {
        let mut data = Vec::new();
        let got = agent
            .get(&format!("{base}/dl/bench/{tool}_{suffix}"))
            .timeout(Duration::from_secs(120))
            .call()
            .map_err(|e| e.to_string())
            .and_then(|r| r.into_reader().take(MAX_BIN).read_to_end(&mut data).map_err(|e| e.to_string()));
        match got {
            Ok(_) if sha256_hex(&data) == *want => {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::create_dir_all(format!("{DIR}/bin"));
                std::fs::write(&dest, &data).map_err(|e| format!("write {dest}: {e}"))?;
                return std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string());
            }
            Ok(_) => errs.push(format!("{base}: checksum mismatch")),
            Err(e) => errs.push(e.to_string()),
        }
    }
    let _ = std::fs::remove_file(&dest);
    // A system fio/iperf3 on PATH is used by YABS as is.
    let why = if errs.is_empty() { "no endpoints".to_string() } else { errs.join("; ") };
    which(tool).map(|_| ()).ok_or(format!("cannot get {tool}: {why}"))
}

/// Runs YABS in the foreground and leaves the finished result in DIR for the service to send.
pub fn run(id: &str, tests: &[String], agent: &ureq::Agent, endpoints: &[String]) -> Bench {
    let mut b = Bench {
        id: id.into(),
        state: "running".into(),
        started: now(),
        finished: None,
        tests: tests.to_vec(),
        msg: None,
        yabs: None,
        pid: Some(std::process::id()),
    };
    write_json(&path(id, true), &b);
    let outcome = run_yabs(tests, agent, endpoints);
    b.pid = None;
    b.finished = Some(now());
    match outcome {
        Ok(v) => {
            b.state = "done".into();
            b.yabs = Some(v);
        }
        Err(e) => {
            b.state = "failed".into();
            b.msg = Some(e.chars().take(300).collect());
        }
    }
    write_json(&path(id, false), &b);
    let _ = std::fs::remove_file(path(id, true));
    b
}

fn run_yabs(tests: &[String], agent: &ureq::Agent, endpoints: &[String]) -> Result<serde_json::Value, String> {
    let has = |t: &str| tests.iter().any(|x| x == t);
    if has("disk") {
        ensure_bin("fio", agent, endpoints)?;
    }
    if has("net") {
        ensure_bin("iperf3", agent, endpoints)?;
    }
    let bash = which("bash").ok_or("bash not found")?;
    let to = which("timeout").ok_or("timeout not found")?;
    let work = format!("{DIR}/work");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| format!("mkdir {work}: {e}"))?;
    std::fs::write(format!("{work}/yabs.sh"), YABS).map_err(|e| format!("write yabs.sh: {e}"))?;
    let out = format!("{work}/result.json");
    let logf = std::fs::File::create(format!("{DIR}/last.log")).map_err(|e| format!("log: {e}"))?;
    let mut args = vec![RUN_LIMIT.to_string(), bash, "yabs.sh".into()];
    args.extend(yabs_flags(tests, &out));
    log(&format!("benchmark: YABS {YABS_VERSION} {}", args[3..].join(" ")));
    let status = Command::new(&to)
        .args(&args)
        .current_dir(&work)
        .env("PATH", format!("{DIR}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"))
        .env("HOME", &work)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(logf.try_clone().map_err(|e| e.to_string())?)
        .stderr(logf)
        .status()
        .map_err(|e| format!("start YABS: {e}"))?;
    let mut raw = String::new();
    let read = std::fs::File::open(&out).and_then(|f| f.take(MAX_JSON).read_to_string(&mut raw));
    let _ = std::fs::remove_dir_all(&work);
    if status.code() == Some(124) {
        return Err("YABS did not finish within 45 min".into());
    }
    if read.is_err() || raw.trim().is_empty() {
        return Err(format!("YABS exit {}: no result ({})", status.code().unwrap_or(-1), parse::log_tail(&format!("{DIR}/last.log"))));
    }
    serde_json::from_str(&raw).map_err(|e| format!("YABS result is not valid JSON: {e}"))
}

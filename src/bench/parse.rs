//! Reading YABS output: a short summary for `--bench` and the last log line for failure messages.
//! The server extracts its own summary from the full JSON (server/internal/ingest/bench.go).

use serde_json::Value;

/// Geekbench (latest version run), fio 4k mixed read+write, as printed after `--bench`.
#[derive(Debug, Default, PartialEq)]
pub struct Summary {
    pub gb_version: Option<i64>,
    pub gb_single: Option<i64>,
    pub gb_multi: Option<i64>,
    pub gb_url: Option<String>,
    pub disk_4k_iops: Option<i64>,
    /// MB/s (YABS reports KBps).
    pub disk_4k_mbps: Option<f64>,
    pub net_results: usize,
}

pub fn summary(v: &Value) -> Summary {
    let mut s = Summary::default();
    if let Some(gb) = v.get("geekbench").and_then(Value::as_array) {
        if let Some(g) = gb.iter().max_by_key(|g| g.get("version").and_then(Value::as_i64).unwrap_or(0)) {
            s.gb_version = g.get("version").and_then(Value::as_i64);
            s.gb_single = g.get("single").and_then(Value::as_i64);
            s.gb_multi = g.get("multi").and_then(Value::as_i64);
            s.gb_url = g.get("url").and_then(Value::as_str).map(String::from);
        }
    }
    if let Some(f) = v.get("fio").and_then(Value::as_array).and_then(|a| a.iter().find(|f| f.get("bs").and_then(Value::as_str) == Some("4k"))) {
        s.disk_4k_iops = f.get("iops_rw").and_then(Value::as_i64);
        s.disk_4k_mbps = f.get("speed_rw").and_then(Value::as_f64).map(|k| (k / 1000.0 * 10.0).round() / 10.0);
    }
    s.net_results = v.get("iperf").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
    s
}

/// Removes ANSI colour codes (YABS prints some).
pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\x1b' {
            if it.peek() == Some(&'[') {
                it.next();
                for d in it.by_ref() {
                    if d.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Last non-empty, non-decoration line of a log, for a failure message.
pub fn last_line(text: &str) -> String {
    strip_ansi(text)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.chars().all(|c| "#-= ".contains(c)))
        .last()
        .unwrap_or("no output")
        .chars()
        .take(200)
        .collect()
}

pub fn log_tail(path: &str) -> String {
    last_line(&std::fs::read_to_string(path).unwrap_or_default())
}

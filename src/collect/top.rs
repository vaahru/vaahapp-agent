//! Top CPU consumers between two reports, so a CPU spike can be traced to a service.
//! - systemd services, always: cgroup v2 `<root>/system.slice/*.service/cpu.stat` (`usage_usec`) and
//!   `memory.current`, or cgroup v1 `cpuacct.usage` / `memory.usage_in_bytes`; plus `user.slice` as one entry.
//! - processes, only with `top_processes = true`: `/proc/<pid>/stat` utime+stime, grouped by process name
//!   (`comm`, at most 15 chars) and owner. Never command lines, environment or file contents.
//! CPU % is of the whole machine (same scale as `sys.cpu_pct`). Absent cgroups → `None`, never an error.

use crate::report::{Top, TopProc, TopUnit};
use crate::util::read;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::time::Instant;

const MAX_UNITS: usize = 8;
const MAX_PROCS: usize = 5;
const V2: &str = "/sys/fs/cgroup";
const V1_CPU: [&str; 2] = ["/sys/fs/cgroup/cpu,cpuacct", "/sys/fs/cgroup/cpuacct"];
const V1_MEM: &str = "/sys/fs/cgroup/memory";

/// `usage_usec` from a cgroup v2 cpu.stat.
pub fn parse_cpu_stat(s: &str) -> Option<u64> {
    s.lines().find_map(|l| l.strip_prefix("usage_usec ")).and_then(|v| v.trim().parse().ok())
}

/// Fields of /proc/<pid>/stat we need: (comm, ppid, utime+stime ticks, starttime, rss pages).
/// comm sits in parentheses and may itself contain spaces and ')', so split at the LAST ')'.
pub fn parse_proc_stat(s: &str) -> Option<(String, u32, u64, u64, u64)> {
    let open = s.find('(')?;
    let close = s.rfind(')')?;
    let comm = s.get(open + 1..close)?.to_string();
    let f: Vec<&str> = s.get(close + 1..)?.split_whitespace().collect();
    // f[0] = state (field 3), so field N is f[N - 3].
    let num = |i: usize| f.get(i).and_then(|x| x.parse::<u64>().ok());
    Some((comm, num(1)? as u32, num(11)? + num(12)?, num(19)?, num(21)?))
}

/// uid → name from /etc/passwd.
pub fn parse_passwd(s: &str) -> HashMap<u32, String> {
    s.lines()
        .filter_map(|l| {
            let mut it = l.split(':');
            let name = it.next()?;
            let uid = it.nth(1)?.parse().ok()?;
            Some((uid, name.to_string()))
        })
        .collect()
}

/// CPU % of the machine for a usage delta in microseconds over `elapsed_us` on `ncpu` CPUs.
pub fn pct(delta_us: u64, elapsed_us: u64, ncpu: u32) -> f64 {
    if elapsed_us == 0 || ncpu == 0 {
        return 0.0;
    }
    let p = 100.0 * delta_us as f64 / (elapsed_us as f64 * ncpu as f64);
    (p.min(100.0) * 10.0).round() / 10.0
}

/// Sort by CPU (then memory), drop idle entries, keep the top `n`.
pub fn rank<T>(mut v: Vec<T>, n: usize, key: impl Fn(&T) -> (f64, u64)) -> Vec<T> {
    v.retain(|x| key(x).0 >= 0.1);
    v.sort_by(|a, b| {
        let (ka, kb) = (key(a), key(b));
        kb.0.partial_cmp(&ka.0).unwrap_or(std::cmp::Ordering::Equal).then(kb.1.cmp(&ka.1))
    });
    v.truncate(n);
    v
}

/// (name → (cpu usec, memory bytes)) for every service cgroup + user.slice.
fn unit_usage() -> Option<HashMap<String, (u64, u64)>> {
    let mut out = HashMap::new();
    if std::path::Path::new(&format!("{V2}/cgroup.controllers")).exists() {
        let mut add = |name: String, dir: &str| {
            if let Some(us) = read(&format!("{dir}/cpu.stat")).and_then(|s| parse_cpu_stat(&s)) {
                let mem = read(&format!("{dir}/memory.current")).and_then(|s| s.trim().parse().ok()).unwrap_or(0);
                out.insert(name, (us, mem));
            }
        };
        for e in std::fs::read_dir(format!("{V2}/system.slice")).ok()?.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.ends_with(".service") {
                add(name, &e.path().to_string_lossy());
            }
        }
        add("user.slice".into(), &format!("{V2}/user.slice"));
        return Some(out);
    }
    let base = V1_CPU.iter().find(|p| std::path::Path::new(&format!("{p}/system.slice")).exists())?;
    let mut add = |name: String, rel: &str| {
        if let Some(ns) = read(&format!("{base}/{rel}/cpuacct.usage")).and_then(|s| s.trim().parse::<u64>().ok()) {
            let mem = read(&format!("{V1_MEM}/{rel}/memory.usage_in_bytes")).and_then(|s| s.trim().parse().ok()).unwrap_or(0);
            out.insert(name, (ns / 1000, mem));
        }
    };
    for e in std::fs::read_dir(format!("{base}/system.slice")).ok()?.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.ends_with(".service") {
            add(name.clone(), &format!("system.slice/{name}"));
        }
    }
    add("user.slice".into(), "user.slice");
    Some(out)
}

pub struct TopCollector {
    procs_on: bool,
    ncpu: u32,
    ticks_us: u64,
    page: u64,
    at: Instant,
    units: Option<HashMap<String, (u64, u64)>>,
    procs: HashMap<(u32, u64), u64>,
}

impl TopCollector {
    pub fn new(procs_on: bool) -> Self {
        let ncpu = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1);
        // SAFETY: sysconf has no preconditions.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let mut c = TopCollector {
            procs_on,
            ncpu,
            ticks_us: if hz > 0 { 1_000_000 / hz as u64 } else { 10_000 },
            page: if page > 0 { page as u64 } else { 4096 },
            at: Instant::now(),
            units: unit_usage(),
            procs: HashMap::new(),
        };
        if procs_on {
            c.procs = c.proc_sample().into_iter().map(|(k, (_, _, _, t, _))| (k, t)).collect();
        }
        c
    }

    /// (pid, starttime) → (comm, uid, ppid, ticks, rss bytes); kernel threads (ppid 2, pid 2) skipped.
    fn proc_sample(&self) -> HashMap<(u32, u64), (String, u32, u32, u64, u64)> {
        let mut out = HashMap::new();
        let Ok(dir) = std::fs::read_dir("/proc") else { return out };
        for e in dir.flatten() {
            let name = e.file_name();
            let Ok(pid) = name.to_string_lossy().parse::<u32>() else { continue };
            let Some((comm, ppid, ticks, start, rss)) = read(&format!("/proc/{pid}/stat")).and_then(|s| parse_proc_stat(&s)) else { continue };
            if pid == 2 || ppid == 2 {
                continue;
            }
            let uid = e.metadata().map(|m| m.uid()).unwrap_or(0);
            out.insert((pid, start), (comm, uid, ppid, ticks, rss * self.page));
        }
        out
    }

    pub fn collect(&mut self) -> Option<Top> {
        let now = Instant::now();
        let elapsed = now.duration_since(self.at).as_micros() as u64;
        self.at = now;
        let cur = unit_usage();
        let units = match (&self.units, &cur) {
            (Some(prev), Some(cur)) => {
                let v = cur
                    .iter()
                    .filter_map(|(n, (us, mem))| {
                        let d = us.checked_sub(prev.get(n)?.0)?;
                        Some(TopUnit { name: n.clone(), cpu_pct: pct(d, elapsed, self.ncpu), mem_mb: mem / 1_048_576 })
                    })
                    .collect();
                Some(rank(v, MAX_UNITS, |u: &TopUnit| (u.cpu_pct, u.mem_mb)))
            }
            _ => None,
        };
        self.units = cur;
        let procs = if self.procs_on {
            let sample = self.proc_sample();
            let users = read("/etc/passwd").map(|s| parse_passwd(&s)).unwrap_or_default();
            let mut groups: HashMap<(String, u32), (u64, u64, u32)> = HashMap::new();
            for (k, (comm, uid, _, ticks, rss)) in &sample {
                // A process not in the last sample started since then, so all of its CPU time is in this window.
                let d = match self.procs.get(k) {
                    Some(prev) => ticks.saturating_sub(*prev),
                    None => *ticks,
                };
                let g = groups.entry((comm.clone(), *uid)).or_default();
                g.0 += d * self.ticks_us;
                g.1 += rss;
                g.2 += 1;
            }
            self.procs = sample.into_iter().map(|(k, (_, _, _, t, _))| (k, t)).collect();
            let v = groups
                .into_iter()
                .map(|((name, uid), (us, rss, n))| TopProc {
                    name,
                    user: users.get(&uid).cloned().unwrap_or_else(|| uid.to_string()),
                    n,
                    cpu_pct: pct(us, elapsed, self.ncpu),
                    mem_mb: rss / 1_048_576,
                })
                .collect();
            Some(rank(v, MAX_PROCS, |p: &TopProc| (p.cpu_pct, p.mem_mb)))
        } else {
            None
        };
        if units.is_none() && procs.is_none() {
            return None;
        }
        Some(Top { units: units.unwrap_or_default(), procs })
    }
}

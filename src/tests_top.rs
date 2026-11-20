//! Tests for collect/top.rs (top services / processes by CPU).

use crate::collect::top;
use crate::report::TopUnit;

#[test]
fn cgroup_v2_cpu_stat() {
    let s = "usage_usec 52839471\nuser_usec 40111000\nsystem_usec 12728471\nnr_periods 0\n";
    assert_eq!(top::parse_cpu_stat(s), Some(52_839_471));
    assert_eq!(top::parse_cpu_stat("user_usec 1\n"), None);
}

#[test]
fn proc_stat_with_spaces_and_parens_in_comm() {
    // php-fpm names its workers "php-fpm: pool croota"; comm is cut to 15 chars by the kernel.
    let s = "4242 (php-fpm: pool c) S 1100 1100 1100 0 -1 4194624 9000 0 0 0 1500 250 0 0 20 0 1 0 77001 400000000 12800 18446744073709551615 1 1 0 0 0 0 0 4096 0 0 0 0 17 1 0 0 0 0 0";
    let (comm, ppid, ticks, start, rss) = top::parse_proc_stat(s).unwrap();
    assert_eq!((comm.as_str(), ppid, ticks, start, rss), ("php-fpm: pool c", 1100, 1750, 77001, 12800));
    // A ')' inside the name must not shift the fields.
    let s2 = "7 (we(i)rd) R 1 7 7 0 -1 0 0 0 0 0 30 20 0 0 20 0 1 0 500 0 3 0";
    assert_eq!(top::parse_proc_stat(s2).unwrap().0, "we(i)rd");
    assert_eq!(top::parse_proc_stat(s2).unwrap().2, 50);
    assert!(top::parse_proc_stat("garbage").is_none());
}

#[test]
fn passwd_uid_names() {
    let m = top::parse_passwd("root:x:0:0:root:/root:/bin/bash\ncroota:x:1000:1000::/home/croota:/bin/bash\nbroken\n");
    assert_eq!(m.get(&0).map(String::as_str), Some("root"));
    assert_eq!(m.get(&1000).map(String::as_str), Some("croota"));
    assert_eq!(m.len(), 2);
}

#[test]
fn pct_of_machine_and_ranking() {
    // 60 s on 2 CPUs = 120 s of CPU; 90 s used = 75 %.
    assert_eq!(top::pct(90_000_000, 60_000_000, 2), 75.0);
    assert_eq!(top::pct(1, 0, 2), 0.0);
    assert_eq!(top::pct(500_000_000, 60_000_000, 2), 100.0); // clamped
    let u = |n: &str, c: f64, m: u64| TopUnit { name: n.into(), cpu_pct: c, mem_mb: m };
    let v = vec![u("idle.service", 0.0, 900), u("mariadb.service", 9.1, 400), u("php8.4-fpm.service", 78.2, 300), u("nginx.service", 9.1, 20)];
    let r = top::rank(v, 2, |x: &TopUnit| (x.cpu_pct, x.mem_mb));
    assert_eq!(r.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["php8.4-fpm.service", "mariadb.service"]);
}

#[test]
fn top_serialises_without_procs_when_opted_out() {
    let t = crate::report::Top { units: vec![TopUnit { name: "nginx.service".into(), cpu_pct: 1.5, mem_mb: 20 }], procs: None };
    let j = serde_json::to_string(&t).unwrap();
    assert!(j.contains("\"units\"") && !j.contains("procs"));
}

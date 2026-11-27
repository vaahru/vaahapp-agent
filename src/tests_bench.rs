//! Benchmark: test names, YABS flags, the YABS JSON summary, result files and their delivery.

use crate::bench::{self, parse, Bench};

/// YABS's own example output (bin/example.json in the YABS repo), trimmed to one Geekbench version.
const EXAMPLE: &str = r#"{"version":"v2023-04-23","time":"20230423-134114",
 "os":{"arch":"x64","distro":"Ubuntu 20.04.6 LTS","kernel":"5.4.0-110-generic","uptime":29615719.72,"vm":"NONE"},
 "net":{"ipv4":true,"ipv6":true},
 "cpu":{"model":"Intel(R) Xeon(R) E-2276G CPU @ 3.80GHz","cores":12,"freq":"4693.667 MHz","aes":true,"virt":true},
 "mem":{"ram":16246580,"ram_units":"KiB","swap":15625212,"swap_units":"KiB","disk":906519496,"disk_units":"KB"},
 "fio":[{"bs":"4k","speed_r":405417,"iops_r":101354,"speed_w":406487,"iops_w":101621,"speed_rw":811904,"iops_rw":202975,"speed_units":"KBps"},
        {"bs":"64k","speed_r":407967,"iops_r":6374,"speed_w":410114,"iops_w":6408,"speed_rw":818081,"iops_rw":12782,"speed_units":"KBps"}],
 "iperf":[{"mode":"IPv4","provider":"Clouvider","loc":"London, UK (10G)","send":"1.61 Gbits/sec","recv":"2.39 Gbits/sec","latency":"77.5 ms"},
          {"mode":"IPv4","provider":"Scaleway","loc":"Paris, FR (10G)","send":"busy ","recv":"2.25 Gbits/sec","latency":"83.3 ms"}],
 "geekbench":[{"version":5,"single":1317,"multi":5529,"url":"https://browser.geekbench.com/v5/cpu/21102444"},
              {"version":6,"single":1549,"multi":5278,"url":"https://browser.geekbench.com/v6/cpu/1021916"}],
 "runtime":{"start":1682271674,"end":1682272443,"elapsed":769}}"#;

#[test]
fn tests_and_flags() {
    assert_eq!(bench::parse_tests(&["net", "disk", "disk"]).unwrap(), vec!["disk", "net"]);
    assert!(bench::parse_tests(&["disk", "gpu"]).is_err());
    assert!(bench::parse_tests::<&str>(&[]).is_err());
    let t = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(bench::yabs_flags(&t(&["disk", "cpu"]), "/o.json"), vec!["-i", "-n", "-w", "/o.json"]);
    assert_eq!(bench::yabs_flags(&t(&["cpu"]), "/o.json"), vec!["-f", "-i", "-n", "-w", "/o.json"]);
    assert_eq!(bench::yabs_flags(&t(&["disk", "net"]), "/o.json"), vec!["-g", "-w", "/o.json"]);
    assert!(bench::valid_id("1234") && bench::valid_id("install-1795000000"));
    assert!(!bench::valid_id("../x") && !bench::valid_id("") && !bench::valid_id("a b"));
}

#[test]
fn summary_from_yabs_json() {
    let v: serde_json::Value = serde_json::from_str(EXAMPLE).unwrap();
    let s = parse::summary(&v);
    assert_eq!((s.gb_version, s.gb_single, s.gb_multi), (Some(6), Some(1549), Some(5278)));
    assert_eq!(s.gb_url.as_deref(), Some("https://browser.geekbench.com/v6/cpu/1021916"));
    assert_eq!((s.disk_4k_iops, s.disk_4k_mbps), (Some(202975), Some(811.9)));
    assert_eq!(s.net_results, 2);
    assert_eq!(parse::summary(&serde_json::json!({})), parse::Summary::default());
}

#[test]
fn log_lines() {
    assert_eq!(parse::strip_ansi("\x1b[0;31mError\x1b[0m here"), "Error here");
    assert_eq!(parse::last_line("start\n\nGeekbench test failed\n# ## ## #\n---\n"), "Geekbench test failed");
    assert_eq!(parse::last_line(""), "no output");
}

fn dir(name: &str) -> String {
    let p = std::env::temp_dir().join(format!("vaahapp-bench-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p.to_string_lossy().into_owned()
}

fn put(d: &str, file: &str, b: &Bench, pid: Option<u32>) {
    let mut v = serde_json::to_value(b).unwrap();
    if let Some(p) = pid {
        v["pid"] = p.into();
    }
    std::fs::write(format!("{d}/{file}"), v.to_string()).unwrap();
}

fn run(id: &str, state: &str, started: i64) -> Bench {
    Bench { id: id.into(), state: state.into(), started, finished: None, tests: vec!["cpu".into()], msg: None, yabs: None, pid: None }
}

#[test]
fn pending_and_ack() {
    let d = dir("pending");
    assert_eq!(bench::pending(&d, 1000), None);

    // A live run in progress is reported as running, without its pid.
    put(&d, "7.running.json", &run("7", "running", 900), Some(std::process::id()));
    let p = bench::pending(&d, 1000).unwrap();
    assert_eq!((p.id.as_str(), p.state.as_str(), p.pid), ("7", "running", None));
    assert!(!serde_json::to_string(&p).unwrap().contains("pid"));
    // Delivering a running entry removes nothing.
    bench::ack(&d, &p);
    assert!(std::path::Path::new(&format!("{d}/7.running.json")).exists());

    // Finished runs go first, oldest first; ack removes them.
    put(&d, "6.json", &run("6", "done", 500), None);
    put(&d, "5.json", &run("5", "failed", 400), None);
    let first = bench::pending(&d, 1000).unwrap();
    assert_eq!(first.id, "5");
    bench::ack(&d, &first);
    assert_eq!(bench::pending(&d, 1000).unwrap().id, "6");
    bench::ack(&d, &run("6", "done", 500));
    assert_eq!(bench::pending(&d, 1000).unwrap().id, "7");

    // A running file whose process is gone becomes a failed result.
    put(&d, "8.running.json", &run("8", "running", 950), Some(u32::MAX - 1));
    std::fs::remove_file(format!("{d}/7.running.json")).unwrap();
    let dead = bench::pending(&d, 1000).unwrap();
    assert_eq!((dead.id.as_str(), dead.state.as_str()), ("8", "failed"));
    assert!(dead.msg.unwrap().contains("ended without a result"));
    assert!(!std::path::Path::new(&format!("{d}/8.running.json")).exists());

    // One still alive after 1 h is given up.
    put(&d, "9.running.json", &run("9", "running", 0), Some(std::process::id()));
    bench::ack(&d, &run("8", "failed", 950));
    let old = bench::pending(&d, bench::STALE_SECS + 10).unwrap();
    assert_eq!((old.id.as_str(), old.state.as_str(), old.msg.as_deref()), ("9", "failed", Some("no result within 1 h")));
    let _ = std::fs::remove_dir_all(&d);
}

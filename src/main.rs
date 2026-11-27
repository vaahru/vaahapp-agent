//! vaahapp-agent: collects server metrics every interval and pushes them to the vaahapp server.
//!
//!   vaahapp-agent [--config /etc/vaahapp/agent.toml]   run (systemd)
//!   vaahapp-agent --once                               print one report as JSON, send nothing
//!   vaahapp-agent --test                               collect and send one report, report the result
//!   vaahapp-agent --audit                              print the security baseline audit
//!   vaahapp-agent --packages                           print the package inventory sent for CVE scans
//!   vaahapp-agent --sites                              print the websites found in nginx/Apache/Caddy configs
//!   vaahapp-agent --top                                print the top services and processes by CPU (5 s sample)
//!   vaahapp-agent --self-update                        install a newer signed release (only if auto_update = true)
//!   vaahapp-agent --bench [--tests disk,cpu,net] [--id X]  run the YABS benchmark; the service sends the result
//!   vaahapp-agent --version

mod actions;
mod bench;
mod collect;
mod config;
mod endpoints;
mod report;
mod resolve;
mod send;
mod update;
mod util;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_sites;
#[cfg(test)]
mod tests_actions;
#[cfg(test)]
mod tests_top;
#[cfg(test)]
mod tests_relays;
#[cfg(test)]
mod tests_bench;
#[cfg(test)]
mod tests_sitegroup;

use std::thread;
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("vaahapp-agent {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let path = args
        .iter()
        .position(|a| a == "--config")
        .and_then(|i| args.get(i + 1).cloned())
        .unwrap_or_else(|| config::DEFAULT_PATH.to_string());

    if args.iter().any(|a| a == "--audit") {
        for i in collect::audit::run_all() {
            println!("{:<20} {:<5} {}", i.id, i.status, i.value);
        }
        return;
    }
    if args.iter().any(|a| a == "--sites") {
        // Exactly what website discovery would send (even if discover_sites = false in the config).
        for s in collect::sites::discover() {
            let under = match &s.primary {
                Some(p) if *p != s.domain => format!(" (alias of {p})"),
                _ => String::new(),
            };
            println!("{:<40} {:<7} {}{}{under}", s.domain, s.server, if s.tls { "tls" } else { "-" }, if s.wildcard { " wildcard" } else { "" });
        }
        return;
    }
    if args.iter().any(|a| a == "--top") {
        // Top services and processes over 5 s (processes shown even if top_processes = false in the config).
        let mut t = collect::top::TopCollector::new(true);
        thread::sleep(Duration::from_secs(5));
        match t.collect() {
            Some(top) => {
                use std::io::Write;
                // writeln! instead of println!: a closed pipe (`| head`) must end quietly, not panic.
                let mut out = std::io::stdout().lock();
                for u in &top.units {
                    let _ = writeln!(out, "unit  {:<40} {:>5.1} % {:>6} MB", u.name, u.cpu_pct, u.mem_mb);
                }
                for p in top.procs.iter().flatten() {
                    let _ = writeln!(out, "proc  {:<16} {:<12} x{:<4} {:>5.1} % {:>6} MB", p.name, p.user, p.n, p.cpu_pct, p.mem_mb);
                }
            }
            None => println!("no cgroup or /proc data"),
        }
        return;
    }
    if args.iter().any(|a| a == "--packages") {
        match collect::packages::inventory() {
            Some(p) => {
                use std::io::Write;
                // writeln! instead of println!: a closed pipe (`| head`) must end quietly, not panic.
                let mut out = std::io::stdout().lock();
                let _ = writeln!(out, "{} {} {} ({}), {} packages", p.manager, p.os_id, p.os_version, p.os_codename, p.items.len());
                for i in &p.items {
                    if writeln!(out, "{}\t{}\t{}\t{}", i[0], i[1], i[2], i[3]).is_err() {
                        break;
                    }
                }
            }
            None => println!("no dpkg or rpm found"),
        }
        return;
    }

    if args.iter().any(|a| a == "--once") {
        let cfg = config::Config::load(&path).unwrap_or(config::Config {
            url: String::new(),
            token: "-".into(),
            interval: 60,
            services: vec![],
            spool: config::DEFAULT_SPOOL.into(),
            urls: vec![],
            endpoints_url: String::new(),
            auto_update: false,
            discover_sites: true,
            top_processes: false,
            remote_actions: true,
        });
        let mut c = collect::Collector::new(&cfg);
        // Wait so the rate-based fields (cpu, net) have a baseline.
        thread::sleep(Duration::from_secs(2));
        println!("{}", serde_json::to_string_pretty(&c.collect()).unwrap_or_default());
        return;
    }

    let cfg = match config::Config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            util::log(&format!("config error: {e}"));
            std::process::exit(2);
        }
    };
    let mut urls = vec![cfg.url.clone()];
    urls.extend(cfg.urls.iter().filter(|u| **u != cfg.url).cloned());
    let mut sender = send::Sender::new(urls, &cfg.token, &cfg.spool);
    let mut actions = actions::Actions::new(cfg.remote_actions, &cfg.token, actions::STATE);
    actions.config = path.clone();
    let mut endpoints_at = util::now();
    let list = endpoints::load(&sender.agent, &cfg.endpoints_url, endpoints_at);
    actions.set_key(list.actions_key);
    sender.set_signed(list.endpoints);
    let mut collector = collect::Collector::new(&cfg);

    if args.iter().any(|a| a == "--self-update") {
        if !cfg.auto_update {
            println!("auto_update is off in {path}: nothing to do");
            return;
        }
        match update::run(&sender.agent, &sender.ordered(), util::now()) {
            Ok(msg) => util::log(&format!("self-update: {msg}")),
            Err(e) => {
                util::log(&format!("self-update failed: {e}"));
                std::process::exit(1);
            }
        }
        return;
    }

    if args.iter().any(|a| a == "--bench") {
        let opt = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1).cloned());
        let list = opt("--tests").unwrap_or_else(|| "disk,cpu".into());
        let tests = match bench::parse_tests(&list.split(',').collect::<Vec<_>>()) {
            Ok(t) => t,
            Err(e) => {
                println!("--tests: {e} (use disk, cpu, net)");
                std::process::exit(2);
            }
        };
        let id = opt("--id").unwrap_or_else(|| format!("manual-{}", util::now()));
        if !bench::valid_id(&id) {
            println!("--id: letters, digits and '-' only, at most 40");
            std::process::exit(2);
        }
        if let Some(b) = bench::running_now() {
            println!("a benchmark is already running ({})", b.id);
            std::process::exit(1);
        }
        let b = bench::run(&id, &tests, &sender.agent, &sender.ordered());
        match (&b.state[..], &b.yabs) {
            ("done", Some(v)) => {
                let s = bench::parse::summary(v);
                println!("done: {}", tests.join(", "));
                if let (Some(v), Some(a), Some(m)) = (s.gb_version, s.gb_single, s.gb_multi) {
                    println!("geekbench {v}: single {a}, multi {m} {}", s.gb_url.unwrap_or_default());
                }
                if let (Some(i), Some(m)) = (s.disk_4k_iops, s.disk_4k_mbps) {
                    println!("disk 4k: {i} IOPS, {m} MB/s (read+write)");
                }
                if s.net_results > 0 {
                    println!("network: {} iperf3 results", s.net_results);
                }
                println!("the running agent sends the full result with its next report");
            }
            _ => {
                println!("failed: {}", b.msg.unwrap_or_default());
                std::process::exit(1);
            }
        }
        return;
    }

    if args.iter().any(|a| a == "--test") {
        thread::sleep(Duration::from_secs(2));
        let mut r = collector.collect();
        r.endpoint = Some(sender.current_url().to_string());
        r.auto_update = Some(cfg.auto_update);
        // The running service handles remote actions; a one-off test report must not be offered any.
        r.remote_actions = Some(false);
        match sender.post(&[r]) {
            send::Outcome::Ok(a) => {
                if !a.is_empty() {
                    util::log(&format!("{} remote actions in the test response ignored (the service handles them)", a.len()));
                }
                println!("ok: report accepted by {}", sender.current_url())
            }
            send::Outcome::Retry(e) | send::Outcome::Drop(e) => {
                println!("failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    util::log(&format!("vaahapp-agent {} started, every {}s → {}", env!("CARGO_PKG_VERSION"), cfg.interval, cfg.url));
    // First report after a short baseline, then a fixed cadence that does not drift with collect time.
    thread::sleep(Duration::from_secs(5));
    let every = Duration::from_secs(cfg.interval);
    let mut next = Instant::now();
    loop {
        if util::now() - endpoints_at >= endpoints::REFRESH_SECS {
            endpoints_at = util::now();
            let list = endpoints::load(&sender.agent, &cfg.endpoints_url, endpoints_at);
            actions.set_key(list.actions_key);
            sender.set_signed(list.endpoints);
        }
        // Finished `updates` runs first, so their package re-collect lands in this report.
        apply(&mut collector, actions.poll(util::now()));
        let mut r = collector.collect();
        r.endpoint = Some(sender.current_url().to_string());
        r.auto_update = Some(cfg.auto_update);
        r.remote_actions = Some(actions.active());
        r.action_results = actions.pending_results();
        r.bench = bench::pending(bench::DIR, util::now());
        sender.deliver(r);
        actions.ack(&sender.take_delivered());
        for b in sender.take_delivered_bench() {
            bench::ack(bench::DIR, &b);
        }
        let incoming = sender.take_actions();
        if !incoming.is_empty() {
            let units = collector.known_units();
            apply(&mut collector, actions.handle(incoming, util::now(), &units));
        }
        next += every;
        let now = Instant::now();
        if next <= now {
            // Collect or send took longer than the interval (e.g. a slow resend): skip ahead.
            next = now + every;
        }
        thread::sleep(next - now);
    }
}

/// Applies what an action asked to re-collect for the next report.
fn apply(c: &mut collect::Collector, f: actions::Force) {
    if f.all {
        c.force_all();
    } else if f.packages {
        c.force_packages();
    }
}

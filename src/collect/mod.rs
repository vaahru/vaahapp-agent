//! Collectors. Everything that needs root (journal, fail2ban, package managers, docker socket,
//! sshd -T, /etc/shadow) lives here, so a future non-root mode only has to touch this module.

pub mod audit;
pub mod caddy;
pub mod disk;
pub mod docker;
pub mod net;
pub mod packages;
pub mod relays;
pub mod security;
pub mod sitegroup;
pub mod sites;
pub mod sys;
pub mod systemd;
pub mod top;

use crate::config::Config;
use crate::report::{Host, Report};
use crate::util::now;

const HOST_EVERY: i64 = 86400;

pub struct Collector {
    sys: sys::SysCollector,
    net: net::NetCollector,
    sec: security::SecurityCollector,
    pkgs: packages::PackagesCollector,
    audit: audit::AuditCollector,
    sites: sites::SitesCollector,
    top: top::TopCollector,
    relays: relays::RelaysCollector,
    extra_units: Vec<String>,
    interval: u64,
    host_at: i64,
    last_host: Option<Host>,
    last_units: Vec<String>,
}

impl Collector {
    pub fn new(cfg: &Config) -> Self {
        Collector {
            sys: sys::SysCollector::new(),
            net: net::NetCollector::new(),
            sec: security::SecurityCollector::new(),
            pkgs: packages::PackagesCollector::new(),
            audit: audit::AuditCollector::new(),
            sites: sites::SitesCollector::new(cfg.discover_sites),
            top: top::TopCollector::new(cfg.top_processes),
            relays: relays::RelaysCollector::new(),
            extra_units: cfg.services.clone(),
            interval: cfg.interval,
            host_at: 0,
            last_host: None,
            last_units: Vec::new(),
        }
    }

    pub fn collect(&mut self) -> Report {
        let ts = now();
        // CPU (machine) and top consumers first and back to back: both windows must end at the same moment,
        // before the collectors below spawn systemctl / apt / docker (their CPU then counts in the next window).
        let sys = self.sys.collect();
        let top = self.top.collect();
        // Host info on start, once a day, and whenever it changes (kernel upgrade + reboot).
        let host = sys::host();
        let changed = self
            .last_host
            .as_ref()
            .map(|h| h.kernel != host.kernel || h.boot_time.abs_diff(host.boot_time) > 120)
            .unwrap_or(true);
        let host = if changed || ts - self.host_at >= HOST_EVERY {
            self.host_at = ts;
            let mut host = host;
            host.virt = sys::virt();
            self.last_host = Some(host.clone());
            Some(host)
        } else {
            None
        };
        let units = systemd::collect(&self.extra_units);
        // A failed `systemctl list-units` keeps the previous list rather than allowing nothing.
        if let Some((s, f)) = &units {
            self.last_units = s.iter().map(|x| x.name.clone()).chain(f.iter().cloned()).collect();
        }
        Report {
            v: 1,
            agent: env!("CARGO_PKG_VERSION").to_string(),
            endpoint: None, // set by the sender loop (main.rs)
            auto_update: None,
            ts,
            interval: self.interval,
            host,
            sys,
            disks: disk::collect(),
            net: self.net.collect(),
            services: units.as_ref().map(|u| u.0.clone()),
            failed_units: units.map(|u| u.1),
            containers: docker::collect(),
            security: Some(self.sec.collect()),
            packages: self.pkgs.collect(),
            audit: self.audit.collect(),
            sites: self.sites.collect(),
            top,
            relays: self.relays.collect(),
            remote_actions: None, // set by main.rs
            action_results: None,
            bench: None, // set by main.rs
        }
    }

    /// Units from the most recent `services` and `failed_units`: the only units a remote `restart`
    /// may touch.
    pub fn known_units(&self) -> Vec<String> {
        self.last_units.clone()
    }

    /// Next collect re-reads pending updates / reboot-required and the package inventory
    /// (after a remote `updates` run).
    pub fn force_packages(&mut self) {
        self.sec.force();
        self.pkgs.force();
    }

    /// Next collect carries host, packages, audit and fresh security data (remote `refresh`).
    pub fn force_all(&mut self) {
        self.force_packages();
        self.audit.force();
        self.host_at = 0;
        self.last_host = None;
    }
}

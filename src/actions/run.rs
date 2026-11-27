//! Runs checked actions. Fixed argument vectors only, every call with a timeout; every failure becomes
//! a `failed` result. Works with systemd 219 (CentOS 7): only `systemd-run --unit` / `--on-active`.

use super::{Action, Actions, Force, Running};
use crate::util::{run, run_all_output, which};
use std::time::Duration;

const SYSTEMD_TIMEOUT: Duration = Duration::from_secs(30);
const RESTART_TIMEOUT: Duration = Duration::from_secs(90);
/// An `updates` unit still running after this is no longer followed (reported as failed).
const UPDATES_MAX: i64 = 6 * 3600;
const REBOOT_UNIT: &str = "vaahapp-reboot";

/// First line of command output, for result messages.
fn first_line(s: &str) -> &str {
    s.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("")
}

fn tools() -> Result<(String, String), String> {
    let sc = which("systemctl").ok_or("systemctl not found")?;
    let sr = which("systemd-run").ok_or("systemd-run not found")?;
    Ok((sc, sr))
}

/// The command `updates` runs: deb unattended-upgrade, rpm dnf / yum security updates.
pub fn update_command() -> Option<Vec<String>> {
    if let Some(u) = which("unattended-upgrade") {
        return Some(vec![u, "-v".into()]);
    }
    if let Some(d) = which("dnf") {
        return Some(vec![d, "-y".into(), "upgrade".into(), "--security".into()]);
    }
    which("yum").map(|y| vec![y, "-y".into(), "update".into(), "--security".into()])
}

pub fn execute(a: &mut Actions, id: u64, action: Action, now: i64) -> Force {
    let mut force = Force::default();
    let (state, msg) = match action {
        Action::Reboot { delay } => reboot(delay, now),
        Action::RebootCancel => reboot_cancel(),
        Action::Restart { unit } => restart(&unit),
        Action::Refresh => {
            force.all = true;
            ("done".into(), "host, packages, audit and security re-collected for the next report".into())
        }
        Action::Updates => match updates(id) {
            Ok(unit) => {
                a.st.running.push(Running { id, unit: unit.clone(), started: now });
                ("running".into(), format!("started {unit}"))
            }
            Err(e) => ("failed".into(), e),
        },
        // The server closes a bench action from the `bench` report entry; the result here says it started.
        Action::Bench { tests } => match bench(id, &tests, &a.config) {
            Ok(unit) => ("running".into(), format!("started {unit} ({})", tests.join(", "))),
            Err(e) => ("failed".into(), e),
        },
    };
    a.push_result(id, &state, &msg, now);
    force
}

/// The agent binary for a `--bench` run (the installed path; current_exe as a fallback).
fn agent_bin() -> String {
    if std::path::Path::new(crate::update::BIN).exists() {
        return crate::update::BIN.into();
    }
    std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| crate::update::BIN.into())
}

/// Starts `vaahapp-agent --bench` in its own transient unit: outside the agent's CPU / memory caps.
fn bench(id: u64, tests: &[String], config: &str) -> Result<String, String> {
    if let Some(b) = crate::bench::running_now() {
        return Err(format!("a benchmark is already running ({})", b.id));
    }
    let (_, sr) = tools()?;
    let unit = format!("vaahapp-bench-{id}");
    let args = [
        format!("--unit={unit}"),
        "-p".into(),
        "Nice=10".into(),
        agent_bin(),
        "--bench".into(),
        "--id".into(),
        id.to_string(),
        "--tests".into(),
        tests.join(","),
        "--config".into(),
        config.to_string(),
    ];
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    match run_all_output(&sr, &argv, SYSTEMD_TIMEOUT) {
        Some((0, _)) => Ok(format!("{unit}.service")),
        Some((c, out)) => Err(format!("systemd-run exit {c}: {}", first_line(&out))),
        None => Err("systemd-run did not answer".into()),
    }
}

fn reboot(delay: i64, now: i64) -> (String, String) {
    let (sc, sr) = match tools() {
        Ok(t) => t,
        Err(e) => return ("failed".into(), e),
    };
    // Replace a pending reboot: stop the old timer and clear leftovers of the transient units.
    let timer = format!("{REBOOT_UNIT}.timer");
    let service = format!("{REBOOT_UNIT}.service");
    let _ = run(&sc, &["stop", &timer], SYSTEMD_TIMEOUT);
    let _ = run(&sc, &["reset-failed", &timer, &service], SYSTEMD_TIMEOUT);
    let unit = format!("--unit={REBOOT_UNIT}");
    let on = format!("--on-active={delay}");
    match run_all_output(&sr, &[&unit, &on, &sc, "reboot"], SYSTEMD_TIMEOUT) {
        Some((0, _)) => ("scheduled".into(), format!("reboot at {}", now + delay)),
        Some((c, out)) => ("failed".into(), format!("systemd-run exit {c}: {}", first_line(&out))),
        None => ("failed".into(), "systemd-run did not answer".into()),
    }
}

fn reboot_cancel() -> (String, String) {
    let Some(sc) = which("systemctl") else { return ("failed".into(), "systemctl not found".into()) };
    let timer = format!("{REBOOT_UNIT}.timer");
    let pending = matches!(run(&sc, &["is-active", &timer], SYSTEMD_TIMEOUT), Some((0, _)));
    match run_all_output(&sc, &["stop", &timer], SYSTEMD_TIMEOUT) {
        Some(_) if !pending => ("done".into(), "no reboot was pending".into()),
        Some((0, _)) => ("done".into(), "pending reboot cancelled".into()),
        Some((c, out)) => ("failed".into(), format!("systemctl stop exit {c}: {}", first_line(&out))),
        None => ("failed".into(), "systemctl did not answer".into()),
    }
}

fn restart(unit: &str) -> (String, String) {
    let Some(sc) = which("systemctl") else { return ("failed".into(), "systemctl not found".into()) };
    match run_all_output(&sc, &["restart", unit], RESTART_TIMEOUT) {
        Some((0, _)) => ("done".into(), format!("{unit} restarted")),
        Some((c, out)) => ("failed".into(), format!("exit status {c}: {}", first_line(&out))),
        None => ("failed".into(), format!("systemctl restart {unit} did not finish in 90 s")),
    }
}

/// Starts the update run in its own transient unit (outside the agent's sandbox and cgroup limits).
fn updates(id: u64) -> Result<String, String> {
    let (_, sr) = tools()?;
    let cmd = update_command().ok_or("no update tool")?;
    let unit = format!("vaahapp-updates-{id}");
    let mut args = vec![format!("--unit={unit}")];
    args.extend(cmd);
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    match run_all_output(&sr, &argv, SYSTEMD_TIMEOUT) {
        Some((0, _)) => Ok(format!("{unit}.service")),
        Some((c, out)) => Err(format!("systemd-run exit {c}: {}", first_line(&out))),
        None => Err("systemd-run did not answer".into()),
    }
}

/// `systemctl show -p ActiveState -p Result -p ExecMainStatus` → (state, message) once finished.
pub fn finished(show: &str) -> Option<(&'static str, String)> {
    let get = |k: &str| show.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).unwrap_or("").trim().to_string();
    let (active, result, status) = (get("ActiveState"), get("Result"), get("ExecMainStatus"));
    match active.as_str() {
        // A unit that ended cleanly is garbage-collected and shows inactive / success / 0.
        "inactive" if result == "success" && (status.is_empty() || status == "0") => Some(("done", "updates finished".into())),
        "inactive" | "failed" => Some(("failed", format!("updates ended: result {result}, exit status {status}"))),
        _ => None,
    }
}

pub fn poll(a: &mut Actions, now: i64) -> Force {
    let mut force = Force::default();
    let sc = which("systemctl");
    let running = std::mem::take(&mut a.st.running);
    for r in running {
        let out = sc
            .as_ref()
            .and_then(|sc| run(sc, &["show", "-p", "ActiveState", "-p", "Result", "-p", "ExecMainStatus", &r.unit], SYSTEMD_TIMEOUT));
        match out.as_ref().and_then(|(_, o)| finished(o)) {
            Some((state, msg)) => {
                if state == "failed" {
                    if let Some(sc) = &sc {
                        let _ = run(sc, &["reset-failed", &r.unit], SYSTEMD_TIMEOUT);
                    }
                }
                a.push_result(r.id, state, &msg, now);
                force.packages = true;
            }
            None if now - r.started > UPDATES_MAX => {
                a.push_result(r.id, "failed", "updates still running after 6 h; no longer followed", now);
                force.packages = true;
            }
            None => a.st.running.push(r),
        }
    }
    force
}

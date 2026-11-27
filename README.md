# vaahapp-agent

The open-source monitoring agent for [vaahapp](https://app.vaah.ru). It runs on your Linux server,
collects health and security data once a minute and **pushes** it over HTTPS to the vaahapp server.

This repository exists so you can see exactly what the agent does on your machine before you install it.

- One static binary (Rust, musl), about 2 MB. No runtime dependencies, no OpenSSL.
- Linux x86_64 and aarch64 with systemd. Built to run on old systems too (static binary, no glibc
  dependency); tested on Debian 12, Ubuntu 24.04 and CentOS 7.
- **Outbound only**: it opens no listening port.
- **No remote shell**: it never runs a command string from the server. It can run only a short, fixed
  list of actions compiled into the binary (reboot, cancel a reboot, restart a service, install security
  updates, refresh data, run a benchmark), each signed by the vaahapp server and confirmed by you with 2FA in the
  dashboard. On by default; `remote_actions = false` turns it off, and the dashboard cannot turn it back
  on (see [Remote actions](#remote-actions)). Apart from those actions it changes nothing on your server
  except its own files in `/var/lib/vaahapp`.
- **Self-update is opt-in and signed**: off unless you install with `--auto-update` (see below).

## What it collects

| Data | Source | How often |
|---|---|---|
| CPU %, iowait, load, RAM, swap, process count, uptime | `/proc` | every report |
| Disk usage per real filesystem | `/proc/self/mounts` + `statvfs` | every report |
| Network throughput per interface (container veths skipped) | `/proc/net/dev` | every report |
| State of key services (nginx, php-fpm, databases, docker, ssh, fail2ban…) and every failed unit | `systemctl list-units` | every report |
| Docker containers: name, image, state | `docker ps -a` | every report |
| Failed SSH login count (no usernames or IPs) | journal (`sshd`) or `/var/log/auth.log` / `secure` | every report |
| OOM-killer count | `/proc/vmstat`, or the kernel journal | every report |
| fail2ban currently-banned count per jail | `fail2ban-client status` | 5 min |
| Pending updates (and how many are security updates), reboot required | `apt-get -s upgrade` / `yum -C check-update` | hourly |
| Installed package names and versions, for the CVE scan | `dpkg-query -W` / `rpm -qa` | daily, and after packages change |
| Security baseline audit (see below) | see below | every 6 h |
| Hostname, OS, kernel, CPU model and count, boot time, virtualization type (`kvm`, `lxc`, `none` = bare metal…) | `/proc`, `/etc/os-release`, `systemd-detect-virt` | start, daily, on change |
| Websites: domain names your web servers are configured for, which web server (nginx / Apache / Caddy), TLS on/off, and (0.8.0+) the main domain each name is grouped under (names of one config block, or a block that only redirects to another domain here) | `/etc/nginx/nginx.conf`, Apache's main config (`apache2.conf` / `httpd.conf`) and the files they include, `/etc/caddy/Caddyfile` and Caddyfiles mounted into running Caddy containers (`docker inspect`). Read only; nothing is executed | checked every 30 min, sent when changed and daily |
| Relay pools (0.7.0+, only where the relaypool kit runs): per relay its display name, host:port, passed the last check, response time, last success | `/var/lib/vaah-relaypool/*/health.json`, read only | when a pool has a new check (about every 5 min) |
| Top 8 systemd services by CPU since the last report, with their memory (0.5.0+) | cgroups: `cpu.stat` / `memory.current` (v2) or `cpuacct.usage` / `memory.usage_in_bytes` (v1) | every report |
| **Opt-in** (`top_processes = true`): top 5 processes by CPU, grouped by process name and owner, with count and memory (0.5.0+) | `/proc/<pid>/stat` (the short `comm` name only) and the file owner of `/proc/<pid>` | every report |

**Never collected:** file contents, environment variables, process command lines, user names (except the
names of extra UID-0 accounts or accounts without a password, when the audit finds them, and the owners of
the top processes when you turn on `top_processes`), passwords, keys, logs, or your website data. Website discovery reads your web server configuration to find the
`server_name` / `ServerName` / site addresses, but sends **only the domain names, the web server, TLS
on/off and each name's main domain**: no paths, upstreams, certificates or other settings. Turn it off
with `discover_sites = false`.

The exact payload is documented in [PROTOCOL.md](PROTOCOL.md). To see it yourself:

```sh
vaahapp-agent --once       # one full report as JSON; sends nothing
vaahapp-agent --audit      # the baseline audit
vaahapp-agent --packages   # the package list used for the CVE scan
vaahapp-agent --sites      # the websites found in your web server configs
```

## Security baseline audit

Read-only checks. Each one reports pass / warn / fail with the observed value:

| Check | Looks at |
|---|---|
| `ssh_root_login`, `ssh_password_auth`, `ssh_max_auth_tries` | `sshd -T` |
| `firewall` | ufw, firewalld, nftables input policy, or iptables INPUT policy |
| `fail2ban` | installed and running |
| `auto_updates` | unattended-upgrades / dnf-automatic / yum-cron |
| `security_repo` | an apt `-security` source is configured |
| `swap` | swap present when RAM ≤ 8 GB |
| `time_sync` | `timedatectl` |
| `public_ports` | TCP listeners on 0.0.0.0 / :: (`/proc/net/tcp*`); databases, caches and Docker API flagged |
| `docker_ports` | containers published on all interfaces (Docker bypasses ufw) |
| `uid0_accounts`, `empty_passwords` | `/etc/passwd`, `/etc/shadow` (only the account names are reported) |

## Why it runs as root

Several sources need root: the journal, `fail2ban-client`, the docker socket, `sshd -T` and
`/etc/shadow`; remote actions need `systemctl` and `systemd-run`. The systemd unit limits what root can
do (update runs and reboots happen in their own transient systemd units, outside these limits):
- `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=read-only` and `PrivateTmp`
- writes allowed only to `/var/lib/vaahapp`
- `MemoryMax=128M` and `CPUQuota=10%`

All privileged reads live in [`src/collect/`](src/collect/).

## Install

Register the server in the vaahapp dashboard. It shows a one-line command like this:

```sh
curl -fsSL https://app.vaah.ru/install.sh | sudo sh -s -- --url https://app.vaah.ru --token vah_…
```

[`install.sh`](install.sh) does the following:
- checks the system first (`--check` runs only the checks)
- downloads the binary for your architecture and verifies its SHA-256
- writes `/etc/vaahapp/agent.toml` (mode 600)
- installs and starts the `vaahapp-agent` systemd service, then sends a test report

Upgrade: `--upgrade`. Remove everything: `--uninstall`. Add `--bench` (or `--bench=full`) to run the
[benchmark](#benchmark) once in the background after the install.

### Self-update (opt-in)

Add `--auto-update` to the install or upgrade command to let the agent update itself; `--no-auto-update`
turns it off again. It is stored as `auto_update = true` in the config, and it is **off by default**.

When on, a daily timer (`vaahapp-agent-update.timer`, random delay up to 6 h) runs
`vaahapp-agent --self-update` ([`src/update.rs`](src/update.rs)):
1. It downloads `release.json` from the vaahapp server. The file must be signed with the same ed25519
   key as the endpoint list (public key compiled into the binary), must not have expired, and must
   name a **newer** version. Anything else is refused, so the server or a relay cannot push an
   unsigned build or a downgrade.
2. It downloads the binary for your architecture and checks its SHA-256 against the signed manifest.
3. It checks the new binary starts, swaps it in (keeping the old one as `vaahapp-agent.old`), restarts
   the service and sends a test report. If the test fails, the old binary is put back.

The update runs as its own oneshot unit (`vaahapp-agent-update.service`), because the main service is
not allowed to write to `/usr/local/bin`. The main service keeps all its restrictions.

Config `/etc/vaahapp/agent.toml`:

```toml
url = "https://app.vaah.ru"
token = "vah_…"
interval = 60
services = ["myapp"]   # optional: extra systemd units to watch
# discover_sites = false   # optional: don't report website domain names (on by default)
# top_processes = true     # optional: also report the top 5 processes by CPU (name + owner; off by default)
# remote_actions = false   # optional: refuse all remote actions (on by default)
```

`vaahapp-agent --top` prints the services and processes it would report, measured over 5 seconds.

If the server is unreachable, reports wait in `/var/lib/vaahapp/spool.jsonl` (up to 24 h) and are sent
later, oldest first.

### Endpoints and failover

The agent tries the servers in this order and stays on the first that works:
1. `url`
2. the optional `urls = [...]` from the config
3. the **signed endpoint list** (`endpoints_url`, published in this repository as `endpoints.json`)

On a fallback it goes back to `url` once an hour.

The signed list lets the vaahapp server move without touching installed agents. The agent accepts it
only if all of these hold:
- the ed25519 signature verifies with the public key compiled into the binary
  ([`src/endpoints.rs`](src/endpoints.rs))
- the list has not expired
- every endpoint is `https://`

A tampered or stale list is ignored. The list can add routes but never removes the one you configured.
Since 0.6.0 the list also carries the public key for remote actions (`actions_key`); without a valid list
the agent holds no key and refuses every action.
The last good copy is cached in `/var/lib/vaahapp/endpoints.json`.

## Remote actions

From the dashboard you can ask the agent to do one of these things ([`src/actions/`](src/actions/)):

| Action | What runs on the server |
|---|---|
| Reboot, now (in 60 s) or at a set time | `systemd-run --unit=vaahapp-reboot --on-active=<seconds> systemctl reboot` |
| Cancel a scheduled reboot | `systemctl stop vaahapp-reboot.timer` |
| Restart a service | `systemctl restart <unit>`, only for a `.service` the agent itself reported in its last report (a key service or a failed unit), never the agent itself |
| Install security updates | `unattended-upgrade -v` (Debian/Ubuntu), `dnf -y upgrade --security` or `yum -y update --security` (RHEL family), in its own transient unit `vaahapp-updates-<id>` |
| Refresh data | nothing runs; the next report re-reads host info, packages, the audit and pending updates |
| Run a benchmark (0.8.0+) | `vaahapp-agent --bench --tests <disk,cpu,net>` in its own transient unit `vaahapp-bench-<id>` (see [Benchmark](#benchmark)) |

That list is compiled into the binary; the server cannot add to it or send a command line. The agent
runs an action only if all of these hold:
- `remote_actions` is on in `/etc/vaahapp/agent.toml`
- its ed25519 signature verifies with the actions key, which reaches the agent only inside the signed
  endpoint list (see below), so a relay or anyone between you and the server cannot forge one
- it names this server (derived from your token), it is no more than a few minutes past its expiry,
  and its id was never used before (replays are refused)

The vaahapp dashboard asks you to confirm every action with your 2FA code before it signs it. Results
(scheduled, done, failed, refused and why) come back in the next report and show in the dashboard; the
agent logs each one to the journal (`journalctl -u vaahapp-agent`).

Remote actions are **on by default**. To turn them off, set `remote_actions = false` in
`/etc/vaahapp/agent.toml` and restart the service, or install / upgrade with `--no-remote-actions`
(`--remote-actions` turns them back on). The setting lives only in that file: the dashboard cannot change
it, and an upgrade without either flag keeps your choice.

## Benchmark

`vaahapp-agent --bench` (0.8.0+, [`src/bench/`](src/bench/)) runs
[YABS](https://github.com/masonr/yet-another-bench-script) (Yet Another Bench Script, v2026-10-31) and
leaves its JSON result for the service to send. It runs only when you start it: from the dashboard
(a remote action, confirmed with 2FA), with `--bench` / `--bench=full` on the install command, or by hand.

- The YABS script is compiled into the binary; nothing is downloaded and run as a script.
- fio 3.43 and iperf3 3.22.1 (YABS's own static builds) come from the vaahapp server's `/dl/bench/` and
  must match SHA-256 values compiled into the binary. They are kept in `/var/lib/vaahapp/bench/bin`.
- Tests: `disk` (fio random read/write at 4k, 64k, 512k and 1m on a 2 GB file in `/var/lib/vaahapp`),
  `cpu` (Geekbench 6, downloaded by YABS from cdn.geekbench.com; Geekbench uploads its result to
  browser.geekbench.com, where anyone with the link can see it) and `net` (iperf3 to public servers,
  which can transfer more than 10 GB on a fast port, plus an IP info lookup at ip6.me and ip-api.com).
  Default: `disk,cpu`.
- It loads the server for 5 to 15 minutes. It runs at `Nice=10`, is stopped after 45 minutes, and runs
  in its own transient unit because the main service is capped at 10 % CPU.
- Sent to vaahapp: YABS's JSON (OS, CPU model, RAM, disk size, fio numbers, Geekbench scores and link,
  iperf3 speeds; with `net` also ISP, ASN and city of the server's IP).

## Build

Only Docker is needed:

```sh
bash build.sh        # tests + static binaries for x86_64 and aarch64 in dist/
bash build.sh test   # tests only
```

## License

MIT, see [LICENSE](LICENSE).

# Agent → server protocol (v1)

The agent only pushes; there is no inbound port. Since 0.6.0 the server may return **signed actions** from
a fixed list in the response (see "Remote actions"); the agent never runs a command string.

## Request
`POST {url}/api/agent/v1/report`
- `Authorization: Bearer <server token>` (shown once at registration; the server keeps a SHA-256 hash)
- `Content-Type: application/json`, `Content-Encoding: gzip`
- Body: `{"reports": [Report, ...]}`. Normally one report; after an outage the agent sends its spool
  oldest first, up to 60 per request.

## Report
Every field except `v`, `agent` and `ts` may be missing or `null`; a missing collector never fails a report.
`endpoint` is the base URL the agent is sending to (a relay or the server itself), `auto_update` whether
self-update is switched on (both since 0.3.0).

```json
{
  "v": 1,
  "agent": "0.3.0",
  "endpoint": "https://app.vaah.ru",
  "auto_update": false,
  "ts": 1761300000,
  "interval": 60,
  "host": {
    "hostname": "aib-vm", "os": "Debian GNU/Linux 12 (bookworm)", "kernel": "6.1.0-53-amd64",
    "arch": "x86_64", "cpu_model": "Intel Xeon ...", "cpu_count": 2, "boot_time": 1760000000
  },
  "sys": {
    "cpu_pct": 12.5, "iowait_pct": 0.4, "load1": 0.31, "load5": 0.25, "load15": 0.2,
    "mem_total": 4100000000, "mem_used": 2100000000,
    "swap_total": 2147483648, "swap_used": 104857600,
    "procs": 182, "uptime": 123456
  },
  "disks": [ {"mount": "/", "fs": "ext4", "total": 31000000000, "used": 17000000000, "avail": 12500000000} ],
  "net": [ {"iface": "eth0", "rx_bps": 12000, "tx_bps": 34000} ],
  "services": [ {"name": "nginx.service", "active": "active", "sub": "running"} ],
  "failed_units": ["logrotate.service"],
  "containers": [ {"name": "edge-caddy", "image": "caddy:2.10-alpine", "state": "running", "status": "Up 3 days"} ],
  "security": {
    "ssh_failed": 14, "f2b_banned": {"sshd": 12}, "oom_kills": 0, "reboot_required": false,
    "updates_total": 3, "updates_security": 1
  }
}
```

- `ts`: unix seconds when the sample was taken. The server rejects reports older than 25 h or more than
  5 min in the future.
- `host`: sent with the first report after start and then once a day. Since 0.6.0 it may carry `virt`
  (`systemd-detect-virt`: `kvm`, `xen`, `lxc`, … or `none` = bare metal; absent when unknown).
- `sys.cpu_pct` / `net`: rates since the previous sample, so absent in the very first report.
- `security.ssh_failed`, `oom_kills`: counts since the previous report.
- `security.f2b_banned`: refreshed every 5 min. `updates_*` and `reboot_required`: refreshed hourly.
  Between refreshes the last value is repeated.
- `containers`: `null` when docker is not installed, `[]` when it has no containers.
- `sites` (0.4.0+, unless `discover_sites = false`): the websites the nginx / Apache / Caddy config files mention, e.g.
  `[{"domain": "example.com", "server": "nginx", "tls": true, "wildcard": false}]`. Present only when the
  list changed and once a day; the server replaces its copy with each list it receives (`[]` = none).
  0.8.0+: `"primary": "example.com"` on every entry, the main domain of the name's group. A group is the names
  of one content block (nginx `server`, Apache `VirtualHost`, Caddy site), joined with other blocks that share a
  name and with blocks that redirect as a whole to a domain configured here. Blocks that only redirect to the same
  host (http → https) or answer with a bare status join nothing. 0.8.1+: when an nginx block proxies to a local port
  that other nginx blocks listen on (CloudPanel: :443 → 127.0.0.1:8080), its names that no block on that port lists
  are served by another site and are not joined. Main = fewest labels, then shortest, then
  alphabetical, among the group's content names. `primary == domain` for main names; absent from older agents.
- `top` (0.5.0+): CPU consumers since the previous report, CPU % of the whole machine (same scale as
  `sys.cpu_pct`), memory in MB. Absent in the first report and when neither cgroups nor `/proc` can be read.
  `{"units": [{"name": "php8.4-fpm.service", "cpu_pct": 78.2, "mem_mb": 375}],
    "procs": [{"name": "php-fpm8.4", "user": "croota", "n": 5, "cpu_pct": 76.9, "mem_mb": 388}]}`
  `units`: up to 8 systemd services (plus `user.slice`), busiest first, idle (< 0.1 %) ones left out.
  `procs`: only with `top_processes = true` in agent.toml; up to 5 groups of processes with the same name
  (`comm`, max 15 chars) and owner. Never command lines.
- `relays` (0.7.0+): relay pool health from the relaypool kit (`/var/lib/vaah-relaypool/<profile>/health.json`,
  checked by the kit every 5 min). Absent on hosts without a pool. Sent with the first report after a pool has a
  newer check (all pools then), so each check arrives once. Max 10 pools × 100 relays, text cut at 120 chars.
  `[{"profile": "superon", "ts": 1763820000, "engine": "xray", "min_healthy": 2, "ok": 20, "total": 28,
    "relays": [{"name": "netcup-152.53", "addr": "152.53.88.186:443", "ok": true, "ms": 412, "last_ok": 1763820000}]}]`
  `ts` = when the pool's check ran; `ms`/`last_ok` absent when unknown. Never keys, UUIDs or links.

- `remote_actions` (0.6.0+): `true` when remote actions are switched on in agent.toml **and** the agent holds
  a verified actions key; the server offers actions only to such agents. Sent in every report.
- `action_results` (0.6.0+): results not yet delivered, oldest first, max 20, e.g.
  `[{"id": 42, "state": "scheduled", "msg": "reboot at 1795000000", "ts": 1794990000}]`.
  States: `scheduled` (reboot timer set), `running` (updates started), `done`, `failed`, `rejected`
  (refused before running: bad signature, wrong server, expired, unknown kind, disabled, unit not allowed).
  The agent keeps a result until a report carrying it is accepted (200); the server ignores repeats.
- `bench` (0.8.0+): one benchmark run, finished or in progress. The oldest finished run first, else the run in
  progress (sent in every report while it runs). Never spooled: the file stays in `/var/lib/vaahapp/bench/`
  until a report carrying it gets a 200, so a finished run arrives once or is repeated, never lost.
  `{"id": "42", "state": "done", "started": 1795000000, "finished": 1795000700, "tests": ["disk", "cpu"],
    "yabs": {<YABS JSON: version, time, os, net, cpu, mem, ip_info?, fio?, iperf?, geekbench?, runtime>}}`
  `state`: `running` | `done` | `failed` (`msg` says why; a run without a result after 1 h, or whose process
  died, is `failed`). `id`: the action id for dashboard runs, `install-<unix>` for install runs, `manual-<unix>`
  by hand. `yabs` up to 256 KB, only when `done`.

## Response
- `200 {"ok": true, "accepted": N}`, since 0.6.0 optionally `"actions": [Signed, ...]` (max 10).
- `401` bad or revoked token: the agent keeps the report in its spool and retries later.
- `400` malformed body: the agent drops that batch (logged), so one bad report cannot block the spool.

## Remote actions (0.6.0+)
Reports pass Cloudflare and relays that terminate TLS, so an action is trusted only by its signature.

- **Actions key**: ed25519; the private half lives only on the vaahapp server (`VAAHAPP_ACTIONS_KEY`,
  base64 32-byte seed). The public half reaches agents inside the **signed endpoint list** (offline key,
  compiled-in public key): optional payload field `"actions_key": "<base64 32 bytes>"`. No verified key →
  every action is `rejected`.
- **Signed**: `{"payload": base64(json), "sig": base64(ed25519(payload bytes))}`; payload:
  `{"v": 1, "id": 42, "server": "<hex of the first 16 bytes of sha256(agent token)>", "kind": "...",
    "args": {...}, "issued": 1794990000, "expires": 1794990600}`
- Agent checks, in order: `remote_actions` on; signature; `v == 1`; `server` equals its own token hash prefix;
  `issued - 300 <= now <= expires + 300`; `id` not seen before (ids kept in `/var/lib/vaahapp/actions.json`,
  last 500); kind known; args valid. Any failure → `rejected` with the reason.
- **Kinds** (fixed, compiled in):
  - `reboot` `{"at": unix}`: `at == 0` → in 60 s; else at that time (`at - now` seconds, min 60). Runs
    `systemd-run --unit=vaahapp-reboot --on-active=<s> systemctl reboot` after stopping an existing
    `vaahapp-reboot.timer`. Result `scheduled`. The reboot itself shows as a new `host.boot_time`.
  - `reboot_cancel` `{}`: `systemctl stop vaahapp-reboot.timer` → `done` (also when nothing was pending).
  - `restart` `{"unit": "nginx.service"}`: allowed only if the unit matches `^[A-Za-z0-9@._:-]+\.service$`
    and is in the agent's own last `services` or `failed_units` list. `systemctl restart <unit>` (90 s
    timeout) → `done` / `failed` with the exit status.
  - `updates` `{}`: security updates in a transient unit outside the agent sandbox:
    `systemd-run --unit=vaahapp-updates-<id> <cmd>`; deb `unattended-upgrade -v`, rpm `dnf -y upgrade
    --security` or `yum -y update --security`. Result `running`, then `done` / `failed` once the unit ends
    (`systemctl show -p ActiveState,Result,ExecMainStatus`). Then packages + security are re-collected.
  - `refresh` `{}`: the next report carries `host`, `packages`, `audit` and refreshed `security` → `done`.
  - `bench` `{"tests": ["disk", "cpu", "net"]}` (0.8.0+, at least one of those): `systemd-run
    --unit=vaahapp-bench-<id> -p Nice=10 vaahapp-agent --bench --id <id> --tests <list> --config <path>`.
    Result `running` (or `failed` when a benchmark is already running); the outcome arrives as `bench` with the
    same id. fio / iperf3 come from `<endpoint>/dl/bench/{fio,iperf3}_{x64,aarch64}`, checked against SHA-256
    values compiled into the agent.
- Switch: `remote_actions = true|false` in `/etc/vaahapp/agent.toml`, default `true`; `install.sh
  --no-remote-actions` writes `false`. The dashboard cannot change it.

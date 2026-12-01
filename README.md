# auto-mon-collector

**An installer that looks at a Linux host and sets up an OpenTelemetry Collector for what it finds.** Since v0.19.0
the collector is `monitoring-collector`: an OpenTelemetry Collector build (OCB, `collector/`) with the stock
components monitoring-agent uses plus small receivers of its own (TCP connections per port, top processes), published in the same
signed release as the agent. Before v0.19.0: the official `otelcol-contrib` plus four helper scripts.

> **Status: v0.21.1, early.** Detection, generator, interactive questions and the install engine are tested on
> real hosts. Releases are signed; the one-liner below works. Design: [docs/design.md](docs/design.md).
> Next release (after v0.23.1): the old product name is gone. Minimum for `update`: a host on v0.21.0 or newer
> (users `monitoring` / `monitoring-agent`, `state.json`, `.monitoring.lock`). `apply` / `update` remove the old
> symlink `bin/amc` and leftovers of the old name; release assets are only `monitoring-agent-linux-*`; get.sh reads only
> `MONITORING_VERSION`; the agent's signed requests carry `X-Mon-Host` / `-Time` / `-Nonce` / `-Signature` (same
> signed string) and report only the version keys `monitoring-agent` / `monitoring-prober`. The control plane must
> accept the new headers before this release goes to a host.
> Also next: `monitoring-agent install --console URL --token-stdin [--yes] [--host NAME]` = a new host in one step
> (the control plane's `v1/bootstrap` gives project, host name, agent block, allowlist template, an OTLP gateway
> endpoint + this host's own gateway token and a release mirror; then plan, "Apply?", apply + start, enrol with the
> same one-time token). `release_mirror:` in answers.yaml (https, ends in `/`): the collector and self-update try that
> mirror of the signed release files first, GitHub when it fails (same signature check); get.sh:
> `MONITORING_RELEASE_BASE` (with `MONITORING_VERSION`).
> v0.2.0: optional `project:` in answers.yaml (resource attribute `project` on all data), host uptime.
> v0.3.0: Tomcat started by systemd (daily `catalina.*.log` / `localhost.*.log`), renamed access logs, the log
> paths can be answered (`services.tomcat.access_log` / `logs`); the project is asked interactively.
> v0.4.0: Oracle CDB root checks with a common `C##` user (`services.oracle.cdb_service`): PDB open state,
> database role + open mode, process / session limits, fast recovery area usage.
> v0.5.0: kernel warnings / errors (OOM killer, hung tasks, disk errors) via a small journal helper unit
> (`monitoring-kmsg`, the only unit with journal access) -> stream `kernel`.
> v0.6.0: top processes by CPU and memory every minute (`monitoring-procs`, command names only) -> stream `processes`.
> v0.7.0: SSH logins (`monitoring-sshd`, sshd only; unknown user names masked) -> stream `ssh`.
> v0.8.0: NON-CDB databases (`services.oracle.non_cdb: true`, asked for a local user): database role + open mode,
> process / session limits, fast recovery area usage, read from the database itself.
> v0.9.0: HTTP metrics from the Tomcat access log (requests by status class, response-time histogram, optional
> logins: `services.tomcat.login_path`), Oracle Data Guard lag (`services.oracle.data_guard`) and RMAN backups
> (`services.oracle.backups`).
> v0.22.0: Oracle space per table, free space inside the files, high-water marks, partition waste and recycle bin
> (`services.oracle.capacity`, log stream `oracle_capacity`).
> v0.9.1: HTTP metrics renamed `tomcat.access.*` (the app's own OpenTelemetry agent already sends `http.server.*`),
> processor `delta_to_cumulative` (the old name is deprecated).
> v0.10.0: `monitoring-agent update`: a new release on an installed host with one command, nothing to copy (the saved
> `answers.yaml` + the installed `site.d`); an up-to-date host is not restarted.
> v0.10.1: `update` does not restart the collector when only the installer version changed (identical
> configuration); the connection-count helper sets its file mode itself (a default ACL could make it world-writable).
> v0.11.0: `checks.tcp` in answers.yaml: connect checks to other hosts (`host:port`): the links of a request path
> (`tcpcheck.status` / `tcpcheck.duration`, attribute `tcpcheck.endpoint`); the Oracle listener stays the only `127.0.0.1` target.
> v0.12.0: `probes:` in answers.yaml: TCP / HTTP(S) / ping probes run by [Cloudprober](https://github.com/cloudprober/cloudprober)
> (pinned v0.14.6, sha256-checked, unit `monitoring-cloudprober`, only installed when there are probes; CAP_NET_RAW only for
> ping), scraped by the local collector: `cloudprober_total` / `_success` / `_latency` (µs) / `_resp_code` /
> `_ssl_earliest_cert_expiry_sec`, labels `probe`, `dst`, `target`. See [docs/design.md](docs/design.md#9-answers-file-no-secrets).
> v0.16.0: remote update through the agent, OFF by default. The control plane may ask a host to update
> monitoring-agent to a signed release (`update {version, id}` in the signed document); the agent only starts the root oneshot unit
> `monitoring-update` (polkit: start that unit only), which runs `monitoring-agent self-update`: it re-verifies the request as root
> with the key pinned in `answers.yaml`, applies the host owner's policy (`agent.update: {allow, downgrade, window}`, read
> from `answers.yaml` only), downloads the release from this repository only, checks `SHA256SUMS.sig` with the release
> key embedded in monitoring-agent (the same check as `get.sh`), keeps `bin/monitoring-agent.before-<version>`, then runs the new `update`;
> the old binary goes back when the new one fails. `apply` / `update` / `self-update` never run at the same time
> (`<prefix>/.monitoring.lock`). See [docs/design.md](docs/design.md#17-agent-v0130-probe-lists-from-a-control-plane).
> v0.23.0: collector overlays from the control plane, OFF by default (`answers.yaml agent.site.allow`). Only a fixed
> catalog: processors `filter` / `transform` / `tail_sampling` and the processor lists of pipelines (no receivers,
> exporters, extensions, no `${...}`), checked by the agent and again by root; installed as `config/site.d/cp-*.yaml`
> through `monitoring-agent update` (plan, smoke run, apply, automatic rollback). `plan` / `apply` keep these files.
> See [docs/design.md](docs/design.md#17-agent-v0130-probe-lists-from-a-control-plane).
> v0.29.0: disk scan, OFF by default (`answers.yaml agent.disk_scan: {allow, exclude}`): the biggest folders and files
> of each local disk, like `du -x`, for the control plane. A read-only oneshot unit `monitoring-diskscan` (user
> monitoring-agent + `CAP_DAC_READ_SEARCH` only, no network, idle IO, 10 min) started by the agent daily, when a disk is
> >= 85 % full, or on a signed request that carries only an id. It never opens a file. See
> [docs/design.md](docs/design.md#disk-scan-v0290).
> v0.32.0: service re-scan, OFF by default (`answers.yaml agent.rescan: {allow: true}`): the agent starts the oneshot
> unit `monitoring-scan` (`monitoring-agent scan`) after its start, every 15 min and on a signed console request
> (`rescan {id}`). It runs the installer's own service detection and rewrites only `inventory.json`, and only when the
> services changed (no config, unit or restart); a service installed later shows in the console without an update.
> Root uid with only `CAP_DAC_READ_SEARCH` + `CAP_SYS_PTRACE` (ptrace calls blocked), no network. The inventory reports
> `rescan_allowed` and `services_at` (the time of the last completed scan, also when nothing changed). See [docs/design.md](docs/design.md#service-re-scan-v0320).
> v0.33.0: switch a found service on from the control plane, OFF by default (`answers.yaml agent.services_edit:
> {allow: true}`). Only Redis and nginx (a fixed list); the signed `services {revision, set}` becomes
> `config/services.cp.yaml` through `monitoring-agent update` (smoke run, automatic rollback) after root checked that
> the service answers on 127.0.0.1. Answers win: `services.<kind>.locked: true` = never by the control plane;
> `enabled: true` = on anyway; absent or `enabled: false` without `locked` may be switched on. New answers keys:
> `services.redis.port`, `services.nginx {enabled, port, status_path}` (nginx `stub_status`, new collector receiver
> `nginx`, off unless enabled), `services.<kind>.locked`. The inventory reports `services_edit` and `services_cp`. See
> [docs/design.md](docs/design.md#switch-a-service-on-v0330-off-by-default).
> v0.34.0: Docker containers, OFF by default (`answers.yaml agent.docker: {allow: true}`), without the Docker socket
> or group. The service scan (root, read-only) reads `/var/lib/docker/containers/*/config.v2.json` into a `docker`
> section of `inventory.json` (name, image, state, exit code, health, restarts, compose project / service / folder; no
> environment, command or mounts; at most 300 containers). The agent reads the cgroup v2 files of each container every
> 60 s and serves CPU and memory on `127.0.0.1:9479/metrics` (`docker_container_cpu_seconds_total`,
> `docker_container_memory_bytes`, `docker_container_memory_limit_bytes`), which the collector scrapes when host.env has
> `DOCKER_MON=on`. The inventory reports `docker_allowed`. See [docs/design.md](docs/design.md#docker-containers-v0340-off-by-default).
> v0.35.0: agent settings from the console, OFF by default. The host owner writes once which `agent.<key>.allow`
> switches the console may set (`answers.yaml agent.settings: {allow: [disk_scan, rescan, docker, services_edit,
> allow_edit]}`; new hosts: `monitoring-agent install --console URL --token-stdin --settings-allow disk_scan,rescan`).
> The signed `settings {revision, set {key: bool}}` becomes `config/settings.cp.yaml` through `monitoring-agent update`
> (units, polkit rule, generator gates; smoke run, automatic rollback). Answers win: a switch written in answers.yaml
> (pinned, also `allow: false`) is never set by the console, and a set naming it, an unknown key or a key outside the
> list is refused whole. The inventory reports `settings_edit`, `settings_pinned`, `settings_cp`, and the switches it
> already reports are now the effective values. Needs the control plane to send `settings` only to v0.35.0+ agents. See
> [docs/design.md](docs/design.md#agent-settings-from-the-console-v0350-off-by-default).
> v0.36.0: agent settings WITH VALUES. Three more consent keys, each a group the console sets as a whole: `checks`
> (`checks.http[]` + `checks.tcp[]`), `oracle` (`services.oracle.{service, user, capacity, capacity_pdbs}`), `tomcat`
> (`services.tomcat.{logs, time_zone, login_path}`). The signed `settings` gains `values`; the effective answers
> (answers + values) must pass the normal answers validation, else the whole set is refused. A group the answers
> write themselves is pinned. The inventory reports `settings_cp.values` and `settings_values` (the effective values);
> the bootstrap request carries the installer `version`. See
> [docs/design.md](docs/design.md#agent-settings-with-values-v0360).
> v0.39.0: unit watch. The agent reads `monitoring-collector` / `monitoring-prober` every poll (`systemctl show`, no
> root). After a stop it starts the new root oneshot `monitoring-whostop` once (`monitoring-agent who-stopped`: the
> journal with fixed filters around the stop: sudo / polkit line, systemd-logind session, sshd "Accepted" line; writes
> only the parsed fields to `agent/unitstop.json`; the agent itself stays out of the `systemd-journal` group). A unit
> down longer than `answers.yaml agent.autostart_after` (Go duration 1m..24h, default `10m`, `0` = never) is started
> again (polkit: verb start for these two units only), except during a maintenance window from the console, while
> the installer holds its lock, when the unit is disabled / masked, more than once per 10 min, or after 3 failed
> starts in a row. The status carries `units` (state, since, who stopped it, the last automatic start) and the
> `maintenance` echo; the inventory `autostart_after`. The signed document may carry `maintenance {until, reason,
> by}` (until <= 7 days ahead). **The control plane must send `maintenance` only to agents >= v0.39.0**: older agents
> reject a document with an unknown field. See [docs/unit-watch.md](docs/unit-watch.md).
> v0.38.1: `monitoring_self` drops known harmless noise seen on the first hosts (oracledb RDS / OCI hosting probe, an
> older systemd's "Unknown lvalue", the prober's disk usage of container overlay mounts, the `update` plan diff and its
> "DONE: 0 failure(s)" line). See [docs/self-log-stream.md](docs/self-log-stream.md#dropped-on-purpose).
> v0.38.0: the monitoring programs' own warn / error lines go to a new log stream `monitoring_self` (journal receiver
> `journald/self`, `config/journal.yaml`): the units `monitoring-collector` / `-prober` / `-agent` / `-update` / `-scan` /
> `-diskscan` only; levels read from the text (they all log at journald priority 6); attributes `log_type: self`, `unit`,
> `kind` (`read_error` | `db_error` | `scrape_error` | `export_drop` | `other`) and the severity. Secrets (URL passwords,
> `password=` / `pwd=` / token, `Authorization`, `Bearer`) are masked before the exporter queue; exporter retry and
> queue-full lines are dropped. A collector that cannot read a log file can now be alerted on. See
> [docs/self-log-stream.md](docs/self-log-stream.md).
> v0.37.1: a root job from the console (update, overlays, allowlist, services, settings) waits up to 5 minutes for the
> installation lock instead of refusing at once when a short run (the periodic re-scan, the disk scan, an `apply`) holds it.
> v0.37.0: sealed passwords from the console. Consent keys `oracle_password` and `redis_password`. Root makes an X25519
> key pair at install / update (`secrets/settings.key` root 600, `config/settings.pub`); the inventory reports
> `settings_seal_key`, `settings_passwords` (`set` / `not set`) and `settings_cp.passwords` (`{key: id}`). The console
> seals a password to the host key (X25519 + SHA-256 + AES-256-GCM, the key name bound in the AAD) and sends
> `settings.passwords {key: {id, sealed}}`; only root opens it, writes `secrets/collector.env` (backup first, restored
> on rollback) and runs `update --restart`. The value is never stored outside collector.env and never printed. See
> [docs/design.md](docs/design.md#sealed-passwords-from-the-console-v0370).
> v0.21.1: an older collector user (e.g. from the collector's own package, home /home/otelcol-contrib) is moved
> too (it is the recorded user or owns data/), but kept: it only loses the ACL entries and groups the installer gave it.
> v0.21.0: the Unix users follow the standard: `monitoring` (collector + prober, was `otelcol-contrib`) and
> `monitoring-agent`. `apply --start` / `update` create them, give them the same groups and log ACLs
> (checked with a real read), move the owners of `data/` and `agent/`, then, only after the units run, remove the old
> users (their ACL entries and group memberships first). A failed start puts the old users and owners back. The
> leftovers of older layouts (bin/otelcol-contrib, bin/cloudprober, the old helper data) are removed
> after a successful start.
> v0.20.0: one naming standard, everything that runs is `monitoring-*`: the installer / agent binary is
> `monitoring-agent`,
> the prober `monitoring-prober` (Cloudprober: unit, `bin/monitoring-prober`, `config/prober/prober.cfg` +
> `targets-*.json`), `state.json`, `.monitoring.lock`, polkit `50-monitoring-agent.rules`,
> release assets `monitoring-agent-linux-*`, `keys/release.pub`,
> `MONITORING_VERSION` for get.sh. An update switches a host and keeps the old
> names for a rollback. Metric and stream names do not change. The Unix users followed in v0.21.0.
> v0.19.0: the installer sets up `monitoring-collector` (same signed release, checked with the release key in it; "up to date" =
> sha256, not the version) instead of `otelcol-contrib` + the helper units netconn / procs / kmsg / sshd: built-in
> receivers `netconn` and `procs`, kernel warnings + SSH logins from the journal (`config/journal.yaml`: fixed filters,
> only the message leaves the receiver, unknown SSH user names masked before the disk queue, also names with spaces
> that the old helper let through). The collector unit is `monitoring-collector` and the ONLY unit with the group
> `systemd-journal`. `apply --start` / `update` switch an existing host (old units stopped, disabled, unlinked; a failed
> start links and starts them again). `--collector-file FILE` installs a local build (CI, hosts without internet).
> v0.28.1: the agent unit allows AF_NETLINK (read only: the unit has no capabilities), so v0.28.0's addresses arrive
> (v0.28.0 sent none: the sandbox refused the interface list).
> v0.28.0: the inventory also carries the host's own IP addresses (`addresses`: kind private | public, address,
> interface; up interfaces only, no loopback, link-local or container bridges such as docker / veth / cni; IPv4 first,
> at most 16), read at each poll and sent when they change, so the control plane knows where peers reach the host.
> v0.15.0: `<prefix>/inventory.json` = the services the scan found (ids, ports, Oracle SIDs, Tomcat context paths, bind
> addresses; no paths, no environment), written by plan / apply / update; the agent sends it with its versions at start and
> when it changes (`POST v1/inventory`). An update that only changes VERSION / inventory.json does not restart anything.
> v0.14.0: probes may carry `path: private | public | other` (label `path` in the metrics: mesh per address); ping =
> one probe per target (a ping of an unresolvable name lost its `target` label); the agent retries once quickly after
> the first 401; backup / rollback keep owner, setgid and file modes (agent directory after a rollback).
> v0.13.0: `monitoring-agent agent`: a control plane changes a host's PROBES online (signed lists, long poll, outbound only, no open
> port). Data only (no commands, no paths), its own user without root (polkit: may restart Cloudprober only),
> allowlist owned by the host (`agent.allow` + project template `--agent-allow FILE`), `cloudprober --configtest` before
> every change. Enrol once: `sudo monitoring-agent agent enrol --token-stdin`. Cloudprober files moved to `config/cloudprober/`.
> See [docs/design.md](docs/design.md#17-agent-v0130-probe-lists-from-a-control-plane).

## What it does

```bash
curl -fsSL https://github.com/NABIXcorp/auto-mon-collector/releases/latest/download/get.sh | sudo bash
```

1. **Detect**: listening ports, processes, systemd units and known log files (Oracle, Tomcat, Redis, Caddy,
   then PostgreSQL, MySQL, nginx, Docker).
2. **Propose**: what it found and what it would monitor. You confirm.
3. **Ask**: only what it cannot find out: backend endpoint, credentials (typed hidden).
4. **Generate + validate**: the collector configuration, checked with the real collector binary and a short
   test run.
5. **Apply**: only after you say yes. Backup first, rollback on failure.

Data goes over OTLP to any backend (OpenObserve first).

Log streams from the base config: `tomcat`, `oracle` (+ `oracle_sessions`, `oracle_capacity`, `oracle_sql`), `netconn`,
`processes`, `kernel`, `ssh`, and `monitoring_self` (the programs' own warn / error lines, v0.38.0).

## Update an installed host

```bash
curl -fsSL https://github.com/NABIXcorp/auto-mon-collector/releases/latest/download/get.sh | sudo bash -s -- update
```

No files to copy: `update` uses what the last install left on the host (`/opt/monitoring/answers.yaml`, the
installed `config/site.d/`), scans again, plans (validate + test run) and applies + restarts only when something
changes (backup first, automatic rollback); a new installer with an identical configuration only writes `VERSION`
(no restart). `update --plan` stops after the plan. To change answers or the site
overlay use `plan` / `apply --answers FILE [--site-dir DIR]` as before (without `--site-dir` the installed
overlays and without `--agent-allow` the installed allowlist are kept; `none` removes them).

## Verify instead of trusting

`get.sh` checks an ECDSA P-256 signature over `SHA256SUMS` (public key: [keys/release.pub](keys/release.pub),
also embedded in `get.sh`) and the binary's sha256 before it runs anything; without `openssl` it stops. The same
signed `SHA256SUMS` also lists `monitoring-collector-linux-amd64` / `-arm64` (the collector installed since v0.19.0;
monitoring-agent checks the signature and the sha256 itself before it installs it). To read it first:

```bash
curl -fsSLO https://github.com/NABIXcorp/auto-mon-collector/releases/latest/download/get.sh
less get.sh && sudo bash get.sh            # MONITORING_VERSION=v0.23.1 pins a release
```

## Principles

- Every run starts as a read-only plan. Nothing changes without an explicit yes.
- Secrets are never shown, logged, passed on the command line or put in a URL.
- The collector runs as its own user with read access to single files only.
- Every value has a sensible default: a normal install is Enter, Enter, password.
- The same answers file installs the same configuration without questions (`--answers … --yes`).

## Try it now (build from source, as root)

```bash
sudo monitoring-agent detect                       # read-only: what runs on this host
sudo monitoring-agent                              # asks what a scan cannot know, then a full plan; "Apply now?" at the end
sudo monitoring-agent plan --answers answers.yaml  # the same without questions (automation), see examples/app-host
sudo monitoring-agent update                       # new release: saved answers + installed site.d, restart only on changes
sudo monitoring-agent uninstall                    # check mode; --yes removes (secrets / data / user kept unless --purge*)
```

Secrets (backend auth header, database password) are typed hidden or come from
`/opt/monitoring/secrets/collector.env` (root 600); they are never shown, logged or stored in `answers.yaml`.

## Building

```bash
go test ./...
CGO_ENABLED=0 go build -o monitoring-agent ./cmd/monitoring-agent
./monitoring-agent version
```

## License

[Apache-2.0](LICENSE). Security issues: see [SECURITY.md](SECURITY.md).

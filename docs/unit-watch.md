# Unit watch (v0.39.0): who stopped the collector, and starting it again

## The problem

Someone logs in as root and runs `sudo systemctl stop monitoring-collector`. The collector stays down; the backend
only sees "no data". Nobody can tell a hand stop from a dead host, nor who did it.

## What the agent does now

Every poll (about once a minute; longer while the control plane is unreachable, up to the agent's back-off of
5 min) the agent reads two units, `monitoring-collector` and `monitoring-prober` (a fixed list in
`internal/unitwatch`), with `systemctl show` as its own user (no root, no new rights):
`ActiveState`, `SubState`, `UnitFileState`, `Result` and the enter / exit times (printed with `TZ=UTC LC_ALL=C`, so
every systemd version from CentOS 8's 239 up parses the same; no `--timestamp=unix`). A unit that is not installed
(no prober on the host) is left out.

1. **Who stopped it.** For each new stop of a unit that is `inactive` (a stop; `failed` is a crash and gets no
   lookup) the agent starts the root oneshot `monitoring-whostop` once (state in `agent/unitwatch.json`: the stop
   time it asked for). Root runs `monitoring-agent who-stopped` and writes `agent/unitstop.json`; the agent reads it
   at the next poll and keeps the answer for that stop.
2. **Start it again.** A unit `inactive` or `failed` for longer than `agent.autostart_after` (answers.yaml, Go
   duration from `1m` to `24h`, default `10m`, `0` = never) is started with `systemctl start <unit>` (polkit: verb
   start, these two units only). Not when:
   - the last signed document carries an active maintenance window (`maintenance.until` in the future),
   - an apply / update / self-update holds the install lock (`.monitoring.lock`, seen through `/proc/locks`: the agent
     cannot open the root 600 file but may stat it) or the root job unit `monitoring-update` runs: the installer
     stops and starts units itself,
   - the unit is disabled or masked (`systemctl disable --now` / `mask` = meant to stay down),
   - it tried less than 10 min ago (one start per unit per 10 min),
   - 3 starts in a row failed (a start whose unit goes down again within 5 min counts as failed). The count resets
     when the unit changes state by someone else (started or stopped by hand) or stays up for 5 min.
3. **Report.** A change of the units (or of the maintenance echo) is sent at once as a status that repeats the
   applied revision with result `applied`; every other status carries the units too. Shape:

   ```json
   "units": [{"name": "monitoring-collector", "active": "inactive", "since": 1796000000,
              "stop": {"at": 1795999998, "by": "root", "via": "sudo", "tty": "pts/0", "from": "192.0.2.10",
                       "auth": "password", "command": "/bin/systemctl stop monitoring-collector"},
              "autostart": {"at": 1796000600, "result": "ok", "detail": "started after 10m0s inactive"}}],
   "maintenance": {"until": 1796010000, "reason": "disk swap", "by": "ops"}
   ```

   `active`: active | inactive | failed | activating | deactivating. `stop` while the unit is inactive after that stop,
   and for 24 h after it. `via`: `sudo` (a sudo line whose COMMAND stops the unit), `direct` (a polkit line: a user
   without sudo authenticated for `systemctl`), `unknown` (no such line: root ran `systemctl` itself, a `kill`, a
   restart of the box). With `unknown`, `stop.sessions` lists the logins open at the stop time (newest first, at most
   10: `{"id","user","at","from","auth"}`); when exactly one was open, `by` / `from` / `auth` are that login's (still
   `via: unknown`: it is a guess). `auth`: password (also keyboard-interactive) | publickey | "" (other / unknown).
   `autostart` = the last attempt (`ok` | `failed`) or why none was made (`held`: maintenance, installer, off,
   disabled / masked, 3 failures). `maintenance` = the echo of the running window. The inventory carries
   `autostart_after` (seconds; 0 = off).

## The maintenance window (signed document)

`"maintenance": {"until": <unix>, "reason": "<= 200 characters", "by": "<= 64 characters"}`, checked like every
field: `until` in the future and at most 7 days ahead, no control characters; anything else rejects the whole
document (the previous one stays). The document is complete: the next one without `maintenance` ends the window
early. The agent keeps the window of the last applied document in `agent/state.json`, so a restart does not end it.

**Compatibility:** an agent before v0.39.0 rejects a document with `maintenance` (unknown field). The control plane
must send it only to agents that report `monitoring-agent` >= v0.39.0 (or `autostart_after` in the inventory).

## What the root oneshot reads and writes (threat model)

`monitoring-agent who-stopped` takes NO input from the agent (only `--prefix`, fixed in the unit). It:

- runs `systemctl show` for the two fixed units (stop times come from systemd, not from the agent);
- runs `journalctl -o json` with fixed identifiers and times only (no free-text pattern, `-n 20000`, at most 16 MB
  read per query, messages cut at 2 KB):
  - `SYSLOG_IDENTIFIER=sudo|polkitd|systemd` from 180 s before the unit left `active` to 5 s after the stop:
    the systemd "Stopping <unit>" line, sudo lines `user : TTY=... ; PWD=... ; USER=... ; COMMAND=...` (a line with a
    reason before `TTY=`, e.g. a wrong password, ran nothing and is ignored), polkit "Operator of unix-session:N
    successfully authenticated ... [systemctl stop <unit>] (owned by unix-user:U)". The command must name the unit
    (or a glob that matches it) and a verb stop / kill / mask / disable;
  - `SYSLOG_IDENTIFIER=systemd-logind` for 7 days before the stop: "New session N of user U." / "Removed session N.";
    the sudo line's `_AUDIT_SESSION` names the session (else the user's latest login before the stop);
  - `SYSLOG_IDENTIFIER=sshd|sshd-session|sshd-auth` for 60 s before each such session: "Accepted <method> for <user>
    from <address> port ...". Without logind records: the user's latest SSH login within a day;
- writes ONLY `<prefix>/agent/unitstop.json` (<= 64 KB): name, stop time and the parsed fields above, each capped
  (user 64, tty 32, address 64, command 256 bytes, control characters removed, enums enforced). Never a whole log
  line, never other users' sessions beyond the 10 open at the stop time. Written as a new file with a random name
  (`O_EXCL`) and renamed over the old one: a link the agent user put there is replaced, never followed. Mode 644 in
  the agent's 700 directory.

Unit hardening: root uid (it must read the journal), `CapabilityBoundingSet=CAP_DAC_OVERRIDE` only (to write into
the agent's directory, which is `monitoring-agent` 700; reading the journal needs no capability as root, the journal
files are root's), `NoNewPrivileges`, `ProtectSystem=strict` with `ReadWritePaths=<prefix>/agent` only, secrets
inaccessible, `PrivateNetwork` + `IPAddressDeny=any` + `AF_UNIX` only (D-Bus / systemd sockets), system call filter,
idle IO, 2 min timeout, never enabled. An older systemd (CentOS 8, 239) logs "Unknown lvalue" for the newer keys
(`ProtectHostname`, `ProtectClock`, `ProtectKernelLogs`) and ignores them, like for the other units.

**Why not give the agent the `systemd-journal` group?** The agent is the network-facing process (it talks to the
control plane every minute). With that group a bug in it would expose every log line of the host (other services'
messages, tokens that programs log, users' commands). Instead the journal is read only by a short root process
whose inputs are fixed and whose output is a few parsed fields. A same-uid helper with the group would not do: on
hosts with `kernel.yama.ptrace_scope = 0` the agent could ptrace it (the kernel checks uid / gid, not supplementary
groups).

**What the agent may do now that it could not before:** start (only `start`, never stop / kill / mask / disable)
`monitoring-collector.service`, `monitoring-prober.service` and `monitoring-whostop.service` (polkit rule
`50-monitoring-agent.rules`). A compromised agent could at most start the monitoring units early or start the lookup
again (it only rewrites `unitstop.json`).

## Limits

- The lookup only sees what the journal kept (volatile journald after a reboot, rotation, `ForwardToSyslog` only).
  Then the answer is `unknown`, nothing invented.
- `sudo -i` / `sudo su -` then `systemctl stop`: no sudo line names the unit, so `unknown` with the open logins.
- Logins older than 7 days are not listed.
- A stop is noticed at the next poll (about a minute; up to 5 min while the control plane is down). The start
  happens on the poll after `autostart_after`, so a few minutes late at most.

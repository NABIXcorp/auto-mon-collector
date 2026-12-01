# Self log stream `monitoring_self` (v0.38.0)

## Problem

When the collector cannot read a log file (the application restarted as another user, a rotated file has a new owner,
the directory is gone) it writes one warning to its own journal and nothing else. Nobody sees it. The same holds for
the other programs of the installation.

## What ships

Receiver `journald/self` (in `config/journal.yaml`, the fragment that already reads the kernel and sshd lines) reads
the journal of exactly these units: `monitoring-collector`, `monitoring-prober`, `monitoring-agent`,
`monitoring-update`, `monitoring-scan`, `monitoring-diskscan`. Pipeline `logs/self` (in `config/config.yaml`):

    journald/self -> transform/self (masking, FIRST) -> resource_detection -> batch -> otlp_http/openobserve_self

Stream name (header `stream-name`): **`monitoring_self`**. Same disk queue and 1 h retry as the other streams.
The unit `monitoring-collector` already has the `systemd-journal` group, nothing else changes on the host.

### Record

| Field | Value |
|---|---|
| body | the journal `MESSAGE` only, masked, at most 4000 characters (all other journald fields are dropped, as for `kernel` / `ssh`) |
| severity (text) | `warn`, `error` or `fatal` |
| `attributes.log_type` | `self` |
| `attributes.unit` | short unit name, e.g. `monitoring-collector` |
| `attributes.kind` | `read_error`, `db_error`, `scrape_error`, `export_drop`, `other` (later rules win: `export_drop` > `db_error` > `scrape_error` > `read_error`) |

Resource attributes (host name, project ...) come from `resource_detection` as on every other stream.

### Which lines are kept

The collector writes its logs (zap console format, stderr) with journald priority 6 for every level, so the priority
cannot filter. The level is read from the text:

- collector: `<time> <TAB> warn|error|dpanic|panic|fatal <TAB> <caller> <TAB> <message> <TAB> {json}`;
- prober (Cloudprober, `--logfmt=text`): `level=WARN|ERROR|FATAL`, or glog style `W0102 ...` / `E...` / `F...`;
- Go runtime: `panic: ...`, `fatal error: ...` (fatal);
- agent, update, scan, diskscan write `agent: ...` lines without a level: a line is kept (warn) only when it talks about
  a failure (error, failed, refused, denied, cannot, unable, timeout, invalid, no such);
- every unit: journald priority 4 / 3 / 0-2 when a program sets one (warn / error / fatal).

Info lines never leave. A collector line that only contains the word "failed" without a level token is not kept.

### Dropped on purpose

- `Exporting failed. Will retry the request after interval.` (an info line in this core version, dropped by the level
  filter anyway; the explicit rule keeps it out if the level ever changes) and `Exporting failed. Rejecting data.`
  (queue full): the backend being down is alerted elsewhere (the host stops sending data), and these lines repeat
  every few seconds.
- Every line that contains `openobserve_self`: lines about the self exporter itself.
- Known harmless noise (v0.38.1, seen on the first two hosts): the oracledb receiver's "failed to probe RDS / OCI
  hosting" warning (every start); an older systemd's "Unknown lvalue ... in section" about a hardening key of our units
  (journald logs it under `init.scope`, every few minutes); the prober's "Error getting disk usage for" container
  overlay mounts (`/var/lib/docker`, `/var/lib/containers`, `/run`); the plan diff lines and the "DONE: 0 failure(s)"
  summary that `update` prints (the agent-family failure-word match caught them). systemd's own lines about a failed
  unit ("Main process exited ... FAILURE", "Failed with result") are kept.
- Kept: `Exporting failed. Dropping data.` (the retries ran out, data is lost): `kind = export_drop`.

### Feedback loop

A line is sent by an exporter; a failing exporter writes a line; that line is read again. Three facts stop the
multiplication:

1. The per-send retry and queue-full lines are dropped, so an outage does not produce a flow of lines.
2. The only line a failing exporter writes after the 1 h of retries is one "Dropping data" per dropped batch. For the
   self exporter that line names the exporter (`otelcol.component.id` = `otlp_http/openobserve_self`) and is dropped
   by the `openobserve_self` rule, so a failing self export cannot feed itself. The exporter id must keep that name;
   `assets/embed_test.go` checks it.
3. "Dropping data" lines of the OTHER exporters are queued once on the self queue and sent when the backend is back;
   a batch of k such lines that is dropped again produces one line, never more than it consumed.

Not covered: if a line is stuck on the disk queue for longer than the retry time, it is lost silently (same as every
other stream).

## Masking

`transform/self` is the FIRST processor of the pipeline. The receiver and the processors run in memory; only the
exporter queue writes to disk, so a secret never reaches disk or network (same reasoning as `transform/sshd`).
Rules, applied in this order:

1. `scheme://user:password@host` becomes `scheme://user:***@host`;
2. `password=` / `passwd=` / `pwd=` / `secret=` / `token=` / `api_key=` / `access_key=` (also `: ` and JSON forms,
   escaped quotes included) up to a space, `;`, `&` or quote becomes `***`;
3. `Authorization: <anything>` (incl. `Basic xxx`, `Bearer xxx`) becomes `Authorization: ***`;
4. a bare `Basic xxx` / `Bearer xxx` (8+ token characters) becomes `Basic ***` / `Bearer ***`;
5. the body is cut to 4000 characters.

Known limit: a password in the Oracle form `user/password@host` without a scheme and without a `password=` key is not
recognised; the programs do not log it, and it is the reason masking is a safety net and not the access control. The
access control is the fixed unit filter and the "body only" rule.

## Limits worth knowing

- The stanza file reader logs a path it cannot read ONCE per file per collector start (`Failed to open file -
  unreadable`, level error), and a path it cannot find on every poll (`Failed to open file`). A glob that matches no
  file at all, or a missing directory, is only a debug line in this core version: it is not visible here. After a
  permission change the alert fires once; a restart of the collector repeats it if the problem remains.
- `kind = read_error` is a text match: the stanza messages `Failed to open file`, `Failed to create reader`,
  `failed to stat` / `seek` / `decode`, anything containing `permission denied` / `no such file or directory`, the
  caller `fileconsumer/...` and the component id `file_log...`.

## Tests

`collector/test/journal` (golden files `testdata/self.jsonl` -> `testdata/self.golden`): level filter for collector,
prober, agent, update lines; kind mapping; retry / rejecting / self-exporter drops; masking cases; the attribute
allowlist. `assets/embed_test.go` checks the pipeline order and the exporter name. CI also validates the fragment in
the real binary (`collector/testdata/journal-pipelines.yaml`).

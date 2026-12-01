// Package assets holds the files monitoring-agent installs on every host: the base collector configuration, the journal fragment
// and the systemd unit templates. They are embedded in the binary, so a release is one file.
package assets

import (
	"bytes"
	"embed"
	"text/template"
)

//go:embed config/config.yaml config/journal.yaml systemd/*.tmpl polkit/50-monitoring-agent.rules
var files embed.FS

// BaseConfig is config/config.yaml (identical on every host).
func BaseConfig() []byte { return mustRead("config/config.yaml") }

// JournalConfig is config/journal.yaml (v0.19.0): kernel warnings + sshd logins from the journal, a byte-for-byte
// copy of collector/config/journal.yaml (tested there with golden files; TestJournalConfigIsTheTestedOne).
func JournalConfig() []byte { return mustRead("config/journal.yaml") }

// UnitData fills the systemd unit templates.
type UnitData struct {
	Prefix      string   // install root, e.g. /opt/monitoring
	User        string   // collector + prober user (v0.21.0: monitoring; before otelcol-contrib)
	AgentUser   string   // agent user (monitoring-agent)
	SiteConfigs []string // extra --config files (site.d overlay), absolute paths
	Ping        bool     // monitoring-prober: ping probes need CAP_NET_RAW
}

// Unit renders systemd/<name>.service.tmpl.
func Unit(name string, d UnitData) ([]byte, error) {
	if d.AgentUser == "" {
		d.AgentUser = "monitoring-agent"
	}
	t, err := template.New(name).Option("missingkey=error").Parse(string(mustRead("systemd/" + name + ".service.tmpl")))
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, d); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// UnitNames are the systemd units monitoring-agent manages, in start order.
var UnitNames = []string{"monitoring-collector"}

// LegacyUnits: units of older layouts (before v0.19.0: otelcol-contrib + the four helper units with bash scripts in
// <prefix>/netconn; before v0.20.0: monitoring-cloudprober). An apply stops, disables and unlinks them; a rollback
// brings them back.
var LegacyUnits = []string{"monitoring-otelcol", "monitoring-netconn", "monitoring-kmsg", "monitoring-procs", "monitoring-sshd",
	"monitoring-cloudprober"} // v0.20.0: the prober unit is monitoring-prober

// LegacyScripts are the helper scripts of LegacyUnits (removed by an apply, restored by a rollback).
var LegacyScripts = []string{"netconn/otel-netconn.sh", "netconn/otel-kmsg.sh", "netconn/otel-procs.sh", "netconn/otel-sshd.sh"}

// ProbeUnit (v0.12.0) is the prober (Cloudprober) unit: managed only when the answers have probes (or an agent).
// v0.20.0: monitoring-prober (before: monitoring-cloudprober, see LegacyUnits).
const ProbeUnit = "monitoring-prober"

// AgentUnit (v0.13.0) is the agent (`monitoring-agent agent run`): managed only when the answers have an agent section.
const AgentUnit = "monitoring-agent"

// UpdateUnit (v0.16.0) is the root oneshot `monitoring-agent self-update`, started by the agent (polkit: start only). Managed
// with the agent; linked but never enabled, restarted or checked by apply.
const UpdateUnit = "monitoring-update"

// DiskScanUnit (v0.29.0) is the read-only oneshot `monitoring-agent disk-scan` (user monitoring-agent +
// CAP_DAC_READ_SEARCH), started by the agent (polkit: start only). Managed with the agent when agent.disk_scan.allow;
// linked but never enabled, like UpdateUnit.
const DiskScanUnit = "monitoring-diskscan"

// ScanUnit (v0.32.0) is the oneshot `monitoring-agent scan` (root uid, only CAP_DAC_READ_SEARCH + CAP_SYS_PTRACE, no
// network): the service scan again, writes only inventory.json. Started by the agent (polkit: start only). Managed
// with the agent when agent.rescan.allow; linked but never enabled, like UpdateUnit.
const ScanUnit = "monitoring-scan"

// WhoStopUnit (v0.39.0) is the root oneshot `monitoring-agent who-stopped` (no capability but CAP_DAC_OVERRIDE, no
// network, writes only <prefix>/agent): who stopped monitoring-collector / monitoring-prober, from the journal.
// Started by the agent (polkit: start only) once per new stop. Managed with the agent; linked but never enabled.
const WhoStopUnit = "monitoring-whostop"

// AgentPolkit is the polkit rule that lets the agent restart Cloudprober and start the self-update unit (only those
// units, only those verbs).
func AgentPolkit() []byte { return mustRead("polkit/50-monitoring-agent.rules") }

func mustRead(p string) []byte {
	b, err := files.ReadFile(p)
	if err != nil {
		panic("embedded asset missing: " + p) // build error, caught by tests
	}
	return b
}

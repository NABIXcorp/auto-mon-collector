package engine

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NABIXcorp/auto-mon-collector/internal/cloudprober"
)

func withAgent(t *testing.T, h host, template bool) Desired {
	d := withProbes(false)
	bin := filepath.Join(t.TempDir(), "agent-bin")
	if err := os.WriteFile(bin, []byte("AGENT-BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	d.Agent = &Agent{Binary: bin}
	if template {
		d.Agent.AllowTemplate = []byte("domains: [\"*.example.com\"]\n")
	}
	h.write("/etc/polkit-1/rules.d/.keep", "", 0o644)
	return d
}

func agentHost(t *testing.T) host {
	h := smokeHost(t)
	h.write("/etc/passwd", h.read("/etc/passwd")+"monitoring-agent:x:989:989::/opt/monitoring/agent:/sbin/nologin\n", 0o644)
	return h
}

func TestAgentCheckMode(t *testing.T) {
	h := smokeHost(t) // no monitoring-agent user yet
	r := &fakeRunner{readable: true}
	res, out := runWith(t, h, r, false, false, true, false, withAgent(t, h, true))
	if res.Failures != 0 {
		t.Fatalf("check failed:\n%s", out)
	}
	for _, want := range []string{"would: useradd --system --user-group --no-create-home --home-dir /opt/monitoring/agent",
		"4c. agent: binary + polkit rule", "would: install /opt/monitoring/bin/monitoring-agent", "would: write " + PolkitRule,
		"NEW    systemd/monitoring-agent.service", "NEW    config/agent-allow.yaml"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, c := range r.cmds {
		if strings.Contains(c, "validate") && strings.Contains(c, "agent-allow") {
			t.Errorf("the allowlist template was given to otelcol validate: %s", c)
		}
	}
	if _, err := os.Stat(filepath.Join(h.root, filepath.FromSlash(PolkitRule))); err == nil {
		t.Error("check mode wrote the polkit rule")
	}
}

func TestAgentWithoutPolkitWarns(t *testing.T) {
	h := agentHost(t)
	d := withAgent(t, h, false)
	os.RemoveAll(filepath.Join(h.root, "etc/polkit-1"))
	r := &fakeRunner{readable: true}
	res, out := runWith(t, h, r, false, false, true, false, d)
	if res.Warnings == 0 || !strings.Contains(out, "polkit not installed") {
		t.Errorf("missing polkit not reported:\n%s", out)
	}
}

func TestAgentApplyThenRemove(t *testing.T) {
	needSymlinks(t)
	h := agentHost(t)
	// a v0.12.0 host: Cloudprober files directly in config/
	h.write("/opt/monitoring/config/cloudprober.cfg", "old\n", 0o644)
	h.write("/opt/monitoring/config/cloudprober-tcp.json", "{}\n", 0o644)
	r := &fakeRunner{readable: true}
	res, out := runWith(t, h, r, true, true, true, false, withAgent(t, h, true))
	if res.Failures != 0 {
		t.Fatalf("apply failed:\n%s", out)
	}
	for _, want := range []string{"REMOVE config/cloudprober.cfg", "REMOVE config/cloudprober-tcp.json", "monitoring-agent.service active"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if h.read("/opt/monitoring/bin/monitoring-agent") != "AGENT-BINARY" {
		t.Error("bin/monitoring-agent not installed")
	}
	if _, err := os.Lstat(filepath.Join(h.root, "opt/monitoring/bin/amc")); err == nil {
		t.Error("apply created bin/amc (the old name)")
	}
	if u := h.read("/opt/monitoring/systemd/monitoring-agent.service"); !strings.Contains(u, "User=monitoring-agent") ||
		!strings.Contains(u, "ReadWritePaths=/opt/monitoring/agent /opt/monitoring/config/prober") {
		t.Errorf("agent unit:\n%s", u)
	}
	if rule := h.read(PolkitRule); !strings.Contains(rule, `"monitoring-prober.service"`) || !strings.Contains(rule, `"restart"`) {
		t.Errorf("polkit rule:\n%s", rule)
	}
	fi, err := os.Stat(filepath.Join(h.root, "opt/monitoring/config/prober"))
	if err != nil || fi.Mode()&os.ModeSetgid == 0 || fi.Mode().Perm() != 0o775 {
		t.Errorf("config/prober mode: %v %v", fi.Mode(), err)
	}
	// v0.16.0: the self-update unit is written and linked, but never enabled, restarted or checked
	if u := h.read("/opt/monitoring/systemd/monitoring-update.service"); !strings.Contains(u, "Type=oneshot") {
		t.Errorf("update unit:\n%s", u)
	}
	if l, err := os.Readlink(filepath.Join(h.root, "etc/systemd/system/monitoring-update.service")); err != nil ||
		l != "/opt/monitoring/systemd/monitoring-update.service" {
		t.Errorf("update unit link: %q %v", l, err)
	}
	for _, c := range r.cmds {
		if strings.Contains(c, "monitoring-update") {
			t.Errorf("apply ran a command on the update unit: %s", c)
		}
	}
	if rule := h.read(PolkitRule); !strings.Contains(rule, `"monitoring-update.service"`) || !strings.Contains(rule, `"start"`) {
		t.Errorf("polkit rule:\n%s", rule)
	}
	// v0.39.0: the who-stopped unit comes with the agent: written and linked, never enabled or started by apply
	if u := h.read("/opt/monitoring/systemd/monitoring-whostop.service"); !strings.Contains(u, "who-stopped --prefix /opt/monitoring") {
		t.Errorf("who-stopped unit:\n%s", u)
	}
	if l, err := os.Readlink(filepath.Join(h.root, "etc/systemd/system/monitoring-whostop.service")); err != nil ||
		l != "/opt/monitoring/systemd/monitoring-whostop.service" {
		t.Errorf("who-stopped unit link: %q %v", l, err)
	}
	for _, c := range r.cmds {
		if strings.Contains(c, "monitoring-whostop") {
			t.Errorf("apply ran a command on the who-stopped unit: %s", c)
		}
	}
	if rule := h.read(PolkitRule); !strings.Contains(rule, `"monitoring-whostop.service"`) || !strings.Contains(rule, `"monitoring-collector.service"`) {
		t.Errorf("polkit rule:\n%s", rule)
	}
	st := h.read("/opt/monitoring/" + StateFile)
	for _, want := range []string{"monitoring-agent.service", "monitoring-update.service", "monitoring-whostop.service", PolkitRule} {
		if !strings.Contains(st, want) {
			t.Errorf("state lacks %s:\n%s", want, st)
		}
	}
	// a plan right after: nothing to do
	r1 := &fakeRunner{readable: true, probeVersion: "v" + cloudprober.Version}
	_, out = runWith(t, h, r1, false, false, false, false, withAgent(t, h, true))
	for _, bad := range []string{"CHANGE ", "NEW    ", "REMOVE ", "would: install /opt/monitoring/bin/monitoring-agent", "would: write " + PolkitRule, "would: chmod"} {
		if strings.Contains(out, bad) {
			t.Errorf("plan after apply not clean (%q):\n%s", bad, out)
		}
	}

	// agent removed from the answers: unit stopped + unlinked, its files and the polkit rule gone
	r2 := &fakeRunner{readable: true, probeVersion: "v" + cloudprober.Version}
	res, out = runWith(t, h, r2, true, true, false, false, withProbes(false))
	if res.Failures != 0 {
		t.Fatalf("second apply failed:\n%s", out)
	}
	for _, want := range []string{"REMOVE systemd/monitoring-agent.service", "REMOVE systemd/monitoring-update.service",
		"no agent: monitoring-update.service unlinked", "REMOVE config/agent-allow.yaml",
		"REMOVE systemd/monitoring-whostop.service", "no agent: monitoring-whostop.service unlinked",
		"no agent: monitoring-agent.service stopped, disabled and unlinked", "no agent: " + PolkitRule + " removed"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if _, err := os.Stat(filepath.Join(h.root, filepath.FromSlash(PolkitRule))); err == nil {
		t.Error("polkit rule left")
	}
	if _, err := os.Lstat(filepath.Join(h.root, "etc/systemd/system/monitoring-update.service")); err == nil {
		t.Error("update unit link left")
	}
	if _, err := os.Lstat(filepath.Join(h.root, "etc/systemd/system/monitoring-whostop.service")); err == nil {
		t.Error("who-stopped unit link left")
	}
	if strings.Contains(h.read("/opt/monitoring/"+StateFile), "monitoring-update") {
		t.Error("update unit still in the state")
	}
	fi, _ = os.Stat(filepath.Join(h.root, "opt/monitoring/config/prober"))
	if fi.Mode()&os.ModeSetgid != 0 || fi.Mode().Perm() != 0o755 {
		t.Errorf("config/prober not root-only again: %v", fi.Mode())
	}
}

// v0.29.0: agent.disk_scan.allow -> the disk scan unit is written and linked (never enabled or run by apply);
// switched off again -> file and link gone, the agent stays.
func TestAgentDiskScanOnThenOff(t *testing.T) {
	needSymlinks(t)
	h := agentHost(t)
	d := withAgent(t, h, false)
	d.Agent.DiskScan = true
	r := &fakeRunner{readable: true}
	res, out := runWith(t, h, r, true, true, true, false, d)
	if res.Failures != 0 {
		t.Fatalf("apply failed:\n%s", out)
	}
	if u := h.read("/opt/monitoring/systemd/monitoring-diskscan.service"); !strings.Contains(u, "AmbientCapabilities=CAP_DAC_READ_SEARCH") {
		t.Errorf("disk scan unit:\n%s", u)
	}
	if l, err := os.Readlink(filepath.Join(h.root, "etc/systemd/system/monitoring-diskscan.service")); err != nil ||
		l != "/opt/monitoring/systemd/monitoring-diskscan.service" {
		t.Errorf("disk scan unit link: %q %v", l, err)
	}
	for _, c := range r.cmds {
		if strings.Contains(c, "monitoring-diskscan") {
			t.Errorf("apply ran a command on the disk scan unit: %s", c)
		}
	}
	if rule := h.read(PolkitRule); !strings.Contains(rule, `"monitoring-diskscan.service"`) {
		t.Errorf("polkit rule:\n%s", rule)
	}
	r2 := &fakeRunner{readable: true, probeVersion: "v" + cloudprober.Version}
	res, out = runWith(t, h, r2, true, true, false, false, withAgent(t, h, false))
	if res.Failures != 0 {
		t.Fatalf("second apply failed:\n%s", out)
	}
	for _, want := range []string{"REMOVE systemd/monitoring-diskscan.service", "no disk scan: monitoring-diskscan.service unlinked"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if _, err := os.Lstat(filepath.Join(h.root, "etc/systemd/system/monitoring-diskscan.service")); err == nil {
		t.Error("disk scan unit link left")
	}
	if h.read("/opt/monitoring/bin/monitoring-agent") != "AGENT-BINARY" {
		t.Error("the agent must stay")
	}
}

// v0.32.0: agent.rescan.allow -> the service scan unit is written and linked (never enabled or run by apply);
// switched off again -> file and link gone, the agent and the disk scan unit stay.
func TestAgentRescanOnThenOff(t *testing.T) {
	needSymlinks(t)
	h := agentHost(t)
	d := withAgent(t, h, false)
	d.Agent.Rescan, d.Agent.DiskScan = true, true
	r := &fakeRunner{readable: true}
	res, out := runWith(t, h, r, true, true, true, false, d)
	if res.Failures != 0 {
		t.Fatalf("apply failed:\n%s", out)
	}
	if u := h.read("/opt/monitoring/systemd/monitoring-scan.service"); !strings.Contains(u, "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE") {
		t.Errorf("scan unit:\n%s", u)
	}
	if l, err := os.Readlink(filepath.Join(h.root, "etc/systemd/system/monitoring-scan.service")); err != nil ||
		l != "/opt/monitoring/systemd/monitoring-scan.service" {
		t.Errorf("scan unit link: %q %v", l, err)
	}
	for _, c := range r.cmds {
		if strings.Contains(c, "monitoring-scan") {
			t.Errorf("apply ran a command on the scan unit: %s", c)
		}
	}
	if !strings.Contains(out, "linked (started on demand, not enabled): monitoring-update.service monitoring-whostop.service monitoring-diskscan.service monitoring-scan.service") {
		t.Errorf("output lacks the link-only units:\n%s", out)
	}
	if rule := h.read(PolkitRule); !strings.Contains(rule, `"monitoring-scan.service"`) {
		t.Errorf("polkit rule:\n%s", rule)
	}
	if !strings.Contains(h.read("/opt/monitoring/"+StateFile), "monitoring-scan.service") {
		t.Error("scan unit not in the state (uninstall would leave it)")
	}
	d2 := withAgent(t, h, false)
	d2.Agent.DiskScan = true
	r2 := &fakeRunner{readable: true, probeVersion: "v" + cloudprober.Version}
	res, out = runWith(t, h, r2, true, true, false, false, d2)
	if res.Failures != 0 {
		t.Fatalf("second apply failed:\n%s", out)
	}
	for _, want := range []string{"REMOVE systemd/monitoring-scan.service", "no service re-scan: monitoring-scan.service unlinked"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if _, err := os.Lstat(filepath.Join(h.root, "etc/systemd/system/monitoring-scan.service")); err == nil {
		t.Error("scan unit link left")
	}
	if _, err := os.Lstat(filepath.Join(h.root, "etc/systemd/system/monitoring-diskscan.service")); err != nil {
		t.Error("disk scan unit link gone")
	}
}

func TestUninstallRemovesTheAgent(t *testing.T) {
	needSymlinks(t)
	h := agentHost(t)
	h.write("/etc/passwd", "root:x:0:0::/root:/bin/bash\nmonitoring:x:990:990::/opt/monitoring/data:/sbin/nologin\n", 0o644)
	r := &fakeRunner{readable: true}
	if res, out := runWith(t, h, r, true, false, true, false, withAgent(t, h, false)); res.Failures != 0 {
		t.Fatalf("apply: %s", out)
	}
	if !strings.Contains(h.read("/opt/monitoring/"+StateFile), `"agent_user_created": true`) {
		t.Fatalf("agent user not recorded:\n%s", h.read("/opt/monitoring/"+StateFile))
	}
	h.write("/opt/monitoring/agent/key", "SECRET\n", 0o600)
	ru := &fakeRunner{}
	res, out := uninstallRun(t, h, ru, true, UninstallOptions{})
	if res.Failures != 0 {
		t.Fatalf("%s", out)
	}
	if !ru.has("userdel monitoring-agent") {
		t.Errorf("agent user not removed: %v", ru.cmds)
	}
	for _, c := range ru.cmds {
		if strings.HasPrefix(c, "systemctl disable") && strings.Contains(c, "monitoring-update") {
			t.Errorf("never enabled, so not disabled: %s", c)
		}
	}
	for _, gone := range []string{"opt/monitoring/agent", filepath.FromSlash(PolkitRule)[1:], "etc/systemd/system/monitoring-agent.service",
		"etc/systemd/system/monitoring-update.service"} {
		if _, err := os.Lstat(filepath.Join(h.root, gone)); err == nil {
			t.Errorf("%s still there", gone)
		}
	}
}

// v019Host: a host with agent + probes on the prober layout before v0.20.0: bin/cloudprober, config/cloudprober/,
// unit monitoring-cloudprober. Also the leftovers of the product's old name: the symlink bin/amc, bin/amc.previous,
// .amc.lock and the rollback copy of the old polkit rule.
func v019Host(t *testing.T) host {
	h := agentHost(t)
	h.write("/opt/monitoring/bin/monitoring-agent", "OLD-AGENT", 0o755)
	h.write("/opt/monitoring/bin/amc.previous", "OLDER-AGENT", 0o755)
	h.write("/opt/monitoring/.amc.lock", "", 0o600)
	h.write("/etc/polkit-1/rules.d/50-amc-agent.rules.previous", "old rule\n", 0o644)
	if err := os.Symlink("monitoring-agent", filepath.Join(h.root, "opt/monitoring/bin/amc")); err != nil {
		t.Fatal(err)
	}
	h.write("/opt/monitoring/bin/cloudprober", "OLD-PROBER", 0o755)
	h.write("/opt/monitoring/config/config.yaml", "old config\n", 0o644)
	h.write("/opt/monitoring/config/cloudprober/cloudprober.cfg", "old cfg\n", 0o644)
	h.write("/opt/monitoring/config/cloudprober/cloudprober-tcp.json", "{}\n", 0o644)
	h.write("/opt/monitoring/systemd/monitoring-cloudprober.service", "old prober unit\n", 0o644)
	h.write("/opt/monitoring/state.json", `{"version":1,"prefix":"/opt/monitoring","user":"monitoring","units":["monitoring-cloudprober.service"]}`+"\n", 0o644)
	link := filepath.Join(h.root, "etc/systemd/system/monitoring-cloudprober.service")
	os.MkdirAll(filepath.Dir(link), 0o755)
	if err := os.Symlink("/opt/monitoring/systemd/monitoring-cloudprober.service", link); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestRenameToMonitoringNames(t *testing.T) {
	needSymlinks(t)
	h := v019Host(t)
	r := &fakeRunner{readable: true}
	res, out := runWith(t, h, r, true, true, true, false, withAgent(t, h, false))
	if res.Failures != 0 || res.RolledBack {
		t.Fatalf("apply failed:\n%s", out)
	}
	if h.read("/opt/monitoring/bin/monitoring-agent") != "AGENT-BINARY" {
		t.Errorf("agent binary not installed:\n%s", out)
	}
	// after a successful start the leftovers of older layouts are removed; the old link always
	for _, gone := range []string{"opt/monitoring/bin/amc", "opt/monitoring/bin/amc.previous", "opt/monitoring/.amc.lock",
		"opt/monitoring/bin/cloudprober", "etc/polkit-1/rules.d/50-amc-agent.rules.previous"} {
		if _, err := os.Lstat(filepath.Join(h.root, gone)); err == nil {
			t.Errorf("leftover %s not removed after the successful start", gone)
		}
	}
	if !strings.Contains(out, "remove old link /opt/monitoring/bin/amc") {
		t.Errorf("removal of the old link not reported:\n%s", out)
	}
	if h.read("/opt/monitoring/bin/monitoring-prober") != "PROBER" || h.read("/opt/monitoring/config/prober/targets-tcp.json") == "" {
		t.Errorf("prober not installed under the new names:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(h.root, "opt/monitoring/config/cloudprober")); err == nil {
		t.Errorf("config/cloudprober left:\n%s", out)
	}
	if linked(h, "monitoring-cloudprober.service") || !linked(h, "monitoring-prober.service") || !r.has("systemctl disable --now monitoring-cloudprober.service") {
		t.Errorf("prober unit not switched: %v", r.cmds)
	}
	if h.read("/etc/polkit-1/rules.d/50-monitoring-agent.rules") == "" {
		t.Error("polkit rule not written")
	}
	st := h.read("/opt/monitoring/state.json")
	if !strings.Contains(st, "50-monitoring-agent") || strings.Contains(st, "monitoring-cloudprober") {
		t.Errorf("state not updated: %s", st)
	}
}

func TestRenameRollbackBringsTheOldNamesBack(t *testing.T) {
	needSymlinks(t)
	h := v019Host(t)
	r := &fakeRunner{readable: true, inactive: 1}
	res, out := runWith(t, h, r, true, true, true, false, withAgent(t, h, false))
	if !res.RolledBack {
		t.Fatalf("want a rollback:\n%s", out)
	}
	if h.read("/opt/monitoring/config/cloudprober/cloudprober.cfg") != "old cfg\n" {
		t.Errorf("old prober config not back:\n%s", out)
	}
	if !linked(h, "monitoring-cloudprober.service") || linked(h, "monitoring-prober.service") {
		t.Errorf("old prober unit not linked again:\n%s", out)
	}
}

// v020Host: a host with agent + probes whose collector still runs as the OLD user otelcol-contrib (renamed in v0.21.0).
func v020Host(t *testing.T) host {
	h := smokeHost(t)
	h.write("/etc/passwd", "root:x:0:0::/root:/bin/bash\notelcol-contrib:x:990:990::/opt/monitoring/data:/sbin/nologin\n"+
		"monitoring-agent:x:989:989::/opt/monitoring/agent:/sbin/nologin\n", 0o644)
	h.write("/etc/group", "root:x:0:\ntomcat:x:992:otelcol-contrib\notelcol-contrib:x:990:\nmonitoring-agent:x:989:\n", 0o644)
	h.write("/opt/monitoring/config/config.yaml", "old config\n", 0o644)
	h.write("/opt/monitoring/data/file_storage/queue", "q", 0o640)
	h.write("/opt/monitoring/agent/key", "k", 0o600)
	h.write("/etc/polkit-1/rules.d/50-monitoring-agent.rules", "old rule\n", 0o644)
	h.write("/opt/monitoring/state.json", `{"version":1,"prefix":"/opt/monitoring","user":"otelcol-contrib","user_created":true,"acl_files":["/var/log/app/alert.log"],"acl_dirs":["/var/log/app"],"groups_added":["tomcat"],"agent_user_created":true,"polkit_rules":["/etc/polkit-1/rules.d/50-monitoring-agent.rules"]}`+"\n", 0o644)
	return h
}

// chownLog records every chown of the run: path (below the host root) -> uid.
func chownLog(h host) (map[string]int, func(string, int, int) error) {
	m := map[string]int{}
	return m, func(p string, uid, _ int) error {
		if uid >= 0 {
			m[strings.TrimPrefix(filepath.ToSlash(p), filepath.ToSlash(h.root))] = uid
		}
		return nil
	}
}

func runUsers(t *testing.T, h host, r *fakeRunner) (Result, string, map[string]int) {
	t.Helper()
	r.root = h.root
	log, chown := chownLog(h)
	var out bytes.Buffer
	res, err := Run(context.Background(), Options{Root: h.root, Apply: true, Start: true, Fetch: true, Rollback: true, Arch: "amd64",
		SkipRootCheck: true, RootUID: os.Getuid(), StartWait: time.Millisecond, Out: &out, Runner: r, Collector: fakeSource{},
		Now:   func() time.Time { return time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC) },
		Chown: chown,
		ProbeFetcher: func(_ context.Context, _, dir string) (string, error) {
			p := filepath.Join(dir, "cloudprober")
			return p, os.WriteFile(p, []byte("PROBER"), 0o755)
		},
	}, withAgent(t, h, false))
	if err != nil {
		t.Fatal(err)
	}
	return res, out.String(), log
}

func TestMoveToTheNewUsers(t *testing.T) {
	needSymlinks(t)
	h := v020Host(t)
	r := &fakeRunner{readable: true}
	res, out, chowns := runUsers(t, h, r)
	if res.Failures != 0 || res.RolledBack {
		t.Fatalf("move failed:\n%s", out)
	}
	for _, c := range []string{"useradd --system --user-group --no-create-home --home-dir /opt/monitoring/data --shell",
		"usermod -aG tomcat monitoring", // (the fake runner says "readable" to test -r, so no setfacl here)
		"runuser -u monitoring -- head -c 1 /var/log/app/alert.log",
		"setfacl -x u:otelcol-contrib /var/log/app/alert.log", "gpasswd -d otelcol-contrib tomcat",
		"userdel otelcol-contrib"} {
		if !r.has(c) {
			t.Errorf("missing %q in %v", c, r.cmds)
		}
	}
	if !strings.Contains(out, "MOVE   user otelcol-contrib -> monitoring") || !strings.Contains(out, "old user otelcol-contrib removed") {
		t.Errorf("report:\n%s", out)
	}
	newUID, _, _ := (&eng{o: Options{Root: h.root}}).lookupUser("monitoring")
	if chowns["/opt/monitoring/data/file_storage/queue"] != newUID {
		t.Errorf("owner not moved (want %d): %v", newUID, chowns)
	}
	if r.has("userdel monitoring-agent") || strings.Contains(out, "MOVE   user monitoring-agent") {
		t.Errorf("the agent user is not moved:\n%s", out)
	}
	if u := h.read("/opt/monitoring/systemd/monitoring-collector.service"); !strings.Contains(u, "User=monitoring\n") {
		t.Errorf("collector unit user:\n%s", u)
	}
	if u := h.read("/opt/monitoring/systemd/monitoring-agent.service"); !strings.Contains(u, "User=monitoring-agent\n") {
		t.Errorf("agent unit user:\n%s", u)
	}
	if !strings.Contains(h.read("/etc/polkit-1/rules.d/50-monitoring-agent.rules"), `subject.user == "monitoring-agent"`) {
		t.Error("polkit rule not for monitoring-agent")
	}
	if st := h.read("/opt/monitoring/state.json"); !strings.Contains(st, `"user": "monitoring"`) {
		t.Errorf("state user: %s", st)
	}
}

func TestMoveUsersRollback(t *testing.T) {
	needSymlinks(t)
	h := v020Host(t)
	r := &fakeRunner{readable: true, inactive: 1}
	res, out, chowns := runUsers(t, h, r)
	if !res.RolledBack {
		t.Fatalf("want a rollback:\n%s", out)
	}
	if chowns["/opt/monitoring/data/file_storage/queue"] != 990 {
		t.Errorf("old owners not back: %v", chowns)
	}
	if h.read("/etc/polkit-1/rules.d/50-monitoring-agent.rules") != "old rule\n" {
		t.Error("previous polkit rule not restored")
	}
	if r.has("userdel otelcol-contrib") || !r.has("userdel monitoring") {
		t.Errorf("rollback must keep the old users and remove the new ones: %v", r.cmds)
	}
	if st := h.read("/opt/monitoring/state.json"); !strings.Contains(st, `"user": "otelcol-contrib"`) {
		t.Errorf("state user after the rollback: %s", st)
	}
}

func TestMoveUsersStopsWhenALogIsNotReadable(t *testing.T) {
	needSymlinks(t)
	h := v020Host(t)
	r := &fakeRunner{readable: false} // runuser (test -r and the real read) fails
	res, out, _ := runUsers(t, h, r)
	if res.Failures == 0 || !strings.Contains(out, "cannot read /var/log/app/alert.log after the move") || r.has("userdel otelcol-contrib") {
		t.Fatalf("an unreadable log must stop the move and keep the old user:\n%s", out)
	}
}

// A collector user from before this installer (the collector's own package: home /home/otelcol-contrib, recorded as
// not created by us): moved like ours, but kept; it only loses the recorded ACL entries and groups (seen on a real host, v0.21.0).
func TestMoveKeepsAnOlderCollectorUser(t *testing.T) {
	needSymlinks(t)
	h := v020Host(t)
	h.write("/etc/passwd", "root:x:0:0::/root:/bin/bash\notelcol-contrib:x:990:990::/home/otelcol-contrib:/sbin/nologin\n"+
		"monitoring-agent:x:989:989::/opt/monitoring/agent:/sbin/nologin\n", 0o644)
	h.write("/etc/group", "root:x:0:\ntomcat:x:992:otelcol-contrib\nwheel:x:10:otelcol-contrib\notelcol-contrib:x:990:\nmonitoring-agent:x:989:\n", 0o644)
	st := strings.Replace(h.read("/opt/monitoring/state.json"), `"user_created":true`, `"user_created":false`, 1)
	h.write("/opt/monitoring/state.json", st, 0o644)
	r := &fakeRunner{readable: true}
	res, out, chowns := runUsers(t, h, r)
	if res.Failures != 0 || res.RolledBack {
		t.Fatalf("move failed:\n%s", out)
	}
	newUID, _, _ := (&eng{o: Options{Root: h.root}}).lookupUser("monitoring")
	if chowns["/opt/monitoring/data/file_storage/queue"] != newUID {
		t.Errorf("data/ not moved to monitoring: %v", chowns)
	}
	if r.has("userdel otelcol-contrib") || !strings.Contains(out, "was not created by this installer: kept") {
		t.Errorf("an older user must be kept:\n%s", out)
	}
	if !r.has("setfacl -x u:otelcol-contrib /var/log/app/alert.log") || !r.has("gpasswd -d otelcol-contrib tomcat") || r.has("gpasswd -d otelcol-contrib wheel") {
		t.Errorf("only the recorded ACL entries and groups go: %v", r.cmds)
	}
}

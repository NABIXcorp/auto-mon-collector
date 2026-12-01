package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NABIXcorp/auto-mon-collector/internal/unitwatch"
)

var t0 = time.Unix(1796000000, 0)

func down(since int64) unitwatch.Unit {
	return unitwatch.Unit{Name: "monitoring-collector", LoadState: "loaded", ActiveState: "inactive", FileState: "enabled", InactEnter: since}
}

// The auto-start rule: timer, off, maintenance, installer lock, disabled / masked, back-off, too many failures.
func TestStartDecision(t *testing.T) {
	ten := 10 * time.Minute
	since := t0.Add(-11 * time.Minute).Unix()
	maint := &Maintenance{Until: t0.Add(time.Hour).Unix(), Reason: "kernel update", By: "ops"}
	cases := []struct {
		name  string
		u     unitwatch.Unit
		since int64
		after time.Duration
		maint *Maintenance
		busy  string
		mem   unitMem
		start bool
		held  string // substring; "" = not held
	}{
		{name: "due", u: down(since), since: since, after: ten, start: true},
		{name: "failed counts too", u: unitwatch.Unit{LoadState: "loaded", ActiveState: "failed", FileState: "enabled"}, since: since, after: ten, start: true},
		{name: "not yet (9 min)", u: down(t0.Add(-9 * time.Minute).Unix()), since: t0.Add(-9 * time.Minute).Unix(), after: ten},
		{name: "active", u: unitwatch.Unit{LoadState: "loaded", ActiveState: "active"}, since: since, after: ten},
		{name: "off", u: down(since), since: since, after: 0, held: "off"},
		{name: "maintenance", u: down(since), since: since, after: ten, maint: maint, held: "maintenance until"},
		{name: "maintenance over", u: down(since), since: since, after: ten, maint: &Maintenance{Until: t0.Unix() - 1}, start: true},
		{name: "installer", u: down(since), since: since, after: ten, busy: "the installer is at work", held: "installer"},
		{name: "disabled", u: unitwatch.Unit{LoadState: "loaded", ActiveState: "inactive", FileState: "disabled"}, since: since, after: ten, held: "disabled"},
		{name: "masked", u: unitwatch.Unit{LoadState: "masked", ActiveState: "inactive", FileState: "masked"}, since: since, after: ten, held: "masked"},
		{name: "back-off", u: down(since), since: since, after: ten, mem: unitMem{LastTry: t0.Add(-5 * time.Minute).Unix(), Fails: 1}},
		{name: "after back-off", u: down(since), since: since, after: ten, mem: unitMem{LastTry: t0.Add(-10 * time.Minute).Unix(), Fails: 2}, start: true},
		{name: "3 failures", u: down(since), since: since, after: ten, mem: unitMem{LastTry: t0.Add(-time.Hour).Unix(), Fails: 3}, held: "3 failed starts"},
	}
	for _, c := range cases {
		m := c.mem
		start, held := startDecision(t0, c.u, c.since, c.after, c.maint, c.busy, &m)
		if start != c.start || (c.held == "") != (held == "") || !strings.Contains(held, c.held) {
			t.Errorf("%s: start=%v held=%q", c.name, start, held)
		}
	}
}

// observe: a start that did not stay up counts as failed; someone else's change resets the count; 5 min up resets.
func TestObserve(t *testing.T) {
	m := unitMem{Active: "inactive", Since: 100, LastTry: 1000, Fails: 1, Auto: &Autostart{At: 1000, Result: "ok"}}
	observe(t0, unitwatch.Unit{ActiveState: "failed"}, 1030, &m) // down again 30 s after our start
	if m.Fails != 2 || m.Auto.Result != "failed" || !strings.Contains(m.Auto.Detail, "after 30 s") {
		t.Fatalf("%+v %+v", m, m.Auto)
	}
	observe(t0, unitwatch.Unit{ActiveState: "inactive"}, 5000, &m) // a stop long after: someone else
	if m.Fails != 0 {
		t.Fatalf("not reset by another stop: %+v", m)
	}
	m.Fails = 2
	observe(t0, unitwatch.Unit{ActiveState: "active"}, t0.Add(-6*time.Minute).Unix(), &m)
	if m.Fails != 0 {
		t.Fatalf("not reset after 5 min up: %+v", m)
	}
}

func TestMaintenanceCheck(t *testing.T) {
	ok := Maintenance{Until: t0.Add(2 * time.Hour).Unix(), Reason: "disk swap", By: "ops"}
	if err := ok.check(t0); err != nil {
		t.Fatal(err)
	}
	for name, m := range map[string]Maintenance{
		"past":         {Until: t0.Unix()},
		"8 days":       {Until: t0.Add(8 * 24 * time.Hour).Unix()},
		"long reason":  {Until: ok.Until, Reason: strings.Repeat("r", 201)},
		"control char": {Until: ok.Until, Reason: "a\nb"},
		"long by":      {Until: ok.Until, By: strings.Repeat("b", 65)},
	} {
		if err := m.check(t0); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if !ok.Active(t0) || (&Maintenance{Until: t0.Unix()}).Active(t0) || (*Maintenance)(nil).Active(t0) {
		t.Error("Active")
	}
}

// The signed document: a valid window passes, a bad one rejects the whole document.
func TestVerifyMaintenance(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Unix(1792500000, 0)
	doc := func(m map[string]any) []byte {
		d := map[string]any{"host": "app-1", "revision": 4, "issued_at": now.Unix(), "expires_at": now.Unix() + 600,
			"probes": map[string]any{}}
		if m != nil {
			d["maintenance"] = m
		}
		return sign(t, priv, d)
	}
	d, _, err := Verify(doc(map[string]any{"until": now.Unix() + 3600, "reason": "patching", "by": "ops"}), pub, "app-1", 3, now, testAllow)
	if err != nil || d.Maintenance == nil || d.Maintenance.Until != now.Unix()+3600 || d.Maintenance.By != "ops" {
		t.Fatalf("%v %+v", err, d.Maintenance)
	}
	for name, m := range map[string]map[string]any{
		"past":    {"until": now.Unix() - 1, "reason": "", "by": ""},
		"8 days":  {"until": now.Unix() + 8*86400, "reason": "", "by": ""},
		"reason":  {"until": now.Unix() + 60, "reason": strings.Repeat("x", 201), "by": ""},
		"unknown": {"until": now.Unix() + 60, "reason": "", "by": "", "command": "x"},
	} {
		var rej *Reject
		if _, _, err := Verify(doc(m), pub, "app-1", 3, now, testAllow); !errors.As(err, &rej) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestFlockHeld(t *testing.T) {
	pl := "1: POSIX  ADVISORY  WRITE 900 fd:00:131 0 EOF\n2: FLOCK  ADVISORY  WRITE 1234 fd:00:4242 0 EOF\n2: -> FLOCK  ADVISORY  WRITE 1300 fd:00:777 0 EOF\n"
	if !flockHeld(pl, 0xfd, 0, 4242) || flockHeld(pl, 0xfd, 0, 131) || flockHeld(pl, 0xfd, 0, 777) || flockHeld(pl, 8, 1, 4242) {
		t.Fatal("flockHeld")
	}
}

// fakeSystemd answers `systemctl show` / start for the tick.
type fakeSystemd struct {
	show   map[string]string // unit -> show output
	starts []string
	fail   bool
}

func (f *fakeSystemd) run(name string, args ...string) ([]byte, error) {
	cmd := name + " " + strings.Join(args, " ")
	switch {
	case strings.Contains(cmd, "systemctl show "):
		for u, out := range f.show {
			if strings.Contains(cmd, " "+u+".service ") {
				return []byte(out), nil
			}
		}
		return []byte("LoadState=not-found\nActiveState=inactive\n"), nil
	case strings.Contains(cmd, "is-active"):
		return []byte("inactive\n"), nil
	case strings.HasPrefix(cmd, "systemctl start"):
		f.starts = append(f.starts, strings.Join(args[1:], " "))
		if f.fail && !strings.Contains(cmd, WhoStopUnit) {
			return []byte("Job failed. See journalctl"), errors.New("exit 1")
		}
	}
	return nil, nil
}

func showTime(sec int64) string { return time.Unix(sec, 0).UTC().Format("Mon 2006-01-02 15:04:05 MST") }

// One tick after another: a stop gets one who-stopped lookup, its result is reported, the unit is started after
// 10 min, three failed starts end the tries.
func TestUnitWatchTick(t *testing.T) {
	pre := t.TempDir()
	if err := os.MkdirAll(filepath.Join(pre, "agent"), 0o700); err != nil {
		t.Fatal(err)
	}
	stop := t0.Add(-2 * time.Minute).Unix()
	f := &fakeSystemd{show: map[string]string{
		"monitoring-collector": "LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled\nActiveExitTimestamp=" + showTime(stop-1) +
			"\nInactiveEnterTimestamp=" + showTime(stop) + "\n",
		"monitoring-prober": "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nActiveEnterTimestamp=" + showTime(100) + "\n",
	}}
	now := t0
	cfg := Config{Prefix: pre, Run: f.run, Log: log.New(io.Discard, "", 0), Now: func() time.Time { return now }}
	us := unitWatchTick(cfg, 10*time.Minute, nil)
	if len(us) != 2 || us[0].Name != "monitoring-collector" || us[0].Active != "inactive" || us[0].Since != stop || us[0].Stop != nil ||
		us[0].Autostart != nil || us[1].Active != "active" || us[1].Since != 100 {
		t.Fatalf("%+v", us)
	}
	if len(f.starts) != 1 || f.starts[0] != "--no-block "+WhoStopUnit {
		t.Fatalf("who-stopped not started once: %v", f.starts)
	}
	unitWatchTick(cfg, 10*time.Minute, nil) // same stop: no second lookup
	if len(f.starts) != 1 {
		t.Fatalf("second lookup: %v", f.starts)
	}
	// root's result arrives
	if err := unitwatch.Write(pre, unitwatch.Result{WrittenAt: now.Unix(), Units: []unitwatch.UnitResult{{Name: "monitoring-collector", StoppedAt: stop,
		Stop: unitwatch.Stop{At: stop - 1, By: "root", Via: "sudo", TTY: "pts/0", From: "192.0.2.10", Auth: "password", Command: "/bin/systemctl stop monitoring-collector"}}}}); err != nil {
		t.Fatal(err)
	}
	us = unitWatchTick(cfg, 10*time.Minute, nil)
	if s := us[0].Stop; s == nil || s.By != "root" || s.From != "192.0.2.10" || s.Via != "sudo" {
		t.Fatalf("stop not reported: %+v", us[0])
	}
	// maintenance: held, no start
	now = t0.Add(10 * time.Minute)
	us = unitWatchTick(cfg, 10*time.Minute, &Maintenance{Until: now.Add(time.Hour).Unix(), Reason: "r", By: "ops"})
	if a := us[0].Autostart; a == nil || a.Result != "held" || !strings.Contains(a.Detail, "maintenance") || len(f.starts) != 1 {
		t.Fatalf("maintenance: %+v %v", a, f.starts)
	}
	// no maintenance: started
	us = unitWatchTick(cfg, 10*time.Minute, nil)
	if a := us[0].Autostart; a == nil || a.Result != "ok" || len(f.starts) != 2 || f.starts[1] != "monitoring-collector.service" {
		t.Fatalf("start: %+v %v", a, f.starts)
	}
	// it did not come up (the fake stays inactive) and every start fails: one try per 10 min, then held after 3
	f.fail = true
	for i := 0; i < 5; i++ {
		now = now.Add(11 * time.Minute)
		us = unitWatchTick(cfg, 10*time.Minute, nil)
	}
	if a := us[0].Autostart; a == nil || a.Result != "held" || !strings.Contains(a.Detail, "3 failed starts") {
		t.Fatalf("back-off: %+v", a)
	}
	if n := len(f.starts); n != 5 { // who-stopped + the ok start + 3 failed starts, then none
		t.Fatalf("starts: %v", f.starts)
	}
	// someone starts it by hand: up, the stop stays reported for 24 h, then goes
	f.show["monitoring-collector"] = "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nActiveEnterTimestamp=" + showTime(now.Unix()) + "\n"
	us = unitWatchTick(cfg, 10*time.Minute, nil)
	if us[0].Active != "active" || us[0].Stop == nil {
		t.Fatalf("stop dropped too early: %+v", us[0])
	}
	now = now.Add(25 * time.Hour)
	us = unitWatchTick(cfg, 10*time.Minute, nil)
	if us[0].Stop != nil || us[0].Autostart != nil {
		t.Fatalf("old stop kept: %+v", us[0])
	}
	if unitsKey(nil, nil) != "" || unitsKey(us, nil) == "" {
		t.Error("unitsKey")
	}
}

// autostart_after 0: held at once, never started.
func TestUnitWatchOff(t *testing.T) {
	pre := t.TempDir()
	_ = os.MkdirAll(filepath.Join(pre, "agent"), 0o700)
	f := &fakeSystemd{show: map[string]string{"monitoring-collector": "LoadState=loaded\nActiveState=failed\nUnitFileState=enabled\nInactiveEnterTimestamp=" +
		showTime(t0.Add(-time.Hour).Unix()) + "\n"}}
	cfg := Config{Prefix: pre, Run: f.run, Log: log.New(io.Discard, "", 0), Now: func() time.Time { return t0 }}
	us := unitWatchTick(cfg, 0, nil)
	if len(us) != 1 || us[0].Active != "failed" || us[0].Autostart == nil || us[0].Autostart.Result != "held" || len(f.starts) != 0 {
		t.Fatalf("%+v %v", us, f.starts) // failed = a crash: no who-stopped lookup either
	}
}

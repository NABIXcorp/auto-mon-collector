package agent_test

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NABIXcorp/auto-mon-collector/internal/agent"
	"github.com/NABIXcorp/auto-mon-collector/internal/agent/agenttest"
	"github.com/NABIXcorp/auto-mon-collector/internal/generate"
)

// downSystemd: monitoring-collector stopped 20 min ago, no prober; records the starts.
type downSystemd struct {
	mu     sync.Mutex
	since  string
	starts []string
}

func (f *downSystemd) run(name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cmd := name + " " + strings.Join(args, " ")
	switch {
	case strings.Contains(cmd, "systemctl show monitoring-collector.service"):
		return []byte("LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled\nInactiveEnterTimestamp=" + f.since + "\n"), nil
	case strings.Contains(cmd, "systemctl show"):
		return []byte("LoadState=not-found\nActiveState=inactive\n"), nil
	case strings.HasPrefix(cmd, "systemctl start"):
		f.starts = append(f.starts, strings.Join(args[1:], " "))
	}
	return nil, nil
}

func (f *downSystemd) started(unit string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range f.starts {
		if s == unit {
			return true
		}
	}
	return false
}

// End to end: the unit report reaches the control plane; a maintenance window holds the start and is echoed; the
// next document without it ends the window and the agent starts the unit; the inventory carries autostart_after.
func TestRunUnitWatchAndMaintenance(t *testing.T) {
	cp := agenttest.New()
	cp.Poll = 200 * time.Millisecond
	srv := httptest.NewServer(cp)
	defer srv.Close()
	pre := setupPrefix(t, cp.PublicKey(), srv.URL+"/agent/")
	if err := agent.Enrol(context.Background(), pre, "app-1", agenttest.Token, os.Getuid(), os.Getgid(), nil); err != nil {
		t.Fatal(err)
	}
	f := &downSystemd{since: time.Now().Add(-20 * time.Minute).UTC().Format("Mon 2006-01-02 15:04:05 MST")}
	// a window first: the start is held (the agent remembers the window of its last document across restarts)
	until := time.Now().Add(time.Hour).Unix()
	st := `{"revision":0,"probes":{},"applied_at":0,"maintenance":{"until":` + strconv.FormatInt(until, 10) + `,"reason":"disk swap","by":"ops"}}`
	if err := os.WriteFile(filepath.Join(pre, filepath.FromSlash(agent.StateFile)), []byte(st), 0o640); err != nil {
		t.Fatal(err)
	}
	cp.PublishMaintenance("app-1", generate.Probes{}, until, "disk swap", "ops")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = agent.Run(ctx, agent.Config{Prefix: pre, Host: "app-1", Run: f.run, Versions: map[string]string{agent.VersionKey: "test"},
			NotEnrolledWait: 50 * time.Millisecond, MaxBackoff: 200 * time.Millisecond})
		close(done)
	}()
	defer func() { cancel(); <-done }()
	wait := func(what string, ok func([]agent.Status) bool) []agent.Status {
		t.Helper()
		for i := 0; i < 300; i++ {
			if s := cp.Statuses(); ok(s) {
				return s
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("%s: %+v", what, cp.Statuses())
		return nil
	}
	held := func(s agent.Status) bool {
		return s.Maintenance != nil && s.Maintenance.By == "ops" && len(s.Units) == 1 && s.Units[0].Name == "monitoring-collector" &&
			s.Units[0].Active == "inactive" && s.Units[0].Autostart != nil && s.Units[0].Autostart.Result == "held"
	}
	wait("held + maintenance echo", func(ss []agent.Status) bool {
		for _, s := range ss {
			if held(s) {
				return true
			}
		}
		return false
	})
	if f.started("monitoring-collector.service") {
		t.Fatal("started during maintenance")
	}
	if !f.started("--no-block monitoring-whostop.service") {
		t.Error("who-stopped lookup not started")
	}
	// the window ends with the next document
	cp.Publish("app-1", 0, generate.Probes{}, 0, false, false)
	wait("started", func(ss []agent.Status) bool {
		s := ss[len(ss)-1]
		return s.Maintenance == nil && len(s.Units) == 1 && s.Units[0].Autostart != nil && s.Units[0].Autostart.Result == "ok"
	})
	if !f.started("monitoring-collector.service") {
		t.Fatal("no start")
	}
	invs, _ := cp.Inventories()
	if len(invs) == 0 || invs[len(invs)-1].AutostartAfter != 600 {
		t.Errorf("inventory autostart_after: %+v", invs)
	}
}

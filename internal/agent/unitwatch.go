package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/NABIXcorp/auto-mon-collector/internal/unitwatch"
)

// Unit watch (v0.39.0, docs/unit-watch.md). Every poll the agent reads `systemctl show` of monitoring-collector and
// monitoring-prober (no root). A unit that went down by a stop gets ONE start of the root oneshot monitoring-whostop
// (polkit: start only), which reads the journal around the stop and writes agent/unitstop.json (who, from where).
// A unit down longer than answers agent.autostart_after (default 10 min, 0 = off) is started again (polkit: verb
// start, these two units only), unless the signed document carries an active maintenance window, the unit is
// disabled / masked, or the installer is at work (install lock / root job). At most one start per unit per 10 min;
// after 3 failed starts in a row no more until the unit changes state by someone else.
const (
	// WhoStopUnit is the root oneshot `monitoring-agent who-stopped`.
	WhoStopUnit = "monitoring-whostop.service"
	// UnitWatchFile below the prefix: the watch's memory (stops, attempts), agent-owned.
	UnitWatchFile = "agent/unitwatch.json"

	autostartGap     = 10 * time.Minute // at most one start per unit this often
	autostartMaxFail = 3                // failed starts in a row before the agent stops trying
	autostartSettle  = 5 * time.Minute  // a start whose unit went down again within this counts as failed
	stopKeep         = 24 * time.Hour   // the last stop / start stays in the status this long after the unit is up
	maintMaxAhead    = 7 * 24 * time.Hour
)

// Maintenance (v0.39.0) in the signed document: no automatic start before Until (unix seconds). The document is
// complete: a later document without it ends the window.
type Maintenance struct {
	Until  int64  `json:"until"`
	Reason string `json:"reason"`
	By     string `json:"by"`
}

// check: until in the future and at most 7 days ahead, reason <= 200 characters, by <= 64, no control characters.
func (m *Maintenance) check(now time.Time) error {
	switch {
	case m.Until <= now.Unix():
		return fmt.Errorf("maintenance.until %d is not in the future", m.Until)
	case m.Until > now.Add(maintMaxAhead).Unix():
		return fmt.Errorf("maintenance.until is more than 7 days ahead")
	case !utf8.ValidString(m.Reason) || utf8.RuneCountInString(m.Reason) > 200 || hasControl(m.Reason):
		return fmt.Errorf("maintenance.reason: at most 200 characters, no control characters")
	case !utf8.ValidString(m.By) || utf8.RuneCountInString(m.By) > 64 || hasControl(m.By):
		return fmt.Errorf("maintenance.by: at most 64 characters, no control characters")
	}
	return nil
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// Active: a window that has not ended.
func (m *Maintenance) Active(now time.Time) bool { return m != nil && now.Unix() < m.Until }

// UnitStatus is one watched unit in the status ("units").
type UnitStatus struct {
	Name      string          `json:"name"`
	Active    string          `json:"active"` // active | inactive | failed | activating | deactivating
	Since     int64           `json:"since"`
	Stop      *unitwatch.Stop `json:"stop,omitempty"`      // while down after a stop, or the last stop within 24 h
	Autostart *Autostart      `json:"autostart,omitempty"` // the last attempt (or why there was none: held)
}

// Autostart: the agent's last start of a unit. Result: ok | failed | held (maintenance, install lock, off, disabled,
// too many failures).
type Autostart struct {
	At     int64  `json:"at"`
	Result string `json:"result"`
	Detail string `json:"detail"`
}

// unitMem: what the agent remembers about one unit (UnitWatchFile).
type unitMem struct {
	Active  string          `json:"active"`
	Since   int64           `json:"since"`
	Seen    int64           `json:"seen,omitempty"`     // first poll that saw the unit down with no systemd time
	Asked   int64           `json:"asked,omitempty"`    // the stop time monitoring-whostop was started for
	StopFor int64           `json:"stop_for,omitempty"` // the stop time Stop belongs to
	Stop    *unitwatch.Stop `json:"stop,omitempty"`
	Auto    *Autostart      `json:"autostart,omitempty"`
	LastTry int64           `json:"last_try,omitempty"`
	Fails   int             `json:"fails,omitempty"` // failed starts in a row
}

type watchState struct {
	Units map[string]*unitMem `json:"units"`
}

func loadWatch(prefix string) watchState {
	ws := watchState{Units: map[string]*unitMem{}}
	if b, err := os.ReadFile(filepath.Join(prefix, filepath.FromSlash(UnitWatchFile))); err == nil {
		_ = json.Unmarshal(b, &ws)
	}
	if ws.Units == nil {
		ws.Units = map[string]*unitMem{}
	}
	return ws
}

func saveWatch(prefix string, ws watchState) error {
	b, _ := json.MarshalIndent(ws, "", "  ")
	return writeAtomic(filepath.Join(prefix, filepath.FromSlash(UnitWatchFile)), append(b, '\n'), 0o640)
}

// activeName: the status enum (reloading counts as active; anything unknown as inactive).
func activeName(s string) string {
	switch s {
	case "active", "inactive", "failed", "activating", "deactivating":
		return s
	case "reloading", "refreshing":
		return "active"
	}
	return "inactive"
}

// startDecision is the pure auto-start rule. busy = why the installer blocks starts ("" = free).
// It returns start = true, or held != "" (report why), or neither (not due / back-off).
func startDecision(now time.Time, u unitwatch.Unit, since int64, after time.Duration, maint *Maintenance, busy string, m *unitMem) (start bool, held string) {
	if !u.Down() {
		return false, ""
	}
	switch {
	case after <= 0:
		return false, "automatic start is off (answers agent.autostart_after: 0)"
	case now.Unix()-since < int64(after/time.Second):
		return false, ""
	case u.LoadState == "masked" || strings.HasPrefix(u.FileState, "masked"):
		return false, "the unit is masked: left down"
	case u.FileState == "disabled":
		return false, "the unit is disabled (systemctl disable): left down"
	case maint.Active(now):
		return false, fmt.Sprintf("maintenance until %s by %s: %s", time.Unix(maint.Until, 0).UTC().Format(time.RFC3339), orDash(maint.By), orDash(maint.Reason))
	case busy != "":
		return false, busy
	case m.Fails >= autostartMaxFail:
		return false, fmt.Sprintf("%d failed starts in a row: no more tries until the unit changes state", m.Fails)
	case m.LastTry > 0 && now.Sub(time.Unix(m.LastTry, 0)) < autostartGap:
		return false, ""
	}
	return true, ""
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// observe updates m with the unit's current state (before the decision): a start that did not stay up counts as
// failed; a state change nobody of ours made (someone started / stopped it) resets the failure count; a unit up for
// autostartSettle resets it too.
func observe(now time.Time, u unitwatch.Unit, since int64, m *unitMem) {
	changed := u.ActiveState != m.Active || since != m.Since
	ours := m.LastTry > 0 && since >= m.LastTry-5 && since <= m.LastTry+int64(autostartSettle/time.Second)
	if changed && u.Down() {
		if ours && m.Auto != nil && m.Auto.Result == "ok" {
			m.Auto = &Autostart{At: m.Auto.At, Result: "failed", Detail: fmt.Sprintf("started, but %s again after %d s", u.ActiveState, max(0, since-m.LastTry))}
			m.Fails++
		} else if !ours {
			m.Fails = 0
		}
	}
	if u.ActiveState == "active" && now.Unix()-since >= int64(autostartSettle/time.Second) {
		m.Fails = 0
	}
	m.Active, m.Since = u.ActiveState, since
}

// installBusy: why the installer blocks automatic starts now ("" = it does not): an apply / update / self-update
// holds the install lock, or the root job unit runs.
func installBusy(prefix string, run Runner) string {
	if installLocked(prefix) {
		return "the installer is at work (install lock held): it starts the units itself"
	}
	if rootJobBusy(run) {
		return "a root job (" + UpdateUnit + ") is running"
	}
	return ""
}

// unitWatchTick runs once per poll: read the units, start the who-stopped lookup for a new stop, start a unit that is
// due, save the memory. It returns the units for the status (empty = nothing readable, e.g. no systemd).
func unitWatchTick(cfg Config, after time.Duration, maint *Maintenance) []UnitStatus {
	ws := loadWatch(cfg.Prefix)
	before, _ := json.Marshal(ws)
	now := cfg.Now()
	res, rerr := unitwatch.Load(cfg.Prefix)
	if rerr != nil {
		cfg.Log.Printf("agent: unit watch: %v", rerr)
	}
	busy, busyDone := "", false
	askWho := false
	var out []UnitStatus
	for _, name := range unitwatch.Units {
		bin, args := unitwatch.ShowArgs(name)
		raw, err := cfg.Run(bin, args...)
		if err != nil {
			continue
		}
		u, err := unitwatch.ParseShow(name, raw)
		if err != nil || (u.LoadState != "loaded" && u.LoadState != "masked") {
			continue // not installed here (e.g. no prober)
		}
		m := ws.Units[name]
		if m == nil {
			m = &unitMem{}
			ws.Units[name] = m
		}
		since := u.Since()
		if u.Down() && since == 0 { // down since boot, no systemd time: count from the first poll that saw it
			if m.Seen == 0 || m.Active != u.ActiveState {
				m.Seen = now.Unix()
			}
			since = m.Seen
		}
		observe(now, u, since, m)
		// who stopped it: only an "inactive" unit was stopped (failed = it crashed)
		if u.ActiveState == "inactive" && u.InactEnter > 0 && m.StopFor != u.InactEnter {
			for _, r := range res.Units {
				if r.Name == name && r.StoppedAt == u.InactEnter {
					s := r.Stop
					m.Stop, m.StopFor = &s, r.StoppedAt
					cfg.Log.Printf("agent: %s was stopped at %s by %q via %s (from %q)", name, time.Unix(s.At, 0).UTC().Format(time.RFC3339), s.By, s.Via, s.From)
				}
			}
			if m.StopFor != u.InactEnter && m.Asked != u.InactEnter {
				m.Asked, askWho = u.InactEnter, true
			}
		}
		if u.Down() {
			if !busyDone {
				busy, busyDone = installBusy(cfg.Prefix, cfg.Run), true
			}
			start, held := startDecision(now, u, since, after, maint, busy, m)
			switch {
			case held != "":
				if m.Auto == nil || m.Auto.Result != "held" || m.Auto.Detail != held {
					m.Auto = &Autostart{At: now.Unix(), Result: "held", Detail: held}
				}
			case start:
				m.LastTry = now.Unix()
				down := time.Duration(now.Unix()-since) * time.Second
				// allowed by the polkit rule monitoring-agent installs (these two units, verb start, this user only)
				if o, err := cfg.Run("systemctl", "start", name+".service"); err != nil {
					m.Fails++
					m.Auto = &Autostart{At: now.Unix(), Result: "failed", Detail: "systemctl start: " + lastLine(o)}
					cfg.Log.Printf("agent: %s down for %s: start failed: %s", name, down, lastLine(o))
				} else {
					m.Auto = &Autostart{At: now.Unix(), Result: "ok", Detail: fmt.Sprintf("started after %s %s", down.Round(time.Second), u.ActiveState)}
					cfg.Log.Printf("agent: %s was %s for %s: started again", name, u.ActiveState, down.Round(time.Second))
				}
			}
		}
		us := UnitStatus{Name: name, Active: activeName(u.ActiveState), Since: since}
		if m.Stop != nil && ((u.ActiveState == "inactive" && m.StopFor == u.InactEnter) || now.Sub(time.Unix(m.Stop.At, 0)) < stopKeep) {
			us.Stop = m.Stop
		}
		if m.Auto != nil && (u.Down() || now.Sub(time.Unix(m.Auto.At, 0)) < stopKeep) {
			us.Autostart = m.Auto
		}
		out = append(out, us)
	}
	if askWho {
		// allowed by the polkit rule monitoring-agent installs (this unit, verb start, this user only)
		if o, err := cfg.Run("systemctl", "start", "--no-block", WhoStopUnit); err != nil {
			cfg.Log.Printf("agent: unit watch: starting %s failed (polkit rule missing?): %s", WhoStopUnit, lastLine(o))
		}
	}
	if now, _ := json.Marshal(ws); !bytes.Equal(before, now) {
		if err := saveWatch(cfg.Prefix, ws); err != nil {
			cfg.Log.Printf("agent: %s: %v", UnitWatchFile, err)
		}
	}
	return out
}

// unitsKey: what the last unit report carried ("" = nothing to report).
func unitsKey(units []UnitStatus, maint *Maintenance) string {
	if len(units) == 0 && maint == nil {
		return ""
	}
	b, _ := json.Marshal(struct {
		U []UnitStatus `json:"u"`
		M *Maintenance `json:"m"`
	}{units, maint})
	return string(b)
}

// unitsDetail: the status detail of a unit-only report, e.g. "units: monitoring-collector inactive, monitoring-prober active".
func unitsDetail(units []UnitStatus) string {
	parts := make([]string, 0, len(units))
	for _, u := range units {
		parts = append(parts, u.Name+" "+u.Active)
	}
	if len(parts) == 0 {
		return "units: none readable"
	}
	return "units: " + strings.Join(parts, ", ")
}

// activeMaint: the window of the last applied document while it runs, else nil.
func activeMaint(st State, now time.Time) *Maintenance {
	if st.Maintenance.Active(now) {
		m := *st.Maintenance
		return &m
	}
	return nil
}

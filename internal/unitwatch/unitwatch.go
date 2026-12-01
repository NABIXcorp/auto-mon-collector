// Package unitwatch (v0.39.0) is the shared part of the unit watch (docs/unit-watch.md): the units the agent watches,
// `systemctl show` parsing, and "who stopped it" from the journal. The agent (user monitoring-agent, no journal
// access) reads only `systemctl show`; the root oneshot monitoring-whostop (`monitoring-agent who-stopped`) reads the
// journal with FIXED filters around each stop and writes ResultFile, the only thing the agent learns from it.
package unitwatch

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Units the agent watches (and may start again: polkit verb start). Fixed: nothing from the control plane.
var Units = []string{"monitoring-collector", "monitoring-prober"}

// ResultFile below the prefix: written by root (monitoring-whostop), read by the agent.
const ResultFile = "agent/unitstop.json"

// MaxResult: a larger result file is not read.
const MaxResult = 64 << 10

// Unit is one unit as `systemctl show` reports it. Times in unix seconds, 0 = never / unknown.
type Unit struct {
	Name        string // without .service
	LoadState   string // loaded | not-found | masked ...
	ActiveState string // active | inactive | failed | activating | deactivating | reloading
	SubState    string
	FileState   string // UnitFileState: enabled | disabled | masked | static ...
	Result      string // success | exit-code | signal ...
	ActiveEnter int64
	ActiveExit  int64
	InactEnter  int64
	StateChange int64
}

// Since: when the unit entered its current state.
func (u Unit) Since() int64 {
	switch u.ActiveState {
	case "active", "reloading":
		if u.ActiveEnter > 0 {
			return u.ActiveEnter
		}
	case "inactive", "failed":
		if u.InactEnter > 0 {
			return u.InactEnter
		}
	}
	return u.StateChange
}

// Down: inactive or failed (a hand stop, a crash after the restart limit, never started).
func (u Unit) Down() bool { return u.ActiveState == "inactive" || u.ActiveState == "failed" }

// ShowProps: the properties ShowArgs asks for.
const ShowProps = "LoadState,ActiveState,SubState,UnitFileState,Result,ActiveEnterTimestamp,ActiveExitTimestamp,InactiveEnterTimestamp,StateChangeTimestamp"

// ShowArgs: the command that prints one unit (no root needed). TZ=UTC + LC_ALL=C so the timestamps parse the same
// on every distribution (CentOS 8's systemd 239 has no --timestamp=unix).
func ShowArgs(unit string) (string, []string) {
	return "env", []string{"TZ=UTC", "LC_ALL=C", "systemctl", "show", unit + ".service", "-p", ShowProps}
}

// ParseShow reads `systemctl show -p ...` output (Key=Value lines).
func ParseShow(name string, out []byte) (Unit, error) {
	u := Unit{Name: name}
	seen := false
	for _, ln := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimRight(ln, "\r"), "=")
		if !ok {
			continue
		}
		seen = true
		switch k {
		case "LoadState":
			u.LoadState = v
		case "ActiveState":
			u.ActiveState = v
		case "SubState":
			u.SubState = v
		case "UnitFileState":
			u.FileState = v
		case "Result":
			u.Result = v
		case "ActiveEnterTimestamp":
			u.ActiveEnter = ParseTime(v)
		case "ActiveExitTimestamp":
			u.ActiveExit = ParseTime(v)
		case "InactiveEnterTimestamp":
			u.InactEnter = ParseTime(v)
		case "StateChangeTimestamp":
			u.StateChange = ParseTime(v)
		}
	}
	if !seen || u.ActiveState == "" {
		return u, fmt.Errorf("systemctl show %s: no ActiveState in the output", name)
	}
	return u, nil
}

// ParseTime reads a systemd timestamp printed with TZ=UTC ("Tue 2026-12-01 05:00:00 UTC"); "" / "n/a" /
// unparsable = 0.
func ParseTime(v string) int64 {
	v = strings.TrimSpace(v)
	for _, l := range []string{"Mon 2006-01-02 15:04:05 MST", "2006-01-02 15:04:05 MST", "Mon 2006-01-02 15:04:05.000000 MST"} {
		if t, err := time.Parse(l, v); err == nil {
			return t.Unix()
		}
	}
	return 0
}

// Stop: who stopped a unit (the status protocol's "stop" object). Via: sudo (a sudo line whose COMMAND stops the
// unit) | direct (polkit: a user authenticated for systemctl without sudo) | unknown (no such line, e.g. root ran
// systemctl itself: Sessions lists the logins open at that time). Auth: password | publickey | "" (other / none).
type Stop struct {
	At      int64  `json:"at"`
	By      string `json:"by"`
	Via     string `json:"via"`
	TTY     string `json:"tty"`
	From    string `json:"from"`
	Auth    string `json:"auth"`
	Command string `json:"command"`
	// Sessions (only with via unknown): the logins open at the stop time, newest first (at most MaxSessions)
	Sessions []Session `json:"sessions,omitempty"`
}

// Session: one login (systemd-logind session) and, when it came over SSH, from where and how.
type Session struct {
	ID   string `json:"id"`
	User string `json:"user"`
	At   int64  `json:"at"`
	From string `json:"from"`
	Auth string `json:"auth"`
}

// MaxSessions: open sessions reported for an unknown stop.
const MaxSessions = 10

// Result is ResultFile: one entry per watched unit that was down when root looked.
type Result struct {
	WrittenAt int64        `json:"written_at"`
	Units     []UnitResult `json:"units"`
}

// UnitResult: StoppedAt = the unit's InactiveEnterTimestamp the lookup was made for (the agent matches it).
type UnitResult struct {
	Name      string `json:"name"`
	StoppedAt int64  `json:"stopped_at"`
	Stop      Stop   `json:"stop"`
}

// Load reads ResultFile; missing = (zero, nil).
func Load(prefix string) (Result, error) {
	var r Result
	f, err := os.Open(filepath.Join(prefix, filepath.FromSlash(ResultFile)))
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxResult+1))
	if err != nil {
		return r, err
	}
	if len(b) > MaxResult {
		return r, fmt.Errorf("%s too large", ResultFile)
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("%s: %v", ResultFile, err)
	}
	for i := range r.Units {
		r.Units[i].Stop = r.Units[i].Stop.Clean()
	}
	return r, nil
}

// Write writes ResultFile atomically (a new file with a random name, then rename: a link the agent user placed at
// the name is replaced, never followed). Mode 644: the directory (the agent's, 700) limits who reads it.
func Write(prefix string, r Result) error {
	for i := range r.Units {
		r.Units[i].Stop = r.Units[i].Stop.Clean()
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(b) > MaxResult {
		return fmt.Errorf("%s would be %d bytes", ResultFile, len(b))
	}
	p := filepath.Join(prefix, filepath.FromSlash(ResultFile))
	tmp, err := os.CreateTemp(filepath.Dir(p), ".unitstop-*") // O_EXCL: never an existing file or link
	if err != nil {
		return err
	}
	_, err = tmp.Write(append(b, '\n'))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), 0o644)
	}
	if err == nil {
		err = os.Rename(tmp.Name(), p)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// Clean caps every field (lengths, printable characters, the enums).
func (s Stop) Clean() Stop {
	s.By, s.TTY, s.From, s.Command = clip(s.By, 64), clip(s.TTY, 32), clip(s.From, 64), clip(s.Command, 256)
	s.Auth = cleanAuth(s.Auth)
	switch s.Via {
	case "sudo", "direct", "unknown":
	default:
		s.Via = "unknown"
	}
	if len(s.Sessions) > MaxSessions {
		s.Sessions = s.Sessions[:MaxSessions]
	}
	for i, x := range s.Sessions {
		s.Sessions[i] = Session{ID: clip(x.ID, 16), User: clip(x.User, 64), At: x.At, From: clip(x.From, 64), Auth: cleanAuth(x.Auth)}
	}
	return s
}

func cleanAuth(a string) string {
	switch a {
	case "password", "publickey":
		return a
	}
	return ""
}

// clip: printable ASCII / UTF-8 without control characters, at most n bytes (cut on a rune boundary).
func clip(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '�' {
			continue
		}
		if b.Len()+len(string(r)) > n {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ---- the journal (root only)

// Entry: the fields of one journal record the lookup uses. At in unix microseconds.
type Entry struct {
	At           int64
	Ident        string // SYSLOG_IDENTIFIER
	Msg          string
	Unit         string // UNIT (systemd's own job messages)
	AuditSession string // _AUDIT_SESSION
	SessionID    string // SESSION_ID (logind)
}

// maxMsg: a longer message is cut before parsing.
const maxMsg = 2048

// ParseJSON reads `journalctl -o json` output: at most maxEntries records, at most maxBytes; a message that is not
// a string (binary data) is skipped.
func ParseJSON(r io.Reader, maxEntries int, maxBytes int64) []Entry {
	var out []Entry
	sc := bufio.NewScanner(io.LimitReader(r, maxBytes))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20) // a longer line is an error: the scan stops there
	for sc.Scan() && len(out) < maxEntries {
		var raw map[string]json.RawMessage
		if json.Unmarshal(sc.Bytes(), &raw) != nil {
			continue
		}
		str := func(k string) string {
			var s string
			if v, ok := raw[k]; ok && json.Unmarshal(v, &s) == nil {
				return s
			}
			return ""
		}
		msg := str("MESSAGE")
		if msg == "" {
			continue
		}
		if len(msg) > maxMsg {
			msg = msg[:maxMsg]
		}
		var at int64
		fmt.Sscan(str("__REALTIME_TIMESTAMP"), &at)
		out = append(out, Entry{At: at, Ident: str("SYSLOG_IDENTIFIER"), Msg: msg, Unit: str("UNIT"),
			AuditSession: str("_AUDIT_SESSION"), SessionID: str("SESSION_ID")})
	}
	return out
}

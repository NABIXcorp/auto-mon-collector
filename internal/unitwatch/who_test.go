package unitwatch

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fixtures: journal records as `journalctl -o json` prints them (one per line), times in unix seconds below.
const stopAt = 1796000000 // the unit's InactiveEnterTimestamp

func rec(at int64, ident, msg string, extra string) string {
	s := `{"__REALTIME_TIMESTAMP":"` + itoa(at*1000000) + `","SYSLOG_IDENTIFIER":"` + ident + `","MESSAGE":"` + msg + `"`
	if extra != "" {
		s += "," + extra
	}
	return s + "}"
}

func itoa(n int64) string {
	b := []byte{}
	if n == 0 {
		return "0"
	}
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// fakeJournal filters the fixture by time and identifier like the real query.
func fakeJournal(lines ...string) (Journal, *[]string) {
	es := ParseJSON(strings.NewReader(strings.Join(lines, "\n")), MaxEntries, MaxBytes)
	var queries []string
	return func(since, until int64, idents ...string) ([]Entry, error) {
		queries = append(queries, strings.Join(idents, ","))
		var out []Entry
		for _, e := range es {
			if e.At/1e6 < since || e.At/1e6 > until {
				continue
			}
			for _, id := range idents {
				if e.Ident == id {
					out = append(out, e)
				}
			}
		}
		return out, nil
	}, &queries
}

// The real case: root logged in over SSH with a password, then `sudo systemctl stop monitoring-collector`.
func TestWhoSudoAfterPasswordLogin(t *testing.T) {
	j, _ := fakeJournal(
		rec(stopAt-3700, "sshd", "Accepted password for admin2 from 192.0.2.99 port 40000 ssh2", ""), // another login, earlier
		rec(stopAt-3699, "systemd-logind", "New session 7 of user admin2.", `"SESSION_ID":"7"`),
		rec(stopAt-600, "sshd", "Accepted password for root from 192.0.2.10 port 51234 ssh2", `"_AUDIT_SESSION":"12"`),
		rec(stopAt-599, "systemd-logind", "New session 12 of user root.", `"SESSION_ID":"12"`),
		rec(stopAt-2, "sudo", "    root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/systemctl stop monitoring-collector", `"_AUDIT_SESSION":"12"`),
		rec(stopAt-2, "systemd", "Stopping monitoring-collector...", `"UNIT":"monitoring-collector.service"`),
		rec(stopAt-1, "sudo", "    root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/systemctl status monitoring-prober", `"_AUDIT_SESSION":"12"`),
	)
	s := Who(j, "monitoring-collector", stopAt-2, stopAt)
	want := Stop{At: stopAt - 2, By: "root", Via: "sudo", TTY: "pts/0", From: "192.0.2.10", Auth: "password",
		Command: "/bin/systemctl stop monitoring-collector"}
	if s.At != want.At || s.By != want.By || s.Via != want.Via || s.TTY != want.TTY || s.From != want.From || s.Auth != want.Auth ||
		s.Command != want.Command || len(s.Sessions) != 0 {
		t.Fatalf("got %+v\nwant %+v", s, want)
	}
	// the prober was not stopped by that sudo line
	if p := Who(j, "monitoring-prober", stopAt-2, stopAt); p.Via != "unknown" || p.Command != "" {
		t.Errorf("prober: %+v", p)
	}
}

// sudo without a terminal (a script, CI): TTY=unknown or no TTY field at all; newer sudo adds fields.
func TestWhoSudoWithoutTTY(t *testing.T) {
	for _, msg := range []string{
		"runner : TTY=unknown ; PWD=/home/runner ; USER=root ; COMMAND=/usr/bin/systemctl stop monitoring-prober",
		"runner : PWD=/home/runner ; USER=root ; COMMAND=/usr/bin/systemctl stop monitoring-prober",
		"runner :  PWD=/home/runner/work/x/x ; USER=root ; COMMAND=/usr/bin/systemctl stop monitoring-prober", // seen on Ubuntu
		"runner : PWD=/home/runner ; USER=root ; ENV=A=b ; TSID=000001 ; COMMAND=/usr/bin/systemctl stop monitoring-prober",
	} {
		j, _ := fakeJournal(rec(stopAt-1, "sudo", msg, ""))
		s := Who(j, "monitoring-prober", 0, stopAt)
		if s.Via != "sudo" || s.By != "runner" || s.TTY != "" || s.Command != "/usr/bin/systemctl stop monitoring-prober" {
			t.Errorf("%q: %+v", msg, s)
		}
	}
}

// A user with a key, sudo with a glob; no audit session on the sudo line: the user's latest login counts.
func TestWhoSudoAfterPublickeyLogin(t *testing.T) {
	j, _ := fakeJournal(
		rec(stopAt-90000, "sshd", "Accepted publickey for ops from 192.0.2.20 port 1111 ssh2: ED25519 SHA256:abc", ""),
		rec(stopAt-89999, "systemd-logind", "New session 3 of user ops.", ""),
		rec(stopAt-7200, "sshd-session", "Accepted publickey for ops from 192.0.2.21 port 2222 ssh2: ED25519 SHA256:abc", ""),
		rec(stopAt-7199, "systemd-logind", "New session 9 of user ops.", ""),
		rec(stopAt-30, "sudo", "ops : TTY=pts/3 ; PWD=/home/ops ; USER=root ; COMMAND=/usr/bin/systemctl stop 'monitoring-*'", ""),
		rec(stopAt-29, "systemd", "Stopping monitoring-prober.service - monitoring-prober...", `"UNIT":"monitoring-prober.service"`),
	)
	s := Who(j, "monitoring-prober", stopAt-29, stopAt)
	if s.By != "ops" || s.Via != "sudo" || s.TTY != "pts/3" || s.From != "192.0.2.21" || s.Auth != "publickey" || s.At != stopAt-29 ||
		!strings.Contains(s.Command, "monitoring-*") {
		t.Fatalf("got %+v", s)
	}
}

// root ran systemctl itself: no sudo line. The answer stays "unknown" with the logins open at that time; one
// login = that person.
func TestWhoDirectRootStop(t *testing.T) {
	lines := []string{
		rec(stopAt-5000, "sshd", "Accepted password for ops from 192.0.2.30 port 3333 ssh2", ""),
		rec(stopAt-4999, "systemd-logind", "New session 20 of user ops.", ""),
		rec(stopAt-4000, "systemd-logind", "Removed session 20.", ""), // closed before the stop
		rec(stopAt-300, "sshd", "Accepted keyboard-interactive/pam for root from 192.0.2.10 port 4444 ssh2", ""),
		rec(stopAt-299, "systemd-logind", "New session 21 of user root.", ""),
		rec(stopAt-1, "systemd", "Stopping monitoring-collector...", `"UNIT":"monitoring-collector.service"`),
	}
	j, _ := fakeJournal(lines...)
	s := Who(j, "monitoring-collector", stopAt-1, stopAt)
	if s.Via != "unknown" || s.Command != "" || len(s.Sessions) != 1 || s.By != "root" || s.From != "192.0.2.10" || s.Auth != "password" {
		t.Fatalf("got %+v", s)
	}
	if x := s.Sessions[0]; x.ID != "21" || x.User != "root" || x.At != stopAt-299 {
		t.Errorf("session %+v", x)
	}
	// two people logged in: no guess, both listed (newest first)
	lines = append(lines, rec(stopAt-100, "sshd", "Accepted publickey for ops from 192.0.2.31 port 5555 ssh2", ""),
		rec(stopAt-99, "systemd-logind", "New session 22 of user ops.", ""))
	j, _ = fakeJournal(lines...)
	s = Who(j, "monitoring-collector", stopAt-1, stopAt)
	if s.Via != "unknown" || s.By != "" || s.From != "" || len(s.Sessions) != 2 || s.Sessions[0].ID != "22" || s.Sessions[0].Auth != "publickey" ||
		s.Sessions[1].ID != "21" {
		t.Fatalf("two sessions: %+v", s)
	}
}

// A user without sudo authenticated through polkit: via direct.
func TestWhoPolkit(t *testing.T) {
	j, _ := fakeJournal(
		rec(stopAt-200, "sshd", "Accepted password for dev from 192.0.2.40 port 6666 ssh2", ""),
		rec(stopAt-199, "systemd-logind", "New session 30 of user dev.", ""),
		rec(stopAt-3, "polkitd", "Operator of unix-session:30 successfully authenticated as unix-user:root to gain ONE-SHOT authorization for action org.freedesktop.systemd1.manage-units for system-bus-name::1.85 [systemctl stop monitoring-collector] (owned by unix-user:dev)", ""),
	)
	s := Who(j, "monitoring-collector", stopAt-3, stopAt)
	if s.Via != "direct" || s.By != "dev" || s.From != "192.0.2.40" || s.Auth != "password" || s.Command != "systemctl stop monitoring-collector" {
		t.Fatalf("got %+v", s)
	}
}

// No journal data at all (journald volatile and rotated, or nothing logged): unknown, nothing invented.
func TestWhoNoData(t *testing.T) {
	j, _ := fakeJournal()
	s := Who(j, "monitoring-collector", 0, stopAt)
	if s.At != stopAt || s.Via != "unknown" || s.By != "" || s.From != "" || s.Auth != "" || s.Command != "" || s.TTY != "" || len(s.Sessions) != 0 {
		t.Fatalf("got %+v", s)
	}
	// a refused sudo (wrong password) ran nothing
	j, _ = fakeJournal(rec(stopAt-5, "sudo", "bob : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/systemctl stop monitoring-collector", ""))
	if s := Who(j, "monitoring-collector", 0, stopAt); s.Via != "unknown" || s.By != "" {
		t.Fatalf("refused sudo counted: %+v", s)
	}
}

func TestStopsUnit(t *testing.T) {
	for cmd, want := range map[string]bool{
		"/bin/systemctl stop monitoring-collector":               true,
		"/usr/bin/systemctl stop monitoring-collector.service":   true,
		"/usr/bin/systemctl disable --now monitoring-collector":  true,
		"/usr/bin/systemctl mask monitoring-collector":           true,
		"/usr/bin/systemctl kill -s KILL monitoring-collector":   true,
		"/sbin/service monitoring-collector stop":                true,
		"/usr/bin/systemctl stop monitoring-*":                   true,
		"/usr/bin/systemctl restart monitoring-collector":        false,
		"/usr/bin/systemctl status monitoring-collector":         false,
		"/usr/bin/systemctl stop monitoring-collector-old":       false,
		"/usr/bin/systemctl stop monitoring-prober":              false,
		"/usr/bin/vim /opt/monitoring/stop monitoring-collector": false, // whole words only
	} {
		if got := StopsUnit(cmd, "monitoring-collector"); got != want {
			t.Errorf("%q: got %v", cmd, got)
		}
	}
}

func TestParseShow(t *testing.T) {
	out := "LoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=enabled\nResult=success\n" +
		"ActiveEnterTimestamp=Tue 2026-12-01 05:00:00 UTC\nActiveExitTimestamp=Tue 2026-12-01 06:00:00 UTC\n" +
		"InactiveEnterTimestamp=Tue 2026-12-01 06:00:02 UTC\nStateChangeTimestamp=Tue 2026-12-01 06:00:02 UTC\n"
	u, err := ParseShow("monitoring-collector", []byte(out))
	if err != nil || !u.Down() || u.InactEnter != 1796104802 || u.ActiveExit != 1796104800 || u.Since() != 1796104802 || u.FileState != "enabled" {
		t.Fatalf("%+v %v", u, err)
	}
	u, _ = ParseShow("x", []byte("LoadState=not-found\nActiveState=inactive\nInactiveEnterTimestamp=\nActiveEnterTimestamp=n/a\n"))
	if u.InactEnter != 0 || u.ActiveEnter != 0 || u.Since() != 0 {
		t.Errorf("%+v", u)
	}
	if _, err := ParseShow("x", []byte("Failed to connect to bus")); err == nil {
		t.Error("garbage parsed")
	}
	if bin, args := ShowArgs("monitoring-prober"); bin != "env" || args[0] != "TZ=UTC" || args[4] != "monitoring-prober.service" {
		t.Errorf("%s %v", bin, args)
	}
}

func TestParseJSONCaps(t *testing.T) {
	in := strings.Join([]string{
		rec(1, "sshd", "a", ""),
		`{"__REALTIME_TIMESTAMP":"2000000","SYSLOG_IDENTIFIER":"sshd","MESSAGE":[104,105]}`, // binary message: skipped
		`not json`,
		rec(3, "sshd", strings.Repeat("x", 5000), ""),
		rec(4, "sshd", "d", ""),
	}, "\n")
	es := ParseJSON(strings.NewReader(in), 2, MaxBytes)
	if len(es) != 2 || es[0].Msg != "a" || len(es[1].Msg) != maxMsg || es[1].At != 3000000 {
		t.Fatalf("%+v", es)
	}
	if es := ParseJSON(strings.NewReader(in), 100, 10); len(es) != 0 {
		t.Errorf("byte cap: %+v", es)
	}
}

func TestJournalArgsFixed(t *testing.T) {
	a := strings.Join(JournalArgs(100, 200, "sudo", "systemd"), " ")
	if a != "-o json --no-pager -q --since @100 --until @200 -n 20000 SYSLOG_IDENTIFIER=sudo SYSLOG_IDENTIFIER=systemd" {
		t.Fatal(a)
	}
}

// Lookup: only "loaded" units that are down get a lookup.
func TestLookup(t *testing.T) {
	j, _ := fakeJournal(rec(stopAt-1, "sudo", "root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/systemctl stop monitoring-collector", ""))
	show := func(u string) (Unit, error) {
		if u == "monitoring-collector" {
			return Unit{Name: u, LoadState: "loaded", ActiveState: "inactive", InactEnter: stopAt}, nil
		}
		return Unit{Name: u, LoadState: "loaded", ActiveState: "active", ActiveEnter: 5}, nil
	}
	r := Lookup(show, j, stopAt+60)
	if r.WrittenAt != stopAt+60 || len(r.Units) != 1 || r.Units[0].Name != "monitoring-collector" || r.Units[0].StoppedAt != stopAt ||
		r.Units[0].Stop.Via != "sudo" {
		t.Fatalf("%+v", r)
	}
}

// Write never follows a link the agent user put at the result's name; Load caps and cleans.
func TestWriteLoad(t *testing.T) {
	pre := t.TempDir()
	if err := os.MkdirAll(filepath.Join(pre, "agent"), 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(pre, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(pre, filepath.FromSlash(ResultFile))
	linked := runtime.GOOS != "windows" && os.Symlink(victim, p) == nil
	long := strings.Repeat("y", 400)
	r := Result{WrittenAt: 9, Units: []UnitResult{{Name: "monitoring-collector", StoppedAt: 8,
		Stop: Stop{At: 8, By: "root\x1b[31m", Via: "bogus", Auth: "hostbased", Command: long}}}}
	if err := Write(pre, r); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("followed the link: %q", b)
	}
	if fi, err := os.Lstat(p); err != nil || fi.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("result is not a file (linked=%v): %v", linked, err)
	}
	got, err := Load(pre)
	if err != nil || len(got.Units) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	s := got.Units[0].Stop
	if s.By != "root[31m" || s.Via != "unknown" || s.Auth != "" || len(s.Command) != 256 {
		t.Errorf("not cleaned: %+v", s)
	}
	if err := os.WriteFile(p, []byte(strings.Repeat(" ", MaxResult+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(pre); err == nil {
		t.Error("oversized result read")
	}
	if r, err := Load(t.TempDir()); err != nil || len(r.Units) != 0 {
		t.Errorf("missing file: %+v %v", r, err)
	}
}

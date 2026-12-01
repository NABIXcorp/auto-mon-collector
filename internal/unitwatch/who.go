package unitwatch

import (
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Journal returns the journal records of the given SYSLOG_IDENTIFIERs between since and until (unix seconds), in
// time order. The real one runs journalctl with JournalArgs (root); tests use fixtures.
type Journal func(since, until int64, idents ...string) ([]Entry, error)

// Journal caps: records and bytes read per query.
const (
	MaxEntries = 20000
	MaxBytes   = 16 << 20
)

// JournalArgs: the journalctl arguments of one query. Only times and fixed identifiers: no free-text pattern.
func JournalArgs(since, until int64, idents ...string) []string {
	args := []string{"-o", "json", "--no-pager", "-q", "--since", "@" + strconv.FormatInt(since, 10),
		"--until", "@" + strconv.FormatInt(until, 10), "-n", strconv.Itoa(MaxEntries)}
	for _, id := range idents {
		args = append(args, "SYSLOG_IDENTIFIER="+id) // the same field twice = OR
	}
	return args
}

// The windows around a stop (seconds).
const (
	nearBefore   = 180       // a stop command before the unit left "active" (stopping takes time)
	nearAfter    = 5         //
	loginsBefore = 7 * 86400 // logind sessions: logins up to 7 days before the stop
	sshdBefore   = 60        // the sshd "Accepted" line before its logind session
	sshdFallback = 86400     // no logind: the user's latest SSH login within a day
	stopVerbs    = "stop kill mask disable"
)

var (
	// "root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/systemctl stop monitoring-collector"; a line with a
	// reason before TTY (wrong password, command not allowed) does not match: nothing ran
	// (only KEY=value fields before COMMAND; without a terminal sudo writes no TTY field and two spaces after the
	// colon: "runner :  PWD=... ; USER=root ; COMMAND=...", seen on Ubuntu)
	sudoRE = regexp.MustCompile(`^\s*([^\s:]+) :\s+((?:[A-Z_]+=[^;]* ; )*)COMMAND=(.+)$`)
	ttyRE  = regexp.MustCompile(`(?:^| )TTY=([^ ;]+) ;`)
	// polkit: a user without sudo authenticated for systemctl
	polkitRE    = regexp.MustCompile(`^Operator of unix-session:(\S+) successfully authenticated as unix-user:\S+ to gain .*authorization for action org\.freedesktop\.systemd1\.manage-units .*\[(.*)\] \(owned by unix-user:([^)\s]+)\)`)
	newSessRE   = regexp.MustCompile(`^New session (\S+) of user (\S+?)\.?$`)
	removedRE   = regexp.MustCompile(`^Removed session (\S+?)\.?$`)
	acceptedRE  = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port \d+`)
	sshdIdents  = []string{"sshd", "sshd-session", "sshd-auth"} // OpenSSH 9.8+ logs from sshd-session / sshd-auth
	nearIdents  = []string{"sudo", "polkitd", "systemd"}
	loginIdents = []string{"systemd-logind"}
)

// StopsUnit: cmd (a command line) stops / kills / masks / disables unit (name without .service; also a glob such
// as monitoring-*).
func StopsUnit(cmd, unit string) bool {
	verb, target := false, false
	for _, t := range strings.Fields(cmd) {
		t = strings.Trim(t, `"'`)
		if strings.Contains(" "+stopVerbs+" ", " "+t+" ") {
			verb = true
		}
		n := strings.TrimSuffix(t, ".service")
		if n == unit {
			target = true
		} else if strings.ContainsAny(n, "*?[") {
			if ok, _ := path.Match(n, unit); ok {
				target = true
			}
		}
	}
	return verb && target
}

type login struct {
	id, user  string
	at, until int64 // seconds; until 0 = still open
}

// Who looks up who stopped unit: exitAt = ActiveExitTimestamp, stopAt = InactiveEnterTimestamp (unix seconds).
// Journal errors leave the answer "unknown" (nothing is invented).
func Who(j Journal, unit string, exitAt, stopAt int64) Stop {
	s := Stop{At: stopAt, Via: "unknown"}
	from := exitAt
	if from <= 0 || from > stopAt {
		from = stopAt
	}
	near, _ := j(from-nearBefore, stopAt+nearAfter, nearIdents...)
	session := ""
	for _, e := range near {
		switch e.Ident {
		case "systemd":
			if e.Unit == unit+".service" && strings.HasPrefix(e.Msg, "Stopping") {
				s.At = e.At / 1e6
			}
		case "sudo":
			if m := sudoRE.FindStringSubmatch(e.Msg); m != nil && StopsUnit(m[3], unit) {
				tty := ""
				if t := ttyRE.FindStringSubmatch(m[2]); t != nil && t[1] != "unknown" {
					tty = t[1]
				}
				s.By, s.TTY, s.Command, s.Via, session = m[1], tty, strings.TrimSpace(m[3]), "sudo", e.AuditSession
			}
		case "polkitd":
			if m := polkitRE.FindStringSubmatch(e.Msg); m != nil && StopsUnit(m[2], unit) {
				s.By, s.TTY, s.Command, s.Via, session = m[3], "", strings.TrimSpace(m[2]), "direct", m[1]
			}
		}
	}
	logins := loginsAt(j, stopAt)
	if s.Via != "unknown" {
		var l *login
		for i := range logins { // newest first
			if session != "" && logins[i].id == session {
				l = &logins[i]
				break
			}
		}
		if l == nil {
			for i := range logins {
				if logins[i].user == s.By && logins[i].at <= stopAt {
					l = &logins[i]
					break
				}
			}
		}
		if l != nil {
			s.From, s.Auth = sshdLogin(j, l.user, l.at-sshdBefore, l.at+nearAfter)
		} else if len(logins) == 0 { // no logind records: the user's latest SSH login before the stop
			s.From, s.Auth = sshdLogin(j, s.By, stopAt-sshdFallback, stopAt)
		}
		return s.Clean()
	}
	// no stop command in the journal (root ran systemctl itself, a kill, a crash): the logins open at that time
	for _, l := range logins {
		if l.at > stopAt || (l.until > 0 && l.until < stopAt) {
			continue
		}
		if len(s.Sessions) == MaxSessions {
			break
		}
		f, a := sshdLogin(j, l.user, l.at-sshdBefore, l.at+nearAfter)
		s.Sessions = append(s.Sessions, Session{ID: l.id, User: l.user, At: l.at, From: f, Auth: a})
	}
	if len(s.Sessions) == 1 { // only one person was logged in
		s.By, s.From, s.Auth = s.Sessions[0].User, s.Sessions[0].From, s.Sessions[0].Auth
	}
	return s.Clean()
}

// loginsAt: the logind sessions opened up to loginsBefore before stopAt, newest first, with their end (if any).
func loginsAt(j Journal, stopAt int64) []login {
	es, _ := j(stopAt-loginsBefore, stopAt+nearAfter, loginIdents...)
	byID := map[string]*login{}
	var order []*login
	for _, e := range es {
		if m := newSessRE.FindStringSubmatch(e.Msg); m != nil {
			l := &login{id: m[1], user: m[2], at: e.At / 1e6}
			byID[m[1]] = l
			order = append(order, l)
		} else if m := removedRE.FindStringSubmatch(e.Msg); m != nil {
			if l := byID[m[1]]; l != nil && l.until == 0 {
				l.until = e.At / 1e6
			}
		}
	}
	out := make([]login, 0, len(order))
	for _, l := range order {
		out = append(out, *l)
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].at > out[b].at })
	return out
}

// sshdLogin: the latest "Accepted <method> for <user> from <ip>" in [since, until]: the address and the method
// (password | publickey | "").
func sshdLogin(j Journal, user string, since, until int64) (from, auth string) {
	if user == "" {
		return "", ""
	}
	es, _ := j(since, until, sshdIdents...)
	for _, e := range es {
		if m := acceptedRE.FindStringSubmatch(e.Msg); m != nil && m[2] == user {
			from, auth = m[3], authOf(m[1])
		}
	}
	return from, auth
}

func authOf(method string) string {
	switch {
	case method == "publickey":
		return "publickey"
	case method == "password", strings.HasPrefix(method, "keyboard-interactive"):
		return "password"
	}
	return ""
}

// Lookup is the root command's work: every watched unit that is down gets a Who. show = `systemctl show` of one
// unit (ShowArgs), now = the write time.
func Lookup(show func(unit string) (Unit, error), j Journal, now int64) Result {
	r := Result{WrittenAt: now, Units: []UnitResult{}}
	for _, name := range Units {
		u, err := show(name)
		if err != nil || u.LoadState != "loaded" || !u.Down() || u.InactEnter == 0 {
			continue
		}
		r.Units = append(r.Units, UnitResult{Name: name, StoppedAt: u.InactEnter, Stop: Who(j, name, u.ActiveExit, u.InactEnter)})
	}
	return r
}

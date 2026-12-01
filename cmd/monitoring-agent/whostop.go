package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/NABIXcorp/auto-mon-collector/internal/unitwatch"
)

// whoStopTimeout: the whole lookup (the unit's TimeoutStartSec is 2 min).
const whoStopTimeout = 90 * time.Second

// whoStopCmd (v0.39.0) is `monitoring-agent who-stopped`, run as root by the unit monitoring-whostop (started by the
// agent after a stop): `systemctl show` of the watched units, the journal with fixed filters around each stop,
// <prefix>/agent/unitstop.json. It takes no input from the agent: nothing but --prefix.
func whoStopCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("who-stopped", flag.ContinueOnError)
	fs.SetOutput(stderr)
	prefix := fs.String("prefix", "/opt/monitoring", "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	ctx, cancel := context.WithTimeout(context.Background(), whoStopTimeout)
	defer cancel()
	show := func(unit string) (unitwatch.Unit, error) {
		bin, a := unitwatch.ShowArgs(unit)
		out, err := exec.CommandContext(ctx, bin, a...).Output()
		if err != nil {
			return unitwatch.Unit{}, err
		}
		return unitwatch.ParseShow(unit, out)
	}
	journal := func(since, until int64, idents ...string) ([]unitwatch.Entry, error) {
		c := exec.CommandContext(ctx, "journalctl", unitwatch.JournalArgs(since, until, idents...)...)
		var errb bytes.Buffer
		c.Stderr = &limited{w: &errb, n: 2048}
		out, err := c.StdoutPipe()
		if err != nil {
			return nil, err
		}
		if err := c.Start(); err != nil {
			fmt.Fprintf(stderr, "who-stopped: journalctl: %v\n", err)
			return nil, err
		}
		es := unitwatch.ParseJSON(out, unitwatch.MaxEntries, unitwatch.MaxBytes)
		_, _ = io.Copy(io.Discard, out) // the rest beyond the caps
		err = c.Wait()
		// counts only (never the records): enough to tell "nothing logged" from "journal not readable"
		fmt.Fprintf(stdout, "who-stopped: journal %v %d..%d: %d records\n", idents, since, until, len(es))
		if err != nil || errb.Len() > 0 {
			fmt.Fprintf(stderr, "who-stopped: journalctl: %v %s\n", err, strings.TrimSpace(errb.String()))
		}
		return es, err
	}
	r := unitwatch.Lookup(show, journal, time.Now().Unix())
	if err := unitwatch.Write(*prefix, r); err != nil {
		fmt.Fprintf(stderr, "who-stopped: write %s: %v\n", unitwatch.ResultFile, err)
		return exitPlan
	}
	for _, u := range r.Units {
		fmt.Fprintf(stdout, "who-stopped: %s stopped at %s: by %q via %s from %q (%s)\n", u.Name,
			time.Unix(u.Stop.At, 0).UTC().Format(time.RFC3339), u.Stop.By, u.Stop.Via, u.Stop.From, u.Stop.Auth)
	}
	if len(r.Units) == 0 {
		fmt.Fprintln(stdout, "who-stopped: no watched unit is stopped")
	}
	return exitOK
}

// limited keeps the first n bytes written (journalctl's error lines), drops the rest.
type limited struct {
	w io.Writer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if l.n > 0 {
		k := min(len(p), l.n)
		_, _ = l.w.Write(p[:k])
		l.n -= k
	}
	return len(p), nil
}

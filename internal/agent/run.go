package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NABIXcorp/auto-mon-collector/internal/generate"
)

// KeyFile (below the prefix): the host's Ed25519 private key (seed, base64), monitoring-agent 600.
const KeyFile = "agent/key"

// Config of one agent process.
type Config struct {
	Prefix   string
	Host     string            // "" = os.Hostname() (the collector's host.name source)
	Versions map[string]string // reported with every status
	Run      Runner
	HTTP     *http.Client
	Log      *log.Logger
	Now      func() time.Time
	// test knobs (0 = defaults)
	NotEnrolledWait time.Duration // 15 s
	MaxBackoff      time.Duration // 5 min
	UnauthRetry     time.Duration // 12 s: one quick retry after the FIRST 401 (v0.14.0)
	// v0.34.0 (docker metrics): the cgroup root, the listen address and the refresh time
	DockerCgroup string        // /sys/fs/cgroup
	DockerAddr   string        // 127.0.0.1:9479
	DockerEvery  time.Duration // 60 s
}

// Local is the host owner's side: answers (own probes + agent section) and the effective allowlist.
type Local struct {
	HostName string // answers host_name ("" = the OS hostname): the name the agent enrols and reports as
	Probes   generate.Probes
	Agent    generate.Agent
	Allow    generate.Allow              // effective: template + answers extras + the control plane's overlay (v0.26.0)
	Base     generate.Allow              // template + answers extras (what the overlay is checked against)
	Services map[string]generate.Service // v0.33.0: the answers' services (a locked kind refuses a switch)
	// v0.35.0: Agent above is EFFECTIVE (the answers + the control plane's installed settings, answers win; it still
	// knows the keys the answers pin); SettingsCP is that installed set (revision 0 = none)
	SettingsCP generate.SettingsOverlay
	// v0.36.0: Answers = answers.yaml as written (the settings checks need the owner's values and pins, not the
	// effective copy); Values = the effective values of the settings groups (inventory settings_values)
	Answers generate.Answers
	Values  generate.SettingsValues
	// v0.37.0: SealKey = config/settings.pub ("" = no key yet); Passwords = config/settings-passwords.json (root's
	// "set" / "not set" per password key; nil = no file)
	SealKey   string
	Passwords map[string]string
}

// LoadLocal reads <prefix>/answers.yaml, the project template <prefix>/config/agent-allow.yaml (if any) and the
// control plane's overlay <prefix>/config/agent-allow.cp.yaml (v0.26.0, if any and switched on).
func LoadLocal(prefix string) (Local, error) {
	var l Local
	a, err := generate.LoadAnswers(filepath.Join(prefix, "answers.yaml"))
	if err != nil {
		return l, err
	}
	if a.Agent == nil {
		return l, errors.New("answers.yaml has no agent section: the agent is not configured on this host")
	}
	// v0.35.0: the control plane's settings switch agent.* (the one rule: generate.EffectiveAgent)
	raw := a
	a, sov, err := generate.EffectiveAnswers(a, prefix)
	if err != nil {
		return l, err
	}
	var tmpl generate.Allow
	p := filepath.Join(prefix, filepath.FromSlash(generate.AllowFile))
	if _, err := os.Stat(p); err == nil {
		if tmpl, err = generate.LoadAllow(p); err != nil {
			return l, err
		}
	}
	base, eff, err := generate.LocalAllow(tmpl, *a.Agent, prefix)
	if err != nil {
		return l, err
	}
	l = Local{HostName: a.HostName, Probes: a.Probes, Agent: *a.Agent, Allow: eff, Base: base, Services: a.Services, SettingsCP: sov,
		Answers: raw, Values: generate.SettingsValuesOf(a)}
	// v0.37.0: what root wrote for sealed passwords (an unreadable file = not reported)
	l.SealKey, _ = generate.LoadSealPub(prefix)
	l.Passwords, _ = generate.LoadPasswordState(prefix)
	return l, nil
}

func (c *Config) defaults() {
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: 90 * time.Second} // > the 60 s long poll
	}
	if c.Log == nil {
		c.Log = log.New(os.Stderr, "", 0) // journald adds the time
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.NotEnrolledWait == 0 {
		c.NotEnrolledWait = 15 * time.Second
	}
	if c.MaxBackoff == 0 {
		c.MaxBackoff = 5 * time.Minute
	}
	if c.UnauthRetry == 0 {
		c.UnauthRetry = 12 * time.Second
	}
}

func loadKey(prefix string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(filepath.Join(prefix, filepath.FromSlash(KeyFile)))
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("key file is damaged: enrol again")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Run is the daemon loop. It never exits on errors (backoff instead), only when ctx ends.
func Run(ctx context.Context, cfg Config) error {
	cfg.defaults()
	lg := cfg.Log
	backoff := time.Duration(0)
	wait := func(base time.Duration) bool {
		if backoff == 0 {
			backoff = 5 * time.Second
		} else if backoff *= 2; backoff > cfg.MaxBackoff {
			backoff = cfg.MaxBackoff
		}
		if base > backoff {
			backoff = base
		}
		return sleep(ctx, backoff/2+time.Duration(mrand.Int64N(int64(backoff/2)+1))) // jitter
	}
	seen := int64(0)  // highest revision handled (applied or rejected): never fetch the same one again
	unauth := 0       // 401s in a row
	sentInv := ""     // hash of the last inventory the control plane took (or refused): sent again only when it changes
	sentUnits := ""   // v0.39.0: the last unit report the control plane took (unitsKey)
	boot := cfg.Now() // v0.32.0: the first poll of this process starts a service scan
	var dk dockerExporter
	defer dk.stop()
	for ctx.Err() == nil {
		local, err := LoadLocal(cfg.Prefix)
		if err != nil {
			lg.Printf("agent: %v", err)
			if !sleep(ctx, cfg.NotEnrolledWait) {
				break
			}
			continue
		}
		key, err := loadKey(cfg.Prefix)
		if err != nil {
			lg.Printf("agent: not enrolled (%v): run `sudo monitoring-agent agent enrol --token-stdin`", err)
			if !sleep(ctx, cfg.NotEnrolledWait) {
				break
			}
			continue
		}
		dk.set(ctx, cfg, local.Agent.Docker.Allow)                 // v0.34.0: cgroup numbers for the collector
		cpKey, _ := generate.ParseKey(local.Agent.ControlPlaneKey) // validated with the answers
		st, err := LoadState(cfg.Prefix)
		if err != nil {
			lg.Printf("agent: %s: %v", StateFile, err)
		}
		seen = max(seen, st.Revision)
		host := hostOf(cfg.Host, local)
		cl := &Client{Base: local.Agent.URL, Host: host, Key: key, HTTP: cfg.HTTP, Now: cfg.Now}
		if !reportUpdateResult(ctx, cfg, cl, &st) || !reportSiteResult(ctx, cfg, cl, &st) || !reportAllowResult(ctx, cfg, cl, &st) ||
			!reportServicesResult(ctx, cfg, cl, &st) || !reportSettingsResult(ctx, cfg, cl, &st) {
			return nil
		}
		if !diskScanTick(ctx, cfg, cl, local.Agent.DiskScan.Allow, &st) {
			return nil
		}
		rescanTick(cfg, local.Agent.Rescan.Allow, boot, &st)
		// v0.39.0: unit watch (who stopped a unit, automatic start); a change is reported at once
		maint := activeMaint(st, cfg.Now())
		units := unitWatchTick(cfg, local.Agent.AutostartAfterDur(), maint)
		if k := unitsKey(units, maint); k != sentUnits {
			var refused *RefusedError
			switch err := cl.Report(ctx, Status{Revision: st.Revision, Result: "applied", Detail: unitsDetail(units), Versions: cfg.Versions,
				Units: units, Maintenance: maint}); {
			case ctx.Err() != nil:
				return nil
			case err == nil, errors.As(err, &refused):
				sentUnits = k
			default:
				lg.Printf("agent: unit report: %v (retried with the next poll)", err)
			}
		}
		if body, sum := inventoryBody(cfg.Prefix, cfg.Versions, st.Revision, local.Agent.Update.Allow, local.Agent.Site.Allow, local.Allow, local.Agent.AllowEdit, local.Agent.DiskScan.Allow, local.Agent.Rescan.Allow,
			local.Agent.ServicesEdit.Allow, invServices(cfg.Prefix, local.Agent), local.Agent.Docker.Allow, localSettings(local)); sum != sentInv {
			var refused *RefusedError
			switch err := cl.SendInventory(ctx, body); {
			case err == nil:
				sentInv = sum
				lg.Printf("agent: inventory sent (revision %d)", st.Revision)
			case errors.As(err, &refused):
				sentInv = sum // the same body gets the same answer: wait for a change (or the next start)
				lg.Printf("agent: inventory: %v (not sent again until it changes)", err)
			case ctx.Err() != nil:
				return nil
			default:
				lg.Printf("agent: inventory: %v (retried with the next poll)", err)
			}
		}
		raw, err := cl.Desired(ctx, seen)
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, ErrUnauthorized):
			// One quick retry first (a new request = a fresh nonce): right after a control-plane restart a proxy can
			// re-send the open long poll with the SAME nonce -> 401 "nonce reused"; before v0.14.0 the agent then
			// waited its full backoff (up to 5 min). A real refusal (revoked, clock skew) gets 401 again -> backoff.
			if unauth++; unauth == 1 {
				lg.Printf("agent: %v: retrying once in %s", err, cfg.UnauthRetry)
				if !sleep(ctx, cfg.UnauthRetry) {
					return nil
				}
				continue
			}
			lg.Printf("agent: %v", err)
			wait(cfg.MaxBackoff)
			continue
		case err != nil:
			lg.Printf("agent: %v (retrying)", err)
			wait(0)
			continue
		case raw == nil:
			backoff, unauth = 0, 0
			continue
		}
		backoff, unauth = 0, 0
		doc, refused, verr := Verify(raw, ed25519.PublicKey(cpKey), host, st.Revision, cfg.Now(), local.Allow)
		status := Status{Revision: doc.Revision, Versions: cfg.Versions, Refused: refused, Units: units, Maintenance: maint}
		deferred := false // v0.35.1: a root job waits for the running one: fetch this document again
		var rej *Reject
		switch {
		case errors.As(verr, &rej):
			status.Result, status.Detail = "rejected", rej.Reason
		case verr != nil:
			status.Result, status.Detail = "error", verr.Error()
		default:
			restarted, aerr := (&Applier{Prefix: cfg.Prefix, Run: cfg.Run}).Apply(local.Probes, doc.Probes)
			switch {
			case errors.As(aerr, &rej):
				status.Result, status.Detail = "rejected", rej.Reason
			case aerr != nil:
				status.Result, status.Detail = "error", aerr.Error()
			default:
				next := st
				next.Revision, next.Probes, next.At = doc.Revision, doc.Probes, cfg.Now().Unix()
				next.Maintenance = doc.Maintenance // v0.39.0: the document is complete: none = the window ends
				status.Maintenance = activeMaint(next, cfg.Now())
				// v0.16.0: an update request is handled once per id (a later revision may repeat it until the
				// control plane has the result). The id is saved BEFORE the root unit starts.
				var upd *UpdateStatus
				var site *SiteStatus
				var alw *AllowStatus
				var svc *ServicesStatus
				var stg *SettingsStatus
				start := false
				// v0.35.1: while the root unit still runs an earlier job, start no new one (a `systemctl start` of an
				// active unit is a no-op, so the new request would be lost while its revision counts as handled).
				// The revisions are not advanced: the next poll tries again.
				busy := pendingRootJob(doc, st) && rootJobBusy(cfg.Run)
				if busy {
					// keep the old document revision: the next poll fetches this document again and retries
					next.Revision, deferred = st.Revision, true
					lg.Printf("agent: %s still runs an earlier job; the new root job waits for the next poll", UpdateUnit)
				}
				if busy {
					// nothing: see above
				} else if u := doc.Update; u != nil && u.ID != st.UpdateID {
					us, ok := prepareUpdate(cfg.Prefix, local.Agent.Update, cfg.Versions[VersionKey], u, raw)
					upd, start, next.UpdateID = &us, ok, u.ID
				} else if s := doc.Site; s != nil && s.Revision != st.SiteRevision {
					// v0.23.0: one root job per document: an overlay set waits while an update is handed over
					ss, ok := prepareSite(cfg.Prefix, local.Agent.Site, s, raw)
					site, start, next.SiteRevision = &ss, ok, s.Revision
				} else if a := doc.Allow; a != nil && a.Revision != st.AllowRevision {
					// v0.26.0: the allowlist overlay, also one root job per document (after an update or an overlay set)
					as, ok := prepareAllow(cfg.Prefix, local, a, raw)
					alw, start, next.AllowRevision = &as, ok, a.Revision
				} else if sv := doc.Services; sv != nil && sv.Revision != st.ServicesRevision {
					// v0.33.0: the service switches, also one root job per document (after an update, an overlay
					// set or an allowlist overlay)
					ss, ok := prepareServices(cfg.Prefix, local, sv, raw)
					svc, start, next.ServicesRevision = &ss, ok, sv.Revision
				} else if sg := doc.Settings; sg != nil && sg.Revision != st.SettingsRevision {
					// v0.35.0: the agent settings, also one root job per document (after an update, an overlay set,
					// an allowlist overlay or service switches)
					gs, ok := prepareSettings(cfg.Prefix, local, sg, raw)
					stg, start, next.SettingsRevision = &gs, ok, sg.Revision
				}
				// v0.29.0: a disk scan request is not a root job: handled with anything else, once per id
				var dsc *DiskScanStatus
				if d := doc.DiskScan; d != nil && d.ID != st.DiskScanID {
					ds := requestDiskScan(cfg, local.Agent.DiskScan.Allow, d, &next)
					dsc = &ds
				}
				// v0.32.0: a service re-scan request, the same way (not a root job, once per id)
				var rsc *RescanStatus
				if r := doc.Rescan; r != nil && r.ID != st.RescanID {
					rs := requestRescan(cfg, local.Agent.Rescan.Allow, r, &next)
					rsc = &rs
				}
				if err := saveState(cfg.Prefix, next); err != nil {
					status.Result, status.Detail = "error", "applied, but "+StateFile+": "+err.Error()
					break
				}
				n := len(doc.Probes.TCP) + len(doc.Probes.HTTP) + len(doc.Probes.Ping)
				status.Result, status.Detail = "applied", fmt.Sprintf("%d probes", n)
				if len(refused) > 0 {
					status.Detail += fmt.Sprintf(", %d left out (allowlist)", len(refused))
					for _, r := range refused {
						lg.Printf("agent: probe %s left out: %s", r.Name, r.Reason)
					}
				}
				if restarted {
					status.Detail += ", Cloudprober restarted"
				}
				if start && upd != nil {
					us := startUpdate(cfg.Run, *upd)
					upd = &us
				}
				if start && site != nil {
					ss := startSite(cfg.Run, *site)
					site = &ss
				}
				if start && alw != nil {
					as := startAllow(cfg.Run, *alw)
					alw = &as
				}
				if start && svc != nil {
					ss := startServices(cfg.Run, *svc)
					svc = &ss
				}
				if start && stg != nil {
					gs := startSettings(cfg.Run, *stg)
					stg = &gs
				}
				if dsc != nil {
					status.DiskScan = dsc
					lg.Printf("agent: disk scan request %s: %s: %s", dsc.ID, dsc.Result, dsc.Detail)
				}
				if rsc != nil {
					status.Rescan = rsc
					lg.Printf("agent: service scan request %s: %s: %s", rsc.ID, rsc.Result, rsc.Detail)
				}
				if stg != nil {
					status.Settings = stg
					lg.Printf("agent: settings revision %d: %s: %s", stg.Revision, stg.Result, stg.Detail)
				}
				if svc != nil {
					status.Services = svc
					lg.Printf("agent: services revision %d: %s: %s", svc.Revision, svc.Result, svc.Detail)
				}
				if alw != nil {
					status.Allow = alw
					lg.Printf("agent: allowlist revision %d: %s: %s", alw.Revision, alw.Result, alw.Detail)
				}
				if site != nil {
					status.Site = site
					lg.Printf("agent: overlays revision %d: %s: %s", site.Revision, site.Result, site.Detail)
				}
				if upd != nil {
					status.Update = upd
					lg.Printf("agent: update %s to %s: %s: %s", upd.ID, upd.To, upd.Result, upd.Detail)
				}
			}
		}
		replay := doc.Revision <= seen // a control plane that sends an old revision again: do not spin on it
		if doc.Revision > seen && status.Result != "error" && !deferred {
			seen = doc.Revision // a rejected revision is not fetched again; an error is retried
		}
		lg.Printf("agent: revision %d %s: %s", doc.Revision, status.Result, status.Detail)
		if status.Result != "applied" {
			status.Maintenance = maint // not applied: the window of the document before stays
		}
		if err := cl.Report(ctx, status); err == nil {
			sentUnits = unitsKey(status.Units, status.Maintenance)
		} else if ctx.Err() == nil {
			lg.Printf("agent: report: %v", err)
		}
		if status.Result == "error" || replay || deferred {
			wait(0)
		}
	}
	return nil
}

// reportUpdateResult (v0.16.0) sends root's update result once (<prefix>/agent/update-result.json, id not reported
// yet). A refusal (4xx) also counts as reported; other errors are retried with the next poll. false = ctx ended.
func reportUpdateResult(ctx context.Context, cfg Config, cl *Client, st *State) bool {
	r, err := LoadUpdateResult(cfg.Prefix)
	if err != nil {
		cfg.Log.Printf("agent: %s: %v", UpdateResultFile, err)
		return true
	}
	if r.ID == "" || r.ID == st.UpdateReported {
		return true
	}
	s := Status{Revision: st.Revision, Result: "applied", Detail: "update " + r.ID + ": " + r.Result, Versions: cfg.Versions,
		Update: &UpdateStatus{ID: r.ID, Result: r.Result, Detail: r.Detail, From: r.From, To: r.To}}
	var refused *RefusedError
	switch err := cl.Report(ctx, s); {
	case ctx.Err() != nil:
		return false
	case err == nil, errors.As(err, &refused):
		if err != nil {
			cfg.Log.Printf("agent: update %s result: %v (not sent again)", r.ID, err)
		}
		next := *st
		next.UpdateReported = r.ID
		if err := saveState(cfg.Prefix, next); err != nil {
			cfg.Log.Printf("agent: %s: %v", StateFile, err)
			return true
		}
		*st = next
		cfg.Log.Printf("agent: update %s (%s -> %s): %s reported", r.ID, r.From, r.To, r.Result)
	default:
		cfg.Log.Printf("agent: update %s result: %v (retried with the next poll)", r.ID, err)
	}
	return true
}

// invAllow: the effective allowlist for the inventory (empty lists as [] so the console tells "none" from "unknown")
func invAllow(a generate.Allow) *InvAllow {
	nz := func(xs []string) []string {
		if xs == nil {
			return []string{}
		}
		return xs
	}
	ports := a.Ports
	if ports == nil {
		ports = []int{}
	}
	return &InvAllow{Domains: nz(a.Domains), Networks: nz(a.Networks), Ports: ports, MaxProbes: a.MaxProbes, MinIntervalS: a.MinIntervalS, Ping: a.Ping}
}

// maxInventory: a larger inventory.json is not sent (the control plane caps request bodies).
// v0.34.0: 256 KB (up to 300 containers in the docker section).
const maxInventory = 256 << 10

// inventoryBody builds the inventory request and its hash. v0.32.0: services_at (the file's mtime) is part of the
// body, so a scan that rewrote inventory.json is sent once even when only the time changed.
func inventoryBody(prefix string, versions map[string]string, revision int64, updateAllowed, siteAllowed bool, allow generate.Allow, edit generate.AgentAllowEdit, diskScan, rescan bool,
	servicesEdit bool, servicesCP *generate.ServicesOverlay, dockerAllowed bool, settings invSettings) ([]byte, string) {
	inv := Inventory{Versions: versions, Revision: revision, Services: json.RawMessage("null"), UpdateAllowed: updateAllowed, SiteAllowed: siteAllowed,
		Allow: invAllow(allow), AllowEdit: &InvAllowEdit{Allow: edit.Allow, Ping: edit.Ping, MaxProbes: edit.MaxProbes}, Addresses: hostAddrs(),
		DiskScan: diskScan, RescanAllowed: rescan, ServicesEdit: servicesEdit, ServicesCP: servicesCP, DockerAllowed: dockerAllowed,
		SettingsEdit: settings.Edit, SettingsPinned: settings.Pinned, SettingsCP: settings.CP, SettingsValues: settings.Values,
		SettingsSealKey: settings.SealKey, SettingsPasswords: settings.Passwords, AutostartAfter: settings.AutostartAfter}
	if inv.SettingsPinned == nil {
		inv.SettingsPinned = []string{}
	}
	p := filepath.Join(prefix, generate.InventoryFile)
	if fi, err := os.Stat(p); err == nil {
		inv.ServicesAt = fi.ModTime().Unix() // v0.32.0
	}
	b, err := os.ReadFile(p)
	switch {
	case os.IsNotExist(err):
		inv.Error = generate.InventoryFile + " missing: run `monitoring-agent update` (v0.15.0+)"
	case err != nil:
		inv.Error = err.Error()
	case len(b) > maxInventory:
		inv.Error = fmt.Sprintf("%s too large (%d bytes)", generate.InventoryFile, len(b))
	case !json.Valid(b):
		inv.Error = generate.InventoryFile + " is not valid JSON"
	default:
		var c bytes.Buffer
		_ = json.Compact(&c, b)
		inv.Services = c.Bytes()
	}
	body, _ := json.Marshal(inv)
	sum := sha256.Sum256(body)
	return body, hex.EncodeToString(sum[:])
}

// Enrol creates the host key, registers it with a one-time token and writes it (owner uid:gid, mode 600) only after
// the control plane accepted it.
func Enrol(ctx context.Context, prefix, host, token string, uid, gid int, httpc *http.Client) error {
	local, err := LoadLocal(prefix)
	if err != nil {
		return err
	}
	host = hostOf(host, local)
	if httpc == nil {
		httpc = &http.Client{Timeout: 30 * time.Second}
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	cl := &Client{Base: local.Agent.URL, Host: host, Key: priv, HTTP: httpc}
	if err := cl.Enrol(ctx, strings.TrimSpace(token)); err != nil {
		return err
	}
	p := filepath.Join(prefix, filepath.FromSlash(KeyFile))
	if err := writeAtomic(p, []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		return err
	}
	if uid < 0 {
		return nil // tests on a system without owners
	}
	return os.Lchown(p, uid, gid)
}

// hostOf: the name this agent enrols and reports as: the explicit one (tests), else the answers' host_name (the
// collector's host.name, e.g. "vm-web-01" on a VM called "docker"), else the OS hostname. The same name as the data.
func hostOf(explicit string, l Local) string {
	if explicit != "" {
		return explicit
	}
	if l.HostName != "" {
		return l.HostName
	}
	h, _ := os.Hostname()
	return h
}

// HostName: the name `agent enrol` uses for this host (see hostOf); "" when the answers cannot be read.
func HostName(prefix string) string {
	l, err := LoadLocal(prefix)
	if err != nil {
		return ""
	}
	return hostOf("", l)
}

// rootJobBusy: the root unit (update, overlay, allowlist, services, settings job) is running now.
func rootJobBusy(run Runner) bool {
	out, _ := run("systemctl", "is-active", UpdateUnit)
	switch strings.TrimSpace(lastLine(out)) {
	case "active", "activating", "deactivating", "reloading":
		return true
	}
	return false
}

// pendingRootJob: the document carries a root job the agent has not handled yet.
func pendingRootJob(doc Doc, st State) bool {
	return (doc.Update != nil && doc.Update.ID != st.UpdateID) || (doc.Site != nil && doc.Site.Revision != st.SiteRevision) ||
		(doc.Allow != nil && doc.Allow.Revision != st.AllowRevision) ||
		(doc.Services != nil && doc.Services.Revision != st.ServicesRevision) ||
		(doc.Settings != nil && doc.Settings.Revision != st.SettingsRevision)
}

package generate

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/NABIXcorp/auto-mon-collector/internal/version"
	"gopkg.in/yaml.v3"
)

// Agent (v0.13.0): `monitoring-agent agent` fetches a signed list of probes from a control plane and applies it to Cloudprober
// (docs/design.md, section 17). Only data comes from the control plane: no commands, no paths. The host owner
// decides here what may be probed at all (Allow); a probe outside it is rejected by the agent.
type Agent struct {
	URL             string `yaml:"url"`               // control plane base, e.g. https://agent.example.com/agent/
	ControlPlaneKey string `yaml:"control_plane_key"` // "ed25519:<base64>": the ONLY key that may sign probe lists
	Allow           Allow  `yaml:"allow,omitempty"`   // host extras, added to the project template (--agent-allow)
	// Update (v0.16.0): may the control plane ask this host to update monitoring-agent to a signed release (monitoring-agent self-update)?
	// Read ONLY from answers.yaml (root): the project template cannot switch it on for a whole fleet.
	Update AgentUpdate `yaml:"update,omitempty"`
	// Site (v0.23.0): may the control plane send collector overlays (processors only, see CheckSite)? Read ONLY
	// from answers.yaml (root), like Update.
	Site AgentSite `yaml:"site,omitempty"`
	// AllowEdit (v0.26.0): may the control plane add to this host's allowlist (config/agent-allow.cp.yaml), and up to
	// which ceilings? Read ONLY from answers.yaml (root), like Update and Site. See allowedit.go.
	AllowEdit AgentAllowEdit `yaml:"allow_edit,omitempty"`
	// DiskScan (v0.29.0): may this host list its biggest folders / files for the console (unit monitoring-diskscan,
	// read-only, CAP_DAC_READ_SEARCH)? Read ONLY from answers.yaml (root), like Update.
	DiskScan AgentDiskScan `yaml:"disk_scan,omitempty"`
	// Rescan (v0.32.0): may the agent re-run the service scan every 15 min (unit monitoring-scan, read-only, writes
	// only inventory.json)? Read ONLY from answers.yaml (root), like Update.
	Rescan AgentRescan `yaml:"rescan,omitempty"`
	// ServicesEdit (v0.33.0): may the control plane switch a found service on (config/services.cp.yaml: a FIXED list
	// of kinds that need no login)? Read ONLY from answers.yaml (root), like Update. See servicesedit.go.
	ServicesEdit AgentServicesEdit `yaml:"services_edit,omitempty"`
	// Docker (v0.34.0): may the scan list this host's containers (names, states, compose project: no environment, no
	// command, no mounts) and the agent export their CPU / memory from the cgroups? No Docker socket, no docker
	// group. Read ONLY from answers.yaml (root), like Update.
	Docker AgentDocker `yaml:"docker,omitempty"`
	// Settings (v0.35.0): which of the switches above (SettingKeys) the control plane may set
	// (config/settings.cp.yaml). Read ONLY from answers.yaml (root), like Update. A switch written here stays the
	// answers' (pinned). See settings.go.
	Settings AgentSettings `yaml:"settings,omitempty"`
	// AutostartAfter (v0.39.0): a Go duration; the agent starts monitoring-collector / monitoring-prober again when
	// one has been stopped (or failed) this long, unless the console set a maintenance window. "" = 10m, "0" = never.
	// Read ONLY from answers.yaml (root), like Update. See docs/unit-watch.md.
	AutostartAfter string `yaml:"autostart_after,omitempty"`

	// pinned (v0.35.0): the setting keys answers.yaml writes itself (LoadAnswers; nil = answers built in code)
	pinned map[string]bool
}

// AgentDocker is the host owner's switch for Docker container monitoring (internal/dockerinv). Default: off.
type AgentDocker struct {
	Allow bool `yaml:"allow,omitempty"` // false (default) = no docker section in inventory.json, no metrics, DOCKER_MON unset
}

// AgentRescan is the host owner's switch for the periodic service re-scan (`monitoring-agent scan`). Default: off.
type AgentRescan struct {
	Allow bool `yaml:"allow,omitempty"` // false (default) = no scan unit, every request refused
}

// AgentDiskScan is the host owner's switch for the disk scan (internal/diskscan). Default: off.
type AgentDiskScan struct {
	Allow   bool     `yaml:"allow,omitempty"`   // false (default) = no scanner unit, every request refused
	Exclude []string `yaml:"exclude,omitempty"` // absolute paths never walked (e.g. a private home); their size is not listed
}

func (d AgentDiskScan) validate() error {
	if len(d.Exclude) > 50 {
		return fmt.Errorf("agent.disk_scan.exclude: at most 50 paths")
	}
	for _, e := range d.Exclude {
		if !strings.HasPrefix(e, "/") || strings.Contains(e, "..") || strings.ContainsAny(e, "\n\x00") || len(e) > 512 {
			return fmt.Errorf("agent.disk_scan.exclude %q: an absolute path without ..", e)
		}
	}
	return nil
}

// AgentUpdate is the host owner's policy for remote monitoring-agent updates (docs/design.md, section 17). Default: off.
type AgentUpdate struct {
	Allow     bool   `yaml:"allow,omitempty"`     // false (default) = every update request is refused
	Downgrade bool   `yaml:"downgrade,omitempty"` // false (default) = only a newer release than the running one
	Window    string `yaml:"window,omitempty"`    // "HH:MM-HH:MM" local time (may span midnight); "" = any time
}

var windowRE = regexp.MustCompile(`^([01][0-9]|2[0-3]):([0-5][0-9])-([01][0-9]|2[0-3]):([0-5][0-9])$`)

// ParseWindow reads "HH:MM-HH:MM" as minutes after midnight [from, to). from > to = over midnight.
func ParseWindow(s string) (from, to int, err error) {
	m := windowRE.FindStringSubmatch(s)
	if m == nil {
		return 0, 0, fmt.Errorf("agent.update.window %q: HH:MM-HH:MM (local time, e.g. 01:00-05:00)", s)
	}
	n := func(i int) int { x, _ := strconv.Atoi(m[i]); return x }
	from, to = n(1)*60+n(2), n(3)*60+n(4)
	if from == to {
		return 0, 0, fmt.Errorf("agent.update.window %q: start and end are equal (leave it empty for any time)", s)
	}
	return from, to, nil
}

func (u AgentUpdate) validate() error {
	if u.Window == "" {
		return nil
	}
	_, _, err := ParseWindow(u.Window)
	return err
}

// Check is the host owner's policy for an update from the running monitoring-agent to target: allowed at all, and (unless
// downgrade) only to a newer release. running must be a release tag too, unless downgrades are allowed.
func (u AgentUpdate) Check(running, target string) error {
	if !u.Allow {
		return fmt.Errorf("remote update is off on this host (answers.yaml agent.update.allow)")
	}
	to, err := version.Parse(target)
	if err != nil {
		return err
	}
	if u.Downgrade {
		return nil
	}
	from, err := version.Parse(running)
	if err != nil {
		return fmt.Errorf("running monitoring-agent %q is not a release: cannot tell newer from older (agent.update.downgrade)", running)
	}
	if version.Compare(to, from) <= 0 {
		return fmt.Errorf("%s is not newer than the running %s (agent.update.downgrade is off)", target, running)
	}
	return nil
}

// InWindow: now (local time of the host) is inside the update window; no window = always.
func (u AgentUpdate) InWindow(now time.Time) error {
	if u.Window == "" {
		return nil
	}
	from, to, err := ParseWindow(u.Window)
	if err != nil {
		return err
	}
	m := now.Hour()*60 + now.Minute()
	in := from <= m && m < to
	if from > to { // over midnight, e.g. 22:00-04:00
		in = m >= from || m < to
	}
	if !in {
		return fmt.Errorf("outside the update window %s (host time %s)", u.Window, now.Format("15:04"))
	}
	return nil
}

// Allow limits what the control plane may ask for. Template (--agent-allow FILE, installed as
// config/agent-allow.yaml) + the host's agent.allow = the effective list: lists are joined; a number set on the
// host replaces the template's; ping is allowed when either allows it.
type Allow struct {
	// json (v0.26.0): the console overlay in the signed document ("allow": {"revision", "allow": {...}})
	Domains      []string `yaml:"domains,omitempty" json:"domains"`               // exact names or "*.suffix" (any depth below)
	Networks     []string `yaml:"networks,omitempty" json:"networks"`             // CIDRs for IP targets; empty = no IP targets
	Ports        []int    `yaml:"ports,omitempty" json:"ports"`                   // tcp ports and the ports of http(s) URLs
	MaxProbes    int      `yaml:"max_probes,omitempty" json:"max_probes"`         // default 30
	MinIntervalS int      `yaml:"min_interval_s,omitempty" json:"min_interval_s"` // default 15
	Ping         bool     `yaml:"ping,omitempty" json:"ping"`                     // ping probes allowed (the Cloudprober unit gets CAP_NET_RAW)
}

const (
	defaultMaxProbes   = 30
	defaultMinInterval = 15
	// AllowFile is the installed project template.
	AllowFile = "config/agent-allow.yaml"
)

var domainRE = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// LoadAllow reads a template file (strict: unknown keys are errors).
func LoadAllow(path string) (Allow, error) {
	var al Allow
	b, err := os.ReadFile(path)
	if err != nil {
		return al, err
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&al); err != nil && err.Error() != "EOF" {
		return al, fmt.Errorf("%s: %w", path, err)
	}
	if err := al.validate(); err != nil {
		return al, fmt.Errorf("%s: %w", path, err)
	}
	return al, nil
}

func (al Allow) validate() error {
	for _, d := range al.Domains {
		if !domainRE.MatchString(d) {
			return fmt.Errorf("agent allow: domain %q: lower-case DNS name or *.suffix", d)
		}
	}
	for _, n := range al.Networks {
		if _, _, err := net.ParseCIDR(n); err != nil {
			return fmt.Errorf("agent allow: network %q: a CIDR (e.g. 192.0.2.0/24)", n)
		}
	}
	for _, p := range al.Ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("agent allow: port %d: 1-65535", p)
		}
	}
	if al.MaxProbes < 0 || al.MaxProbes > 100 {
		return fmt.Errorf("agent allow: max_probes %d: 1-100", al.MaxProbes)
	}
	if al.MinIntervalS != 0 && (al.MinIntervalS < 10 || al.MinIntervalS > 3600) {
		return fmt.Errorf("agent allow: min_interval_s %d: 10-3600", al.MinIntervalS)
	}
	return nil
}

// Merge: template + host extras (see Allow). The result has the defaults filled in.
func (al Allow) Merge(host Allow) Allow {
	out := Allow{Ping: al.Ping || host.Ping, MaxProbes: al.MaxProbes, MinIntervalS: al.MinIntervalS}
	out.Domains = union(al.Domains, host.Domains)
	out.Networks = union(al.Networks, host.Networks)
	seen := map[int]bool{}
	for _, p := range append(append([]int{}, al.Ports...), host.Ports...) {
		if !seen[p] {
			seen[p] = true
			out.Ports = append(out.Ports, p)
		}
	}
	sort.Ints(out.Ports)
	if host.MaxProbes != 0 {
		out.MaxProbes = host.MaxProbes
	}
	if host.MinIntervalS != 0 {
		out.MinIntervalS = host.MinIntervalS
	}
	if out.MaxProbes == 0 {
		out.MaxProbes = defaultMaxProbes
	}
	if out.MinIntervalS == 0 {
		out.MinIntervalS = defaultMinInterval
	}
	return out
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// String is the effective allowlist in one line (printed by plan).
func (al Allow) String() string {
	or := func(xs []string) string {
		if len(xs) == 0 {
			return "-"
		}
		return strings.Join(xs, ",")
	}
	var ps []string
	for _, p := range al.Ports {
		ps = append(ps, strconv.Itoa(p))
	}
	return fmt.Sprintf("domains %s; networks %s; ports %s; max %d probes; interval >= %d s; ping %v",
		or(al.Domains), or(al.Networks), or(ps), al.MaxProbes, al.MinIntervalS, al.Ping)
}

func (a *Agent) validate() error {
	u, err := url.Parse(a.URL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("agent.url %q: https://host/path, no credentials / query", a.URL)
	}
	// http only to the loopback (tests, a local tunnel); everything else https
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return fmt.Errorf("agent.url %q: https only (http only for 127.0.0.1 / localhost)", a.URL)
	}
	if _, err := ParseKey(a.ControlPlaneKey); err != nil {
		return fmt.Errorf("agent.control_plane_key: %w", err)
	}
	if err := a.Update.validate(); err != nil {
		return err
	}
	if err := a.AllowEdit.validate(); err != nil {
		return err
	}
	if err := a.DiskScan.validate(); err != nil {
		return err
	}
	if err := a.Settings.validate(); err != nil {
		return err
	}
	if _, err := ParseAutostartAfter(a.AutostartAfter); err != nil {
		return err
	}
	return a.Allow.validate()
}

// DefaultAutostartAfter: agent.autostart_after when the answers do not set it.
const DefaultAutostartAfter = 10 * time.Minute

// ParseAutostartAfter reads agent.autostart_after: "" = DefaultAutostartAfter, "0" = off, else a Go duration from
// 1m to 24h.
func ParseAutostartAfter(s string) (time.Duration, error) {
	switch s {
	case "":
		return DefaultAutostartAfter, nil
	case "0", "0s", "0m":
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < time.Minute || d > 24*time.Hour {
		return 0, fmt.Errorf("agent.autostart_after %q: a duration from 1m to 24h (e.g. 10m), or 0 = off", s)
	}
	return d, nil
}

// AutostartAfterDur: the validated agent.autostart_after (an invalid value never passes LoadAnswers; here it
// counts as the default).
func (a Agent) AutostartAfterDur() time.Duration {
	d, err := ParseAutostartAfter(a.AutostartAfter)
	if err != nil {
		return DefaultAutostartAfter
	}
	return d
}

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ParseKey reads "ed25519:<standard base64 of 32 bytes>".
func ParseKey(s string) ([]byte, error) {
	const pre = "ed25519:"
	if !strings.HasPrefix(s, pre) {
		return nil, fmt.Errorf("%q: write it as ed25519:<base64>", s)
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, pre))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("ed25519 public key: 32 bytes, standard base64")
	}
	return b, nil
}

// ---- probe sets from the control plane

// Validate applies the answers rules for probes (the same for a list from the control plane).
func (p Probes) Validate() error { return p.validate() }

// Refused (v0.27.0): one probe left out of a list because the allowlist does not cover it.
type Refused struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// SplitAllow (v0.27.0): the probes the allowlist covers, and the ones it does not (each with its reason). Before,
// one probe outside the allowlist made the agent refuse the WHOLE list (and with it an update or overlay in the same
// document). The list-wide limits (count, interval) still refuse the whole list: the control plane keeps to them.
func (p Probes) SplitAllow(al Allow) (Probes, []Refused, error) {
	n := len(p.TCP) + len(p.HTTP) + len(p.Ping)
	if n > al.MaxProbes {
		return p, nil, fmt.Errorf("%d probes, allowed %d", n, al.MaxProbes)
	}
	if p.IntervalS != 0 && p.IntervalS < al.MinIntervalS {
		return p, nil, fmt.Errorf("interval %d s below the allowed %d s", p.IntervalS, al.MinIntervalS)
	}
	out := Probes{IntervalS: p.IntervalS}
	var refused []Refused
	keep := func(name string, err error) bool {
		if err != nil {
			refused = append(refused, Refused{Name: name, Reason: err.Error()})
			return false
		}
		return true
	}
	for _, t := range p.TCP {
		if keep(t.Name, Probes{TCP: []TCPProbe{t}}.CheckAllow(al)) {
			out.TCP = append(out.TCP, t)
		}
	}
	for _, h := range p.HTTP {
		if keep(h.Name, Probes{HTTP: []HTTPProbe{h}}.CheckAllow(al)) {
			out.HTTP = append(out.HTTP, h)
		}
	}
	for _, g := range p.Ping {
		if keep(g.Name, Probes{Ping: []PingProbe{g}}.CheckAllow(al)) {
			out.Ping = append(out.Ping, g)
		}
	}
	return out, refused, nil
}

// CheckAllow: every probe of p must be inside the effective allowlist. Nothing is resolved: IP literals must be in
// a network, names must match a domain; ports must be listed (http(s) URLs: the URL port or 80 / 443).
func (p Probes) CheckAllow(al Allow) error {
	n := len(p.TCP) + len(p.HTTP) + len(p.Ping)
	if n > al.MaxProbes {
		return fmt.Errorf("%d probes, allowed %d", n, al.MaxProbes)
	}
	if p.IntervalS != 0 && p.IntervalS < al.MinIntervalS {
		return fmt.Errorf("interval %d s below the allowed %d s", p.IntervalS, al.MinIntervalS)
	}
	port := func(name string, x int) error {
		for _, a := range al.Ports {
			if a == x {
				return nil
			}
		}
		return fmt.Errorf("%s: port %d not allowed", name, x)
	}
	for _, t := range p.TCP {
		if err := al.target(t.Name, t.Host); err != nil {
			return err
		}
		if err := port(t.Name, t.Port); err != nil {
			return err
		}
	}
	for _, h := range p.HTTP {
		u, err := url.Parse(h.URL)
		if err != nil {
			return fmt.Errorf("%s: bad URL", h.Name)
		}
		if err := al.target(h.Name, u.Hostname()); err != nil {
			return err
		}
		x := map[string]int{"http": 80, "https": 443}[u.Scheme]
		if u.Port() != "" {
			x, _ = strconv.Atoi(u.Port())
		}
		if err := port(h.Name, x); err != nil {
			return err
		}
	}
	if len(p.Ping) > 0 && !al.Ping {
		return fmt.Errorf("ping probes not allowed on this host")
	}
	for _, g := range p.Ping {
		if err := al.target(g.Name, g.Host); err != nil {
			return err
		}
	}
	return nil
}

func (al Allow) target(name, host string) error {
	if ip := net.ParseIP(host); ip != nil {
		for _, n := range al.Networks {
			if _, c, err := net.ParseCIDR(n); err == nil && c.Contains(ip) {
				return nil
			}
		}
		return fmt.Errorf("%s: address %s not in the allowed networks", name, host)
	}
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range al.Domains {
		if strings.HasPrefix(d, "*.") {
			if strings.HasSuffix(h, d[1:]) && len(h) > len(d)-1 {
				return nil
			}
		} else if h == d {
			return nil
		}
	}
	return fmt.Errorf("%s: host %s not in the allowed domains", name, host)
}

// MergeProbes: the answers' own probes + the control plane's (one Cloudprober config). The shorter interval wins.
// Names must stay unique (checked by Validate on the result).
func MergeProbes(local, remote Probes) Probes {
	out := Probes{IntervalS: local.IntervalS,
		TCP:  append(append([]TCPProbe{}, local.TCP...), remote.TCP...),
		HTTP: append(append([]HTTPProbe{}, local.HTTP...), remote.HTTP...),
		Ping: append(append([]PingProbe{}, local.Ping...), remote.Ping...)}
	if remote.IntervalS != 0 && (out.IntervalS == 0 || remote.IntervalS < out.IntervalS) {
		out.IntervalS = remote.IntervalS
	}
	return out
}

// ProbeFilesFor builds the Cloudprober files for a probe set. empty=true gives a config without probes (the agent
// keeps Cloudprober running, so a later list starts at once).
func ProbeFilesFor(p Probes, empty bool) *ProbeFiles {
	if p.Empty() && empty {
		return emptyProbeFiles()
	}
	return probeFiles(p)
}

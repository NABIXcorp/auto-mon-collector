// Package agenttest is a fake control plane for tests and the CI end-to-end run: it enrols hosts with a fixed
// token, checks the request signatures like a real control plane and serves signed probe documents that a test
// publishes through /_test/*. Never part of a release binary.
package agenttest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NABIXcorp/auto-mon-collector/internal/agent"
	"github.com/NABIXcorp/auto-mon-collector/internal/generate"
)

// Token is the one enrolment token the fake accepts.
const Token = "test-enrol-token-0123456789"

// Server is the fake control plane.
type Server struct {
	Priv ed25519.PrivateKey
	Poll time.Duration // long poll (default 2 s)
	// NoInventory: answer /v1/inventory with 404 (a control plane older than v0.15.0)
	NoInventory bool
	// v0.24.0 bootstrap: what /agent/v1/bootstrap hands out (OTLP = the fake backend, Allow = a YAML template)
	OTLP, Allow string

	mu       sync.Mutex
	hosts    map[string]ed25519.PublicKey
	docs     map[string][]byte // host -> raw signed document (the newest)
	revs     map[string]int64
	maxRev   map[string]int64
	force    map[string]bool // serve the stored document even when it is not newer than ?have= (replay test)
	statuses []agent.Status
	invs     []agent.Inventory
	invCalls int
	scans    [][]byte // v0.29.0: disk scan results received
	wake     chan struct{}
	refuse   int // answer the next N signed requests with 401 (a proxy re-sending an old request after a restart)
	// v0.36.0: the version the last bootstrap request carried
	bootVersion string
}

// BootstrapVersion: the installer version the last bootstrap request carried ("" = none).
func (s *Server) BootstrapVersion() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bootVersion
}

// Refuse401 makes the next n signed requests fail with 401 ("nonce reused" after a control-plane restart).
func (s *Server) Refuse401(n int) {
	s.mu.Lock()
	s.refuse = n
	s.mu.Unlock()
}

// New makes a fake with a fresh control-plane key.
func New() *Server {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &Server{Priv: priv, Poll: 2 * time.Second, hosts: map[string]ed25519.PublicKey{}, docs: map[string][]byte{},
		revs: map[string]int64{}, force: map[string]bool{}, maxRev: map[string]int64{}, wake: make(chan struct{})}
}

// PublicKey as written in the answers.
func (s *Server) PublicKey() string { return agent.EncodeKey(s.Priv.Public().(ed25519.PublicKey)) }

// Publish signs a document for host. tamper = change it after signing; key = sign with another key; expires = 0
// means +1 h. Returns the revision.
func (s *Server) Publish(host string, rev int64, p generate.Probes, expires int64, tamper, otherKey bool) int64 {
	return s.publish(host, rev, p, expires, tamper, otherKey, nil)
}

// PublishUpdate (v0.16.0) signs a newer document for host that also asks for a monitoring-agent update.
func (s *Server) PublishUpdate(host string, p generate.Probes, version, id string) int64 {
	return s.publish(host, 0, p, 0, false, false, map[string]any{"update": map[string]any{"version": version, "id": id}})
}

// PublishSite (v0.23.0) signs a newer document for host that also carries an overlay set (and, update != nil, an
// update request too).
func (s *Server) PublishSite(host string, p generate.Probes, siteRev int64, files map[string]string, update map[string]any) int64 {
	if files == nil {
		files = map[string]string{}
	}
	extra := map[string]any{"site": map[string]any{"revision": siteRev, "files": files}}
	if update != nil {
		extra["update"] = update
	}
	return s.publish(host, 0, p, 0, false, false, extra)
}

// PublishAllow (v0.26.0) signs a newer document for host that also carries an allowlist overlay (and the extra
// fields given, e.g. "update" or "site").
func (s *Server) PublishAllow(host string, p generate.Probes, allowRev int64, allow map[string]any, extra map[string]any) int64 {
	if allow == nil {
		allow = map[string]any{"domains": []any{}, "networks": []any{}, "ports": []any{}, "max_probes": 0, "min_interval_s": 0, "ping": false}
	}
	x := map[string]any{"allow": map[string]any{"revision": allowRev, "allow": allow}}
	for k, v := range extra {
		x[k] = v
	}
	return s.publish(host, 0, p, 0, false, false, x)
}

// PublishServices (v0.33.0) signs a newer document for host that also carries the service switches (set: kind ->
// {"on","port","status_path"}; nil = empty) and the extra fields given (e.g. "update" or "allow").
func (s *Server) PublishServices(host string, p generate.Probes, rev int64, set map[string]any, extra map[string]any) int64 {
	if set == nil {
		set = map[string]any{}
	}
	x := map[string]any{"services": map[string]any{"revision": rev, "set": set}}
	for k, v := range extra {
		x[k] = v
	}
	return s.publish(host, 0, p, 0, false, false, x)
}

// PublishSettings (v0.35.0) signs a newer document for host that also carries the agent settings (set: key -> bool;
// nil = empty) and the extra fields given (e.g. "update" or "services").
func (s *Server) PublishSettings(host string, p generate.Probes, rev int64, set map[string]bool, extra map[string]any) int64 {
	if set == nil {
		set = map[string]bool{}
	}
	x := map[string]any{"settings": map[string]any{"revision": rev, "set": set}}
	for k, v := range extra {
		x[k] = v
	}
	return s.publish(host, 0, p, 0, false, false, x)
}

func (s *Server) publish(host string, rev int64, p generate.Probes, expires int64, tamper, otherKey bool, extra map[string]any) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.force[host] = rev != 0 && rev <= s.revs[host] // an explicit old revision = a replay: served anyway
	if rev == 0 {
		rev = max(s.revs[host], s.maxRev[host]) + 1
	}
	s.maxRev[host] = max(s.maxRev[host], rev)
	now := time.Now().Unix()
	if expires == 0 {
		expires = now + 3600
	}
	doc := map[string]any{"host": host, "revision": rev, "issued_at": now, "expires_at": expires, "probes": p}
	for k, v := range extra {
		doc[k] = v
	}
	b, _ := json.Marshal(doc)
	c, _ := agent.CanonicalJSON(b)
	key := s.Priv
	if otherKey {
		_, key, _ = ed25519.GenerateKey(rand.Reader)
	}
	doc["sig"] = base64.StdEncoding.EncodeToString(ed25519.Sign(key, c))
	if tamper {
		doc["expires_at"] = expires + 1
	}
	raw, _ := json.Marshal(doc)
	s.docs[host], s.revs[host] = raw, rev
	close(s.wake)
	s.wake = make(chan struct{})
	return rev
}

// Statuses reported so far.
func (s *Server) Statuses() []agent.Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]agent.Status{}, s.statuses...)
}

// Inventories received so far, and the number of inventory requests (incl. the refused ones).
func (s *Server) Inventories() ([]agent.Inventory, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]agent.Inventory{}, s.invs...), s.invCalls
}

// DiskScans (v0.29.0): the disk scan results received so far (raw bodies).
func (s *Server) DiskScans() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte{}, s.scans...)
}

// PublishDiskScan (v0.29.0) signs a newer document for host that also asks for a disk scan.
func (s *Server) PublishDiskScan(host string, p generate.Probes, id string) int64 {
	return s.publish(host, 0, p, 0, false, false, map[string]any{"disk_scan": map[string]any{"id": id}})
}

// UnitReport (v0.39.0): a status the agent sent only because a watched unit changed (not an answer to a document
// or a root result).
func UnitReport(st agent.Status) bool {
	return strings.HasPrefix(st.Detail, "units: ") && st.Update == nil && st.Site == nil && st.Allow == nil && st.DiskScan == nil &&
		st.Rescan == nil && st.Services == nil && st.Settings == nil && len(st.Refused) == 0
}

// PublishMaintenance (v0.39.0) signs a newer document for host that also carries a maintenance window.
func (s *Server) PublishMaintenance(host string, p generate.Probes, until int64, reason, by string) int64 {
	return s.publish(host, 0, p, 0, false, false, map[string]any{"maintenance": map[string]any{"until": until, "reason": reason, "by": by}})
}

// PublishRescan (v0.32.0) signs a newer document for host that also asks for a service re-scan.
func (s *Server) PublishRescan(host string, p generate.Probes, id string) int64 {
	return s.publish(host, 0, p, 0, false, false, map[string]any{"rescan": map[string]any{"id": id}})
}

// Enrolled reports whether host has a key.
func (s *Server) Enrolled(host string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hosts[host] != nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/agent/v1/bootstrap": // checks the token, does not use it up (the enrolment does)
		var in struct {
			Host    string `json:"host"`
			Token   string `json:"token"`
			Version string `json:"version"` // v0.36.0
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Token != Token || in.Host == "" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "token not valid for this host"})
			return
		}
		s.mu.Lock()
		s.bootVersion = in.Version
		s.mu.Unlock()
		otlp := s.OTLP
		if otlp == "" {
			otlp = "http://127.0.0.1:4320"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"project": "CI", "host_name": in.Host,
			"agent": map[string]any{"control_plane_key": s.PublicKey(), "site_allow": true}, "use_mirror": true, // url: the console
			"allow": s.Allow, "otlp": map[string]string{"endpoint": otlp, "authorization": "Bearer smo_test"}})
	case "/agent/v1/enrol":
		var in struct {
			Host      string `json:"host"`
			Token     string `json:"token"`
			PublicKey string `json:"public_key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Token != Token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		k, err := generate.ParseKey(in.PublicKey)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		s.mu.Lock()
		s.hosts[in.Host] = k
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"host": in.Host, "control_plane_key": "ed25519:IGNORED"})
	case "/agent/v1/desired", "/agent/v1/status", "/agent/v1/inventory", "/agent/v1/diskscan":
		host, body, ok := s.verify(r)
		s.mu.Lock()
		if s.refuse > 0 {
			s.refuse--
			ok = false
		}
		s.mu.Unlock()
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/agent/v1/inventory" {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.invCalls++
			if s.NoInventory {
				http.NotFound(w, r)
				return
			}
			var inv agent.Inventory
			if err := json.Unmarshal(body, &inv); err != nil {
				http.Error(w, "bad inventory", http.StatusBadRequest)
				return
			}
			s.invs = append(s.invs, inv)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/agent/v1/diskscan" {
			s.mu.Lock()
			s.scans = append(s.scans, body)
			s.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Path == "/agent/v1/status" {
			var st agent.Status
			_ = json.Unmarshal(body, &st)
			s.mu.Lock()
			s.statuses = append(s.statuses, st)
			s.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		have, _ := strconv.ParseInt(r.URL.Query().Get("have"), 10, 64)
		poll := s.Poll
		if poll == 0 {
			poll = 2 * time.Second
		}
		deadline := time.After(poll)
		for {
			s.mu.Lock()
			doc, rev, wake, force := s.docs[host], s.revs[host], s.wake, s.force[host]
			s.mu.Unlock()
			if doc != nil && (rev > have || force) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(doc)
				return
			}
			select {
			case <-wake:
			case <-deadline:
				w.WriteHeader(http.StatusNoContent)
				return
			case <-r.Context().Done():
				return
			}
		}
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) verify(r *http.Request) (string, []byte, bool) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	host, ts, nonce := r.Header.Get("X-Mon-Host"), r.Header.Get("X-Mon-Time"), r.Header.Get("X-Mon-Nonce")
	sig, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Mon-Signature"))
	t, terr := strconv.ParseInt(ts, 10, 64)
	s.mu.Lock()
	k := s.hosts[host]
	s.mu.Unlock()
	if err != nil || terr != nil || k == nil || len(nonce) < 16 {
		return "", nil, false
	}
	if d := time.Now().Unix() - t; d > 120 || d < -120 {
		return "", nil, false
	}
	return host, body, ed25519.Verify(k, agent.SignString(r.Method, r.URL.RequestURI(), ts, nonce, body), sig) &&
		!bytes.Contains([]byte(host), []byte("\n"))
}

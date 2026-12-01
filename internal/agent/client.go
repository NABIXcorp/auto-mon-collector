package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/NABIXcorp/auto-mon-collector/internal/generate"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client talks to the control plane.
type Client struct {
	Base string // agent.url, e.g. https://agent.example.com/agent/
	Host string
	Key  ed25519.PrivateKey
	HTTP *http.Client
	Now  func() time.Time
}

// ErrUnauthorized: the control plane refused (unknown / revoked host, bad signature, clock skew).
var ErrUnauthorized = errors.New("control plane: 401 unauthorized (not enrolled, revoked, or clock skew > 120 s)")

// ErrTooMany: rate limited.
var ErrTooMany = errors.New("control plane: 429 too many requests")

func (c *Client) url(rel string) (*url.URL, error) {
	base, err := url.Parse(strings.TrimRight(c.Base, "/") + "/")
	if err != nil {
		return nil, err
	}
	return base.Parse(rel)
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) do(ctx context.Context, method, rel string, body []byte, sign bool) (*http.Response, error) {
	u, err := c.url(rel)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "monitoring-agent")
	if sign {
		ts := strconv.FormatInt(c.now().Unix(), 10)
		nonce := Nonce()
		sig := ed25519.Sign(c.Key, SignString(method, u.RequestURI(), ts, nonce, body))
		req.Header.Set("X-Mon-Host", c.Host)
		req.Header.Set("X-Mon-Time", ts)
		req.Header.Set("X-Mon-Nonce", nonce)
		req.Header.Set("X-Mon-Signature", base64.StdEncoding.EncodeToString(sig))
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		resp.Body.Close()
		return nil, ErrUnauthorized
	case http.StatusTooManyRequests:
		resp.Body.Close()
		return nil, ErrTooMany
	}
	return resp, nil
}

// Enrol registers the host's public key with a one-time token.
func (c *Client) Enrol(ctx context.Context, token string) error {
	body, _ := json.Marshal(map[string]string{"host": c.Host, "token": token, "public_key": EncodeKey(c.Key.Public().(ed25519.PublicKey))})
	resp, err := c.do(ctx, http.MethodPost, "v1/enrol", body, false)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("enrol: HTTP %d", resp.StatusCode)
	}
	return nil // the control-plane key in the answer is NOT used: the pinned one from the answers counts
}

// Desired long-polls for a document newer than have. nil, nil = nothing newer.
func (c *Client) Desired(ctx context.Context, have int64) ([]byte, error) {
	resp, err := c.do(ctx, http.MethodGet, "v1/desired?have="+strconv.FormatInt(have, 10), nil, true)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		return nil, nil
	case http.StatusOK:
		return io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	default:
		return nil, fmt.Errorf("desired: HTTP %d", resp.StatusCode)
	}
}

// Status of one revision.
type Status struct {
	Revision int64             `json:"revision"`
	Result   string            `json:"result"` // applied | rejected | error
	Detail   string            `json:"detail,omitempty"`
	Versions map[string]string `json:"versions,omitempty"`
	Update   *UpdateStatus     `json:"update,omitempty"`    // v0.16.0: about an update request (see UpdateStatus)
	Site     *SiteStatus       `json:"site,omitempty"`      // v0.23.0: about an overlay set (see SiteStatus)
	Allow    *AllowStatus      `json:"allow,omitempty"`     // v0.26.0: about an allowlist overlay (see AllowStatus)
	DiskScan *DiskScanStatus   `json:"disk_scan,omitempty"` // v0.29.0: about a disk scan request
	Rescan   *RescanStatus     `json:"rescan,omitempty"`    // v0.32.0: about a service re-scan request
	Services *ServicesStatus   `json:"services,omitempty"`  // v0.33.0: about the service switches
	Settings *SettingsStatus   `json:"settings,omitempty"`  // v0.35.0: about the agent settings
	// v0.27.0: probes left out because the allowlist does not cover them (the others run)
	Refused []generate.Refused `json:"refused,omitempty"`
	// v0.39.0: the watched units (unit watch) and the running maintenance window (echo of the document's)
	Units       []UnitStatus `json:"units,omitempty"`
	Maintenance *Maintenance `json:"maintenance,omitempty"`
}

// AllowStatus (v0.26.0) reports an allowlist overlay like SiteStatus: "started" / "refused" / "failed" from the
// agent, then root's result once (ok | failed | rolled_back | refused).
type AllowStatus struct {
	Revision int64  `json:"revision"`
	Result   string `json:"result"`
	Detail   string `json:"detail,omitempty"`
}

// ServicesStatus (v0.33.0) reports the service switches like AllowStatus: "started" / "refused" / "failed" from the
// agent, then root's result once (applied | rolled_back | refused | failed).
type ServicesStatus struct {
	Revision int64  `json:"revision"`
	Result   string `json:"result"`
	Detail   string `json:"detail,omitempty"`
}

// SettingsStatus (v0.35.0) reports the agent settings like ServicesStatus: "started" / "refused" / "failed" from
// the agent, then root's result once (applied | rolled_back | refused | failed).
type SettingsStatus struct {
	Revision int64  `json:"revision"`
	Result   string `json:"result"`
	Detail   string `json:"detail,omitempty"`
}

// SiteStatus (v0.23.0) reports an overlay set like UpdateStatus: "started" / "refused" / "failed" from the agent,
// then root's result once (ok | failed | rolled_back | refused).
type SiteStatus struct {
	Revision int64  `json:"revision"`
	Result   string `json:"result"`
	Detail   string `json:"detail,omitempty"`
}

// UpdateStatus (v0.16.0) reports an update request: the agent's own answer ("started" = handed to root, "refused" =
// its cheap checks failed, "failed" = the root unit could not be started), then once root's result
// (<prefix>/agent/update-result.json: ok | failed | rolled_back | refused). A status that only carries root's result
// repeats the applied revision with result "applied".
type UpdateStatus struct {
	ID     string `json:"id"`
	Result string `json:"result"`
	Detail string `json:"detail,omitempty"`
	From   string `json:"from,omitempty"`
	To     string `json:"to,omitempty"`
}

// Inventory (v0.15.0) is sent at start and whenever it changes: the agent's versions, the revision it runs and the
// host's services (<prefix>/inventory.json, written by monitoring-agent apply / update as root).
type Inventory struct {
	Versions map[string]string `json:"versions,omitempty"`
	Revision int64             `json:"revision"`
	Services json.RawMessage   `json:"inventory"`                 // the file as written; null = missing (installed before v0.15.0)
	Error    string            `json:"inventory_error,omitempty"` // why Services is null
	// UpdateAllowed (v0.16.0): answers.yaml agent.update.allow, so the control plane can grey out "Update"
	UpdateAllowed bool `json:"update_allowed"`
	// SiteAllowed (v0.23.0): answers.yaml agent.site.allow (the control plane sends overlays only then)
	SiteAllowed bool `json:"site_allowed"`
	// Allow (v0.25.0): the effective allowlist (template + answers.yaml extras), so the control plane can show it and
	// warn before it sends a probe the agent would refuse
	// (v0.26.0: + the control plane's overlay)
	Allow *InvAllow `json:"allow,omitempty"`
	// AllowEdit (v0.26.0): answers.yaml agent.allow_edit (the switch + ceilings): the control plane sends an
	// allowlist overlay only when allow is true, and shows the lock / the limits
	AllowEdit *InvAllowEdit `json:"allow_edit,omitempty"`
	// Addresses (v0.28.0): the host's own IP addresses (up interfaces; no loopback, link-local or container bridges),
	// each private or public, so the control plane knows where peers reach this host without typing them by hand
	Addresses []InvAddress `json:"addresses,omitempty"`
	// DiskScan (v0.29.0): answers.yaml agent.disk_scan.allow (the control plane shows "Scan now" and sends requests
	// only then)
	DiskScan bool `json:"disk_scan"`
	// RescanAllowed (v0.32.0): answers.yaml agent.rescan.allow (the control plane shows "Scan services now" and
	// sends requests only then)
	RescanAllowed bool `json:"rescan_allowed"`
	// ServicesAt (v0.32.0): unix seconds, the mtime of inventory.json = the last completed scan (apply / update, or
	// the scan unit, which sets the mtime also when the content did not change); 0 = no file
	ServicesAt int64 `json:"services_at,omitempty"`
	// ServicesEdit (v0.33.0): answers.yaml agent.services_edit.allow (the control plane offers "Switch on" and sends
	// service switches only then)
	ServicesEdit bool `json:"services_edit"`
	// ServicesCP (v0.33.0): the installed control-plane set (config/services.cp.yaml) with its revision; revision 0
	// and an empty set = none
	ServicesCP *generate.ServicesOverlay `json:"services_cp,omitempty"`
	// DockerAllowed (v0.34.0): answers.yaml agent.docker.allow (the inventory carries the `docker` section, the
	// reader serves container metrics on 127.0.0.1:9479)
	DockerAllowed bool `json:"docker_allowed"`
	// v0.35.0: the agent settings. SettingsEdit = answers.yaml agent.settings.allow (the keys the control plane may
	// set; absent = no consent: send no settings). SettingsPinned = the keys answers.yaml sets itself (the control
	// plane shows them locked; a set naming one is refused). SettingsCP = the installed set (config/settings.cp.yaml)
	// with its revision; revision 0 and an empty set = none. The switches above (disk_scan, rescan_allowed,
	// services_edit, docker_allowed, allow_edit.allow) are the EFFECTIVE values (answers + the installed set).
	SettingsEdit   []string       `json:"settings_edit,omitempty"`
	SettingsPinned []string       `json:"settings_pinned"`
	SettingsCP     *InvSettingsCP `json:"settings_cp,omitempty"`
	// v0.36.0: SettingsValues = the EFFECTIVE values of the groups checks / oracle / tomcat (answers + the installed
	// set; every group and list present), only with settings_edit; settings_cp carries "values" ({} = none)
	SettingsValues *generate.SettingsValues `json:"settings_values,omitempty"`
	// v0.37.0 (only with settings_edit): SettingsSealKey = the host's public key for sealed passwords (standard
	// base64 of 32 bytes; absent = no key yet); SettingsPasswords = {"<key>": "set" | "not set"} for every password
	// key (whether secrets/collector.env has a non-empty line; root writes it, never the value)
	SettingsSealKey   string            `json:"settings_seal_key,omitempty"`
	SettingsPasswords map[string]string `json:"settings_passwords,omitempty"`
	// AutostartAfter (v0.39.0): answers agent.autostart_after in seconds (default 600; 0 = the agent never starts a
	// stopped unit by itself)
	AutostartAfter int64 `json:"autostart_after"`
}

// InvSettingsCP: the installed settings set as the inventory sends it (settings_cp). Passwords (v0.37.0) = {key: id}
// of the passwords root wrote ({} = none): never the blob, never the value.
type InvSettingsCP struct {
	Revision  int64                    `json:"revision"`
	Set       generate.SettingsSet     `json:"set"`
	Values    *generate.SettingsValues `json:"values,omitempty"`
	Passwords map[string]string        `json:"passwords"`
}

// InvAddress: one IP of the host. Kind: private (RFC 1918, 100.64/10, fc00::/7) | public (any other global unicast).
type InvAddress struct {
	Kind      string `json:"kind"`
	Address   string `json:"address"`
	Interface string `json:"interface,omitempty"`
}

// InvAllowEdit: answers.yaml agent.allow_edit as the inventory sends it.
type InvAllowEdit struct {
	Allow     bool `json:"allow"`
	Ping      bool `json:"ping"`
	MaxProbes int  `json:"max_probes"`
}

// InvAllow: the effective allowlist as the inventory sends it.
type InvAllow struct {
	Domains      []string `json:"domains"`
	Networks     []string `json:"networks"`
	Ports        []int    `json:"ports"`
	MaxProbes    int      `json:"max_probes"`
	MinIntervalS int      `json:"min_interval_s"`
	Ping         bool     `json:"ping"`
}

// RefusedError: the control plane answered 4xx (not 401 / 429), e.g. 404 = an older control plane without
// the endpoint. Sending the same body again would get the same answer.
type RefusedError struct{ Code int }

func (e *RefusedError) Error() string {
	return fmt.Sprintf("control plane refused it: HTTP %d", e.Code)
}

// SendInventory posts an inventory.
func (c *Client) SendInventory(ctx context.Context, body []byte) error {
	resp, err := c.do(ctx, http.MethodPost, "v1/inventory", body, true)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode/100 == 2:
		return nil
	case resp.StatusCode/100 == 4:
		return &RefusedError{resp.StatusCode}
	default:
		return fmt.Errorf("inventory: HTTP %d", resp.StatusCode)
	}
}

// Report sends a status. A 4xx answer (not 401 / 429) is a *RefusedError.
func (c *Client) Report(ctx context.Context, s Status) error {
	if len(s.Detail) > 500 {
		s.Detail = s.Detail[:500]
	}
	if s.Allow != nil && len(s.Allow.Detail) > 500 {
		a := *s.Allow
		a.Detail = a.Detail[:500]
		s.Allow = &a
	}
	if s.Services != nil && len(s.Services.Detail) > 500 {
		v := *s.Services
		v.Detail = v.Detail[:500]
		s.Services = &v
	}
	if s.Settings != nil && len(s.Settings.Detail) > 500 {
		v := *s.Settings
		v.Detail = v.Detail[:500]
		s.Settings = &v
	}
	if s.Update != nil && len(s.Update.Detail) > 500 {
		u := *s.Update
		u.Detail = u.Detail[:500]
		s.Update = &u
	}
	body, _ := json.Marshal(s)
	resp, err := c.do(ctx, http.MethodPost, "v1/status", body, true)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode/100 == 2:
		return nil
	case resp.StatusCode/100 == 4:
		return &RefusedError{resp.StatusCode}
	default:
		return fmt.Errorf("status: HTTP %d", resp.StatusCode)
	}
}

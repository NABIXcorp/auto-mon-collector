// Package agent is `monitoring-agent agent` (v0.13.0): it fetches a signed list of probes from a control plane and applies it
// to the local Cloudprober. Remote = data only: the agent never runs commands or writes paths it gets from the
// control plane. It checks every list with the control-plane key pinned in the answers (never one sent by the
// server), the host's allowlist and the monitoring-agent probe rules, then `cloudprober --configtest`. See docs/design.md,
// section 17.
//
// Wire format (the control plane must match it exactly):
//   - keys: Ed25519, "ed25519:" + standard base64 (with padding) of the 32-byte public key.
//   - POST <url>v1/enrol {"host","token","public_key"}: no signature (one-time token).
//   - every other request has the headers X-Mon-Host, X-Mon-Time (unix seconds), X-Mon-Nonce (16-64 chars
//     [A-Za-z0-9_-]) and X-Mon-Signature: standard base64 Ed25519 (host key) over
//     METHOD "\n" REQUEST-URI "\n" time "\n" nonce "\n" hex(sha256(body)), REQUEST-URI = path + "?" + query.
//   - GET <url>v1/desired?have=N: 200 = a newer signed document, 204 = nothing newer (long poll, <= 60 s).
//   - POST <url>v1/status {"revision","result":"applied|rejected|error","detail","versions"}.
//   - document {"host","revision","issued_at","expires_at","probes":{...},"sig"}, times in unix seconds; sig =
//     standard base64 Ed25519 (control-plane key) over the canonical JSON of the document without "sig".
//   - v0.16.0: the document may carry "update":{"version":"vX.Y.Z","id":"..."} (remote monitoring-agent update, signed like the
//     rest); the status may carry "update":{"id","result","detail","from","to"} and the inventory "update_allowed".
//     An agent before v0.16.0 rejects a document with "update" (unknown field): send it only to v0.16.0+ agents.
//   - v0.23.0: the document may carry "site":{"revision":N,"files":{"cp-<name>.yaml":"<yaml>"}} (the control plane's
//     complete collector overlay set, inside generate.CheckSite); the status may carry "site":{"revision","result",
//     "detail"} and the inventory "site_allowed". Send it only to agents that report site_allowed (v0.23.0+), and
//     never together with a new update request (the update goes first, the set waits for a later document).
//   - v0.26.0: the document may carry "allow":{"revision":N,"allow":{"domains","networks","ports","max_probes",
//     "min_interval_s","ping"}} (the control plane's COMPLETE allowlist overlay, inside generate.CheckAllowOverlay;
//     all empty = remove it); the status may carry "allow":{"revision","result","detail"} and the inventory
//     "allow_edit":{"allow","ping","max_probes"}. Send it only to agents that report allow_edit.allow (v0.26.0+),
//     never together with a new update or overlay set (one root job per document).
//   - v0.29.0: the document may carry "disk_scan":{"id":"..."} (start the read-only disk scan unit; trigger times in unix ms; not a root job,
//     may come with anything); the status may carry "disk_scan":{"id","result","detail"} (started | busy | refused |
//     failed); the inventory "disk_scan" (answers agent.disk_scan.allow). The result goes to POST <url>v1/diskscan
//     (signed like the others; body = internal/diskscan.Result, <= 256 KB). Send it only to agents that report
//     disk_scan.
//   - v0.32.0: the document may carry "rescan":{"id":"..."} (start the service scan unit; not a root job, may come with
//     anything); the status may carry "rescan":{"id","result","detail"} (started | busy | refused | failed); the
//     inventory "rescan_allowed" (answers agent.rescan.allow) and "services_at" (unix seconds: the last completed
//     scan = the mtime of inventory.json, set by apply / update and by every scan, also one without a change; 0 /
//     missing = no file; a console "scan now" is done when it advances). Send it only to agents that report
//     rescan_allowed.
//   - v0.33.0: the document may carry "services":{"revision":N,"set":{"redis":{"on":true,"port":6380},"nginx":{"on":true,
//     "port":80,"status_path":"/nginx_status"}}} (the control plane's COMPLETE service switches, kinds in
//     generate.CPServiceKinds only, inside generate.CheckServicesSet; an empty set removes them; on false = withdrawn);
//     the status may carry "services":{"revision","result","detail"} (started | refused | failed from the agent, then
//     root's applied | rolled_back | refused | failed once); the inventory "services_edit" (answers
//     agent.services_edit.allow) and "services_cp" ({"revision","set"}: the installed set, revision 0 = none). Send it
//     only to agents that report services_edit true, never together with a new update, overlay set or allowlist
//     overlay (one root job per document: those go first).
//   - v0.34.0: the inventory "docker_allowed" (answers agent.docker.allow) and, inside "inventory", the "docker" section
//     {"at","containers":[{id,name,image,project,service,working_dir,state,exit_code,health,restarts,started_at,
//     finished_at}]} (at most 300; read by root's scan from the engine's state files, no socket). The agent serves
//     container CPU / memory from the cgroups on 127.0.0.1:9479/metrics for the collector (DOCKER_MON=on). The inventory
//     may be up to 256 KB. Nothing else changes in the protocol.
//   - v0.35.0: the document may carry "settings":{"revision":N,"set":{"disk_scan":true,"rescan":false,...}} (the
//     control plane's COMPLETE agent settings: keys in generate.SettingKeys only = allow_edit, disk_scan, docker,
//     rescan, services_edit, each the switch agent.<key>.allow; a key missing from the set = not managed by the
//     control plane; an empty set removes them). Root refuses the WHOLE set when a key is unknown, not in answers
//     agent.settings.allow, or pinned (answers.yaml writes agent.<key>.allow itself). The status may carry
//     "settings":{"revision","result","detail"} (started | refused | failed from the agent, then root's applied |
//     rolled_back | refused | failed once); the inventory "settings_edit" (answers agent.settings.allow, sorted;
//     absent = no consent), "settings_pinned" (always, [] = none) and "settings_cp" ({"revision","set"}: the installed
//     set, revision 0 = none; only with settings_edit). The switches the inventory already reports (disk_scan,
//     rescan_allowed, services_edit, docker_allowed, allow_edit.allow) are the EFFECTIVE values. An agent before
//     v0.35.0 rejects a document with "settings" (unknown field): send it only to agents that report settings_edit,
//     never together with a new update, overlay set, allowlist overlay or service switches (one root job per
//     document: those go first).
//   - v0.36.0: settings WITH VALUES. New consent keys (groups) checks, oracle, tomcat; "settings" may carry
//     "values":{"checks":{"http":[{"url","comment"}],"tcp":[{"endpoint","comment"}]},"oracle":{"service","user",
//     "capacity","capacity_pdbs"},"tomcat":{"logs","time_zone","login_path"}}: a group present = the console's COMPLETE
//     value of that group (replaces the answers' fields of the group; empty lists / "" = none), missing / null = not
//     managed. The WHOLE set is refused when a group is unknown or malformed (the rest of the document goes on), not
//     in agent.settings.allow, pinned (answers.yaml writes a field of the group with a value), or when the effective
//     answers fail the answers validation. The inventory: "settings_cp" carries "values" ({} = none),
//     "settings_pinned" may list groups, and "settings_values" (only with settings_edit) = the EFFECTIVE values of
//     the three groups (every group and list present). The bootstrap request carries "version" (this binary's).
//     An agent before v0.36.0 rejects a document whose settings carry "values": send values only to v0.36.0+.
//   - v0.37.0: sealed passwords. New consent keys oracle_password (-> ORACLE_MON_PASSWORD) and redis_password (->
//     REDIS_PASSWORD), never pinned; "settings" may carry "passwords":{"<key>":{"id":"<1..64 [A-Za-z0-9_-]>",
//     "sealed":"<blob>"}} (a key missing = not managed: the env value stays). blob = standard base64 of
//     eph_pub[32] || nonce[12] || AES-256-GCM(k, plain, aad = "amc-seal-v1|" + key), k = SHA-256("amc-seal-v1" ||
//     X25519(eph_priv, host_pub) || eph_pub || host_pub) (generate.Seal / Open; plain 1..256 bytes without NUL, CR,
//     LF, '). Root opens a password with a new id, writes collector.env (backup, rollback) and runs the update with
//     --restart; the file and the inventory keep only {key: id}. The inventory (with settings_edit):
//     "settings_seal_key" (the host's X25519 public key, standard base64; absent = no key yet), "settings_passwords"
//     {"<key>": "set" | "not set"} for every password key, "settings_cp.passwords" {key: id} ({} = none). An agent
//     before v0.37.0 rejects a document whose settings carry "passwords": send them only to v0.37.0+.
//   - v0.39.0: unit watch (docs/unit-watch.md). The document may carry "maintenance":{"until":<unix>,"reason":"<= 200
//     chars","by":"<= 64 chars"} (until in the future, at most 7 days ahead, no control characters; otherwise the
//     WHOLE document is rejected). While now < until the agent starts no unit by itself; the document is complete:
//     a later one without "maintenance" ends the window. Every status may carry "units":[{"name","active":"active|
//     inactive|failed|activating|deactivating","since",<"stop":{"at","by","via":"sudo|direct|unknown","tty","from",
//     "auth":"password|publickey|","command"[,"sessions":[{"id","user","at","from","auth"}]]}>,<"autostart":{"at",
//     "result":"ok|failed|held","detail"}>}] (units monitoring-collector, monitoring-prober when installed; "stop"
//     while the unit is inactive after a stop or for 24 h after it; "sessions" only with via unknown = the logins
//     open at the stop time; "autostart" = the last attempt or why none was made) and "maintenance" (the echo of the
//     running window). A status that only reports a unit change repeats the applied revision with result "applied".
//     The inventory carries "autostart_after" (seconds, 0 = off). An agent before v0.39.0 rejects a document with
//     "maintenance" (unknown field): send it only to v0.39.0+ agents.
package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/NABIXcorp/auto-mon-collector/internal/generate"
)

// CanonicalJSON: the received object parsed as generic JSON, the keys in drop removed (top level), written again
// with object keys sorted by byte value, no whitespace, no HTML escaping, numbers exactly as received.
// Identical to the control plane's (shared test vectors: testdata/agent/canonical.json).
func CanonicalJSON(doc []byte, drop ...string) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data after the JSON value")
	}
	if m, ok := v.(map[string]any); ok {
		for _, k := range drop {
			delete(m, k)
		}
	}
	var b bytes.Buffer
	if err := writeCanonical(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func writeCanonical(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(b, k)
			b.WriteByte(':')
			if err := writeCanonical(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case string:
		writeString(b, x)
	case json.Number:
		b.WriteString(x.String())
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case nil:
		b.WriteString("null")
	default:
		return fmt.Errorf("unexpected JSON value %T", v)
	}
	return nil
}

func writeString(b *bytes.Buffer, s string) {
	var t bytes.Buffer
	enc := json.NewEncoder(&t)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	b.Write(bytes.TrimRight(t.Bytes(), "\n"))
}

// EncodeKey writes a public key as "ed25519:<base64>".
func EncodeKey(p ed25519.PublicKey) string { return "ed25519:" + base64.StdEncoding.EncodeToString(p) }

// Doc is the control plane's desired state for one host.
type Doc struct {
	Host     string                    `json:"host"`
	Revision int64                     `json:"revision"`
	Issued   int64                     `json:"issued_at"`
	Expires  int64                     `json:"expires_at"`
	Probes   generate.Probes           `json:"probes"`
	Update   *UpdateRequest            `json:"update,omitempty"`    // v0.16.0: remote monitoring-agent update (nil = none)
	Site     *SiteRequest              `json:"site,omitempty"`      // v0.23.0: the control plane's collector overlays (nil = none)
	Allow    *DocAllow                 `json:"allow,omitempty"`     // v0.26.0: the control plane's allowlist overlay (nil = none)
	DiskScan *DiskScanRequest          `json:"disk_scan,omitempty"` // v0.29.0: "scan the disks now" (an id only)
	Rescan   *RescanRequest            `json:"rescan,omitempty"`    // v0.32.0: "scan the services now" (an id only)
	Services *generate.ServicesOverlay `json:"services,omitempty"`  // v0.33.0: the control plane's service switches (nil = none)
	Settings *generate.SettingsOverlay `json:"settings,omitempty"`  // v0.35.0: the control plane's agent settings (nil = none)
	// v0.39.0: no automatic unit start before maintenance.until (nil = no window)
	Maintenance *Maintenance `json:"maintenance,omitempty"`
	Sig         string       `json:"sig"`
}

// UpdateRequest (v0.16.0): "update monitoring-agent to this signed release". The only argument is the version: the download
// URL, the release key and the commands are compiled into monitoring-agent (internal/selfupdate), never sent.
type UpdateRequest struct {
	Version string `json:"version"` // release tag, e.g. v0.16.0
	ID      string `json:"id"`      // chosen by the control plane, reported back with the result
}

// SiteRequest (v0.23.0): the control plane's complete overlay set for this host (file name -> YAML; names start
// with generate.SitePrefix, contents inside generate.CheckSite). An empty set removes the control plane's overlays.
// Revision counts the set (a new set = a higher revision); it is reported back with root's result.
type SiteRequest struct {
	Revision int64             `json:"revision"`
	Files    map[string]string `json:"files"`
}

// DocAllow (v0.26.0): the control plane's complete allowlist overlay for this host (generate.CheckAllowOverlay);
// an empty one removes the installed overlay. Revision counts the overlay; it is reported back with root's result.
// The overlay is not part of the allowlist this document's probes are checked against: it counts after root applied it.
type DocAllow struct {
	Revision int64          `json:"revision"`
	Allow    generate.Allow `json:"allow"`
}

// updateIDRE: an update id (it goes into files and status lines, never into a path).
var updateIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

// ValidUpdateID reports whether id has the allowed form.
func ValidUpdateID(id string) bool { return updateIDRE.MatchString(id) }

// Reject is a list the agent refuses (reported as "rejected", the last good list stays).
type Reject struct{ Reason string }

func (r *Reject) Error() string { return r.Reason }

func reject(format string, a ...any) error { return &Reject{fmt.Sprintf(format, a...)} }

// Verify checks a received document: signature (pinned key), host, revision, expiry, probe rules, allowlist.
// v0.27.0: a probe the allowlist does not cover is left out (returned in refused, reported to the control plane);
// the rest of the document (the other probes, an update, an overlay) goes on. The list-wide limits still reject.
func Verify(raw []byte, cpKey ed25519.PublicKey, host string, applied int64, now time.Time, allow generate.Allow) (Doc, []generate.Refused, error) {
	d, err := VerifySigned(raw, cpKey, host, applied, now)
	if err != nil {
		return d, nil, err
	}
	if err := d.Probes.Validate(); err != nil {
		return d, nil, reject("%v", err)
	}
	if d.Maintenance != nil {
		if err := d.Maintenance.check(now); err != nil {
			return d, nil, reject("%v", err)
		}
	}
	ok, refused, err := d.Probes.SplitAllow(allow)
	if err != nil {
		return d, nil, reject("outside the allowlist: %v", err)
	}
	d.Probes = ok
	return d, refused, nil
}

// VerifySigned checks what every document needs, whatever it asks for: signature (pinned key), host, revision >
// applied, not expired. `monitoring-agent self-update` (root) uses it to re-verify an update request the agent saved.
func VerifySigned(raw []byte, cpKey ed25519.PublicKey, host string, applied int64, now time.Time) (Doc, error) {
	var d Doc
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return d, reject("not a probe document: %v", err)
	}
	sig, err := base64.StdEncoding.DecodeString(d.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return d, reject("signature missing or malformed")
	}
	msg, err := CanonicalJSON(raw, "sig")
	if err != nil {
		return d, reject("canonical JSON: %v", err)
	}
	if !ed25519.Verify(cpKey, msg, sig) {
		return d, reject("bad signature (not signed by the pinned control-plane key)")
	}
	switch {
	case d.Host != host:
		return d, reject("document is for host %q, this is %q", d.Host, host)
	case d.Revision <= applied:
		return d, reject("revision %d is not newer than the applied %d", d.Revision, applied)
	case now.Unix() >= d.Expires:
		return d, reject("document expired at %s", time.Unix(d.Expires, 0).UTC().Format(time.RFC3339))
	}
	return d, nil
}

// SignString is what the host key signs for one request.
func SignString(method, requestURI, ts, nonce string, body []byte) []byte {
	h := sha256.Sum256(body)
	return []byte(method + "\n" + requestURI + "\n" + ts + "\n" + nonce + "\n" + hex.EncodeToString(h[:]))
}

// Nonce: 24 random bytes, base64url without padding (32 chars).
func Nonce() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

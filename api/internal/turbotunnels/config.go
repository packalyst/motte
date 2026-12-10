package turbotunnels

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"api/internal/helper"
	"api/internal/settings"
)

// settingKeyConfig is the settings key under which the full tunnel
// configuration is stored, AES-256-GCM encrypted. It is the single source of
// truth for what the container runs — there is no config file on disk.
const settingKeyConfig = "turbotunnels_config"

// minPassLen is the minimum length for a proxy password. Because every tunnel
// is published on 0.0.0.0 (reachable from the internet), a strong password is
// the primary line of defence, so we never persist a weak one. Auto-generated
// passwords are far longer than this floor.
const minPassLen = 12

// Upstream describes an optional upstream proxy to chain through. When Host is
// empty the tunnel is "direct" — it exits from this server's own IP. When Host
// is set the tunnel is "chained" — traffic is forwarded through the upstream
// proxy and exits from the upstream's IP.
type Upstream struct {
	Host string `json:"host"`
	User string `json:"user"`
	Pass string `json:"pass"`
}

// IsSet reports whether an upstream (chained mode) is configured.
func (u Upstream) IsSet() bool {
	return strings.TrimSpace(u.Host) != ""
}

// Listener is one protocol+port a tunnel serves. A tunnel can have several
// (e.g. HTTP on 3128 and SOCKS5 on 1080) sharing one identity/credentials.
type Listener struct {
	Protocol     string `json:"protocol"`               // http | socks5
	Port         int    `json:"port"`                   // listen port
	UpstreamPort int    `json:"upstreamPort,omitempty"` // upstream port for chained mode
}

// Proto returns the listener's protocol, defaulting to "http".
func (l Listener) Proto() string {
	if l.Protocol == "socks5" {
		return "socks5"
	}
	return "http"
}

// WebhookParam declares one caller-supplied parameter a webhook accepts. Only
// declared params are allowed inbound; each is validated then forwarded verbatim.
type WebhookParam struct {
	Name     string `json:"name"`
	Required bool   `json:"required"`
	Pattern  string `json:"pattern,omitempty"` // optional RE2 regex the value must fully match
	MaxLen   int    `json:"maxLen,omitempty"`  // optional max length (0 = no cap)
}

// Webhook is a validating pass-through trigger. The declared method+params are
// what the public /api/hook/{keys...} endpoint ACCEPTS; validated params (plus
// any Fixed values) are then forwarded to URL exactly as declared. The provider
// URL and Keys are never exposed by the public endpoint.
type Webhook struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Method         string            `json:"method"`          // GET | POST (accepted inbound AND used outbound)
	Format         string            `json:"format"`          // json | form | query (how params are forwarded)
	URL            string            `json:"url"`             // target, called server-side, never exposed
	Keys           []string          `json:"keys"`            // 1-3 independent secrets; ALL required in the path
	Params         []WebhookParam    `json:"params"`          // accepted + forwarded caller params
	Fixed          map[string]string `json:"fixed,omitempty"` // values set once, always forwarded, never caller-supplied
	MinIntervalSec int               `json:"minIntervalSec"`  // per-webhook throttle, 0 = unlimited
}

// Tunnel is one managed entry. It may expose forward-proxy Listeners (HTTP and/or
// SOCKS5) and/or a set of Webhooks. A webhook-only tunnel (no listeners) runs no
// proxy container and needs no ports or proxy credentials. Nothing of a tunnel is
// served until it is turned on (Enabled): not its proxy ports, not its rotation
// link, not its webhooks.
type Tunnel struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Enabled   bool       `json:"enabled"` // set only by SetEnabled, never by a config save
	Listeners []Listener `json:"listeners"`
	User      string     `json:"user"`
	Pass      string     `json:"pass"`
	Upstream  Upstream   `json:"upstream"`
	RotateURL string     `json:"rotateUrl"` // provider "change IP" endpoint, called server-side
	RotateKey string     `json:"rotateKey"` // secret for the public /api/restart/{key} trigger
	Webhooks  []Webhook  `json:"webhooks,omitempty"`
}

// IsDirect reports whether the tunnel exits from this server directly (no
// upstream hop).
func (t Tunnel) IsDirect() bool {
	return !t.Upstream.IsSet()
}

// HasProxy reports whether the tunnel serves any forward-proxy listener. A tunnel
// with no listeners is webhook-only.
func (t Tunnel) HasProxy() bool {
	return len(t.Listeners) > 0
}

// hasTrigger reports whether the tunnel has a public trigger: a rotation link or a webhook.
func (t Tunnel) hasTrigger() bool {
	if t.RotateKey != "" && t.RotateURL != "" {
		return true
	}
	for _, wh := range t.Webhooks {
		if len(wh.Keys) > 0 {
			return true
		}
	}
	return false
}

// served returns the tunnels that are turned on: the only ones whose proxy ports, rotation
// link and webhooks are served.
func (c Config) served() []Tunnel {
	out := make([]Tunnel, 0, len(c.Tunnels))
	for _, t := range c.Tunnels {
		if t.Enabled {
			out = append(out, t)
		}
	}
	return out
}

// servesTriggers reports whether any turned-on tunnel has a public trigger, i.e. whether the
// proxy domain's trigger route must exist.
func (c Config) servesTriggers() bool {
	for _, t := range c.served() {
		if t.hasTrigger() {
			return true
		}
	}
	return false
}

// Webhook size caps, to keep the stored config bounded.
const (
	maxWebhookKeys       = 3   // independent keys a webhook may require in its path
	maxWebhooksPerTunnel = 20  // webhooks per tunnel
	maxWebhookParams     = 30  // declared params per webhook
	maxWebhookFixed      = 20  // fixed values per webhook
	maxWebhookPatternLen = 200 // max length of a param's validation regex
)

// newWebhookKeys returns count independent full-strength base62 secrets. Lengths
// scale down as count rises but each stays strong on its own (1→43, 2→32, 3→26).
func newWebhookKeys(count int) []string {
	if count < 1 {
		count = 1
	}
	if count > maxWebhookKeys {
		count = maxWebhookKeys
	}
	lengths := map[int]int{1: 43, 2: 32, 3: 26}
	n := lengths[count]
	keys := make([]string, count)
	for i := range keys {
		keys[i] = randPassword(n)
	}
	return keys
}

// newWebhookID returns a short unique identifier for a webhook.
func newWebhookID() string {
	return randHexN(6)
}

// ensureWebhookSecrets fills a webhook's ID and keys where missing. Keys are
// (re)generated as a whole set whenever any slot is blank — so the UI both picks
// the count (by sending N slots) and regenerates all N (by clearing them). The
// count is clamped to [1, maxWebhookKeys].
func ensureWebhookSecrets(wh *Webhook) {
	if wh.ID == "" {
		wh.ID = newWebhookID()
	}
	count := len(wh.Keys)
	blank := count == 0
	for _, k := range wh.Keys {
		if strings.TrimSpace(k) == "" {
			blank = true
		}
	}
	if blank {
		wh.Keys = newWebhookKeys(count)
	}
}

// Config is the full set of managed tunnels — the whole persisted document.
type Config struct {
	Tunnels []Tunnel `json:"tunnels"`
}

// randHexN returns n random bytes hex-encoded (2n chars). Falls back to a fixed
// marker only on the (practically impossible) failure of the system RNG; such a
// value would still be rejected by validation as too weak if used as a password.
func randHexN(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "rng_error"
	}
	return hex.EncodeToString(b)
}

// newTunnelID returns a short unique identifier for a tunnel.
func newTunnelID() string {
	return randHexN(8)
}

// newRotateKey returns a long, URL-safe secret for the public rotation trigger.
func newRotateKey() string {
	return randPassword(32)
}

// b62Alphabet is the character set for generated passwords: mixed-case letters
// and digits. Deliberately excludes symbols so the password stays URL-safe
// inside "http://user:pass@host:port" and in shell commands.
const b62Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// randPassword returns an n-character base62 password (~5.95 bits/char) using
// rejection sampling for an unbiased distribution. Falls back to hex only if
// the system RNG fails.
func randPassword(n int) string {
	out := make([]byte, 0, n)
	buf := make([]byte, 1)
	// Largest multiple of the alphabet length below 256, to reject the biased tail.
	limit := 256 - (256 % len(b62Alphabet))
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return randHexN(n)
		}
		if int(buf[0]) < limit {
			out = append(out, b62Alphabet[int(buf[0])%len(b62Alphabet)])
		}
	}
	return string(out)
}

// GenCredentials returns a fresh strong username/password pair for a proxy.
// The password is 24 base62 chars (~143 bits of entropy).
func GenCredentials() (user, pass string) {
	return "u_" + randHexN(4), randPassword(24)
}

// isSafeCredential reports whether s is safe to embed in an
// "http://user:pass@host:port" endpoint: printable ASCII with none of the URL
// delimiters ':' '@' '/' and no whitespace. Auto-generated credentials always
// pass; this guards user-entered ones so they can't break URL/auth parsing.
func isSafeCredential(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r > 0x7e { // non-printable, non-ASCII, or space
			return false
		}
		if r == ':' || r == '@' || r == '/' {
			return false
		}
	}
	return true
}

// LoadConfig reads and decrypts the stored tunnel configuration. A missing
// value yields an empty config (no tunnels), never an error, so a fresh install
// starts clean.
func LoadConfig() (Config, error) {
	var cfg Config
	raw, err := settings.GetSettingEncrypted(settingKeyConfig)
	if err != nil || strings.TrimSpace(raw) == "" {
		return cfg, nil
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return Config{}, fmt.Errorf("stored tunnel config is corrupt: %w", err)
	}
	if cfg.Tunnels == nil {
		cfg.Tunnels = []Tunnel{}
	}
	return cfg, nil
}

// SaveConfig validates and persists the configuration (encrypted). Validation
// runs first so an invalid document is never stored.
func SaveConfig(cfg Config) error {
	if cfg.Tunnels == nil {
		cfg.Tunnels = []Tunnel{}
	}
	if err := ValidateConfig(cfg); err != nil {
		return err
	}
	blob, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("failed to encode tunnel config: %w", err)
	}
	return settings.SetSettingEncrypted(settingKeyConfig, string(blob))
}

// ValidateConfig checks every tunnel and cross-tunnel invariants. It also
// rejects a turned-on tunnel's listen ports already published by other
// containers so a tunnel can never collide with (or hijack) another service's
// port.
func ValidateConfig(cfg Config) error {
	external := externalPublishedPorts()
	seenPort := map[int]bool{}
	seenName := map[string]bool{}
	seenID := map[string]bool{}

	for i, t := range cfg.Tunnels {
		label := t.Name
		if label == "" {
			label = fmt.Sprintf("tunnel #%d", i+1)
		}

		// The ID is what turns a tunnel on or off: it must name exactly one tunnel.
		if t.ID == "" || seenID[t.ID] {
			return fmt.Errorf("%s: missing or duplicate tunnel id", label)
		}
		seenID[t.ID] = true

		if strings.TrimSpace(t.Name) == "" {
			return fmt.Errorf("%s: name is required", label)
		}
		if seenName[t.Name] {
			return fmt.Errorf("duplicate tunnel name %q", t.Name)
		}
		seenName[t.Name] = true

		// A tunnel must do something: serve a proxy listener or have a webhook.
		if len(t.Listeners) == 0 && len(t.Webhooks) == 0 {
			return fmt.Errorf("%s: pick at least one protocol (HTTP/SOCKS5) or add a webhook", label)
		}

		// Proxy-specific checks apply only when the tunnel serves listeners.
		if t.HasProxy() {
			seenProto := map[string]bool{}
			for _, l := range t.Listeners {
				if l.Protocol != "http" && l.Protocol != "socks5" {
					return fmt.Errorf("%s: protocol must be http or socks5", label)
				}
				if seenProto[l.Protocol] {
					return fmt.Errorf("%s: %s is selected more than once", label, l.Protocol)
				}
				seenProto[l.Protocol] = true

				if l.Port < 1 || l.Port > 65535 {
					return fmt.Errorf("%s: %s port %d is out of range (1-65535)", label, l.Protocol, l.Port)
				}
				if seenPort[l.Port] {
					return fmt.Errorf("%s: port %d is used by more than one listener", label, l.Port)
				}
				seenPort[l.Port] = true
				// Only a turned-on tunnel's ports are published, so only they can collide with
				// another container; a tunnel that is off can always be saved or turned off.
				if svc, taken := external[l.Port]; taken && t.Enabled {
					return fmt.Errorf("%s: port %d is already in use by %s", label, l.Port, svc)
				}
				if t.Upstream.IsSet() && (l.UpstreamPort < 1 || l.UpstreamPort > 65535) {
					return fmt.Errorf("%s: %s upstream port %d is out of range (1-65535)", label, l.Protocol, l.UpstreamPort)
				}
			}

			if strings.TrimSpace(t.User) == "" {
				return fmt.Errorf("%s: username is required", label)
			}
			if !isSafeCredential(t.User) {
				return fmt.Errorf("%s: username must not contain spaces or any of : @ /", label)
			}
			if len(t.Pass) < minPassLen {
				return fmt.Errorf("%s: password must be at least %d characters (every proxy is internet-facing)", label, minPassLen)
			}
			if !isSafeCredential(t.Pass) {
				return fmt.Errorf("%s: password must not contain spaces or any of : @ /", label)
			}

			if t.Upstream.IsSet() {
				if !isSafeCredential(t.Upstream.Host) {
					return fmt.Errorf("%s: upstream host must not contain spaces or any of : @ /", label)
				}
				if t.Upstream.User != "" && !isSafeCredential(t.Upstream.User) {
					return fmt.Errorf("%s: upstream username must not contain spaces or any of : @ /", label)
				}
				if t.Upstream.Pass != "" && !isSafeCredential(t.Upstream.Pass) {
					return fmt.Errorf("%s: upstream password must not contain spaces or any of : @ /", label)
				}
			}

			if t.RotateURL != "" {
				u, err := url.Parse(t.RotateURL)
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
					return fmt.Errorf("%s: rotate URL must be a valid http(s) URL", label)
				}
			}
		}

		if err := validateWebhooks(t, label); err != nil {
			return err
		}
	}
	return nil
}

// isSafeParamName reports whether s is a safe webhook param/field name (letters,
// digits, underscore; must start with a letter or underscore).
func isSafeParamName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		ok := r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (i > 0 && r >= '0' && r <= '9')
		if !ok {
			return false
		}
	}
	return true
}

// validateWebhooks checks every webhook on a tunnel.
func validateWebhooks(t Tunnel, label string) error {
	if len(t.Webhooks) > maxWebhooksPerTunnel {
		return fmt.Errorf("%s: too many webhooks (max %d)", label, maxWebhooksPerTunnel)
	}
	seenName := map[string]bool{}
	for j, wh := range t.Webhooks {
		wl := wh.Name
		if wl == "" {
			wl = fmt.Sprintf("webhook #%d", j+1)
		}
		if strings.TrimSpace(wh.Name) == "" {
			return fmt.Errorf("%s: webhook name is required", label)
		}
		if seenName[wh.Name] {
			return fmt.Errorf("%s: duplicate webhook name %q", label, wh.Name)
		}
		seenName[wh.Name] = true

		if wh.Method != "GET" && wh.Method != "POST" {
			return fmt.Errorf("%s / %s: method must be GET or POST", label, wl)
		}
		switch wh.Format {
		case "json", "form", "query":
		default:
			return fmt.Errorf("%s / %s: format must be json, form or query", label, wl)
		}
		if u, err := url.Parse(wh.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%s / %s: URL must be a valid http(s) URL", label, wl)
		}
		if len(wh.Keys) < 1 || len(wh.Keys) > maxWebhookKeys {
			return fmt.Errorf("%s / %s: must have 1 to %d keys", label, wl, maxWebhookKeys)
		}
		for _, k := range wh.Keys {
			if len(k) < 12 || strings.ContainsAny(k, "/ \t") {
				return fmt.Errorf("%s / %s: a key is too short or malformed", label, wl)
			}
		}
		if wh.MinIntervalSec < 0 {
			return fmt.Errorf("%s / %s: min interval must be >= 0", label, wl)
		}
		if len(wh.Params) > maxWebhookParams {
			return fmt.Errorf("%s / %s: too many params (max %d)", label, wl, maxWebhookParams)
		}
		if len(wh.Fixed) > maxWebhookFixed {
			return fmt.Errorf("%s / %s: too many fixed values (max %d)", label, wl, maxWebhookFixed)
		}

		seenParam := map[string]bool{}
		for _, p := range wh.Params {
			if !isSafeParamName(p.Name) {
				return fmt.Errorf("%s / %s: param name %q must be letters/digits/underscore", label, wl, p.Name)
			}
			if seenParam[p.Name] {
				return fmt.Errorf("%s / %s: duplicate param %q", label, wl, p.Name)
			}
			seenParam[p.Name] = true
			if p.MaxLen < 0 {
				return fmt.Errorf("%s / %s: param %q maxLen must be >= 0", label, wl, p.Name)
			}
			if p.Pattern != "" {
				if len(p.Pattern) > maxWebhookPatternLen {
					return fmt.Errorf("%s / %s: param %q pattern is too long (max %d)", label, wl, p.Name, maxWebhookPatternLen)
				}
				if _, err := regexp.Compile(p.Pattern); err != nil {
					return fmt.Errorf("%s / %s: param %q has an invalid pattern: %v", label, wl, p.Name, err)
				}
			}
		}
		for name := range wh.Fixed {
			if !isSafeParamName(name) {
				return fmt.Errorf("%s / %s: fixed field %q must be letters/digits/underscore", label, wl, name)
			}
			if seenParam[name] {
				return fmt.Errorf("%s / %s: fixed field %q collides with a declared param", label, wl, name)
			}
		}
	}
	return nil
}

// externalPublishedPorts returns host TCP ports currently published by other
// containers (i.e. not our own turbotunnels container), mapped to a descriptive
// label. Used to reject listen-port collisions before saving/starting. A Docker
// API failure yields an empty map — validation then relies on Docker rejecting
// the bind at create time, so this never blocks configuration on a transient
// error.
func externalPublishedPorts() map[int]string {
	resp, err := helper.DockerRequest("GET", "/containers/json", nil)
	if err != nil {
		return map[int]string{}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return map[int]string{}
	}

	var containers []struct {
		Names []string `json:"Names"`
		Ports []struct {
			PublicPort int    `json:"PublicPort"`
			Type       string `json:"Type"`
		} `json:"Ports"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&containers); err != nil {
		return map[int]string{}
	}

	out := map[int]string{}
	for _, c := range containers {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		if name == ContainerName {
			continue // our own container — its ports are ours to rebind
		}
		for _, p := range c.Ports {
			if p.Type != "tcp" || p.PublicPort == 0 {
				continue
			}
			label := name
			if label == "" {
				label = "another container"
			}
			out[p.PublicPort] = label
		}
	}
	return out
}

// tunnelsJSON renders the config into the compact JSON contract consumed by the
// container's run.py (via the TUNNELS_JSON env var). Kept deliberately minimal:
// exactly the fields the launcher needs, nothing more.
func (c Config) tunnelsJSON() (string, error) {
	type upstreamOut struct {
		Host string `json:"host"`
		Port int    `json:"port"`
		User string `json:"user"`
		Pass string `json:"pass"`
	}
	type tunnelOut struct {
		Port     int          `json:"port"`
		Protocol string       `json:"protocol"`
		User     string       `json:"user"`
		Pass     string       `json:"pass"`
		Upstream *upstreamOut `json:"upstream,omitempty"`
	}
	out := struct {
		Tunnels []tunnelOut `json:"tunnels"`
	}{Tunnels: []tunnelOut{}}

	// Flatten each turned-on tunnel's listeners into one per-listen entry — the
	// exact shape run.py consumes, so the container wiring is unchanged.
	for _, t := range c.served() {
		for _, l := range t.Listeners {
			to := tunnelOut{Port: l.Port, Protocol: l.Proto(), User: t.User, Pass: t.Pass}
			if t.Upstream.IsSet() {
				to.Upstream = &upstreamOut{
					Host: t.Upstream.Host,
					Port: l.UpstreamPort,
					User: t.Upstream.User,
					Pass: t.Upstream.Pass,
				}
			}
			out.Tunnels = append(out.Tunnels, to)
		}
	}
	blob, err := json.Marshal(out)
	return string(blob), err
}

// listenPorts returns the host ports the turned-on tunnels listen on — the set of
// ports the container must publish.
func (c Config) listenPorts() []int {
	ports := make([]int, 0, len(c.Tunnels))
	for _, t := range c.served() {
		for _, l := range t.Listeners {
			ports = append(ports, l.Port)
		}
	}
	return ports
}

// portString is a small helper for building Docker port keys like "3128/tcp".
func portString(p int) string {
	return strconv.Itoa(p) + "/tcp"
}

// firstFreePort returns the first TCP port at or above start that is not
// already published by another container. Used by quick-deploy to pick a port
// without the user having to choose one.
func firstFreePort(start int) int {
	taken := externalPublishedPorts()
	for p := start; p <= 65535; p++ {
		if _, used := taken[p]; !used {
			return p
		}
	}
	return start // pathological fallback; SaveConfig will surface a collision
}

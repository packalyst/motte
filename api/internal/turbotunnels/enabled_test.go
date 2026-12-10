package turbotunnels

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Two tunnels, one on and one off, each with a proxy listener, a rotation link and a webhook.
const onOffConfig = `{"tunnels":[
	{"id":"on","name":"on","enabled":true,"listeners":[{"protocol":"http","port":39128}],"user":"u_on","pass":"on-pass-0123456789",
	 "rotateUrl":"http://127.0.0.1:1/","rotateKey":"on-rotate-key",
	 "webhooks":[{"id":"w-on","method":"GET","keys":["on-hook-key"],"url":"http://127.0.0.1:1/"}]},
	{"id":"off","name":"off","listeners":[{"protocol":"socks5","port":39080}],"user":"u_off","pass":"off-pass-0123456789",
	 "rotateUrl":"http://127.0.0.1:1/","rotateKey":"off-rotate-key",
	 "webhooks":[{"id":"w-off","method":"GET","keys":["off-hook-key"],"url":"http://127.0.0.1:1/"}]}]}`

// A tunnel that is off serves nothing: its port is not published, and its rotation link and
// webhook answer exactly like a wrong key. The tunnel that is on is served.
func TestOffTunnelServesNothing(t *testing.T) {
	storeConfig(t, onOffConfig)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.listenPorts(); !slices.Equal(got, []int{39128}) {
		t.Fatalf("published ports %v, want only the turned-on tunnel's", got)
	}
	tj, err := cfg.tunnelsJSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(tj, "39080") || strings.Contains(tj, "u_off") || !strings.Contains(tj, "39128") {
		t.Fatalf("the proxy gets the wrong tunnels: %s", tj)
	}

	s := &Service{}
	for i, c := range []struct {
		h    http.HandlerFunc
		path string
		want func(int) bool
	}{
		{s.handleRotate, "/api/restart/off-rotate-key", func(c int) bool { return c == http.StatusForbidden }},
		{s.handleWebhook, "/api/hook/off-hook-key", func(c int) bool { return c == http.StatusForbidden }},
		{s.handleRotate, "/api/restart/on-rotate-key", func(c int) bool { return c != http.StatusForbidden }},
		{s.handleWebhook, "/api/hook/on-hook-key", func(c int) bool { return c != http.StatusForbidden }},
	} {
		addr := fmt.Sprintf("192.0.2.%d:1000", 60+i)
		if code := guardCall(c.h, c.path, addr); !c.want(code) {
			t.Errorf("%s: %d", c.path, code)
		}
	}
}

// Saving an edit never turns a tunnel on or off: a saved tunnel keeps its state whatever the
// edit says, and a new tunnel starts off.
func TestSaveEditedKeepsOnOff(t *testing.T) {
	storeConfig(t, `{"tunnels":[{"id":"a","name":"a","enabled":true,"webhooks":[{"id":"w","method":"GET","keys":["k"],"url":"http://127.0.0.1:1/"}]}]}`)
	t.Setenv("TRAEFIK_CONFIG", t.TempDir())
	t.Setenv("PROXY_DOMAIN", "")

	edit := Config{Tunnels: []Tunnel{
		{ID: "a", Name: "a", Enabled: false, Webhooks: []Webhook{{Name: "w", Method: "GET", Format: "query", URL: "http://127.0.0.1:1/"}}},
		{ID: "b", Name: "b", Enabled: true, Webhooks: []Webhook{{Name: "w2", Method: "GET", Format: "query", URL: "http://127.0.0.1:1/"}}},
	}}
	for i := range edit.Tunnels {
		ensureWebhookSecrets(&edit.Tunnels[i].Webhooks[0])
	}
	if err := SaveEdited(edit); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	for _, tn := range cfg.Tunnels {
		if want := tn.ID == "a"; tn.Enabled != want {
			t.Errorf("tunnel %s enabled=%v, want %v", tn.ID, tn.Enabled, want)
		}
	}
}

// The proxy domain's trigger route exists only while HTTPS and a proxy domain are set up and a
// turned-on tunnel has a trigger; otherwise it is removed and the domain drops every path.
func TestTriggerRouteFollowsTunnels(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TRAEFIK_CONFIG", dir)
	t.Setenv("PROXY_DOMAIN", "proxy.example.com")
	t.Setenv("SSL_ENABLED", "true")
	t.Setenv("SSL_DOMAIN", "panel.example.com")

	hook := []Webhook{{ID: "w", Keys: []string{"k"}}}
	for _, c := range []struct {
		name  string
		cfg   Config
		ssl   string
		exist bool
	}{
		{"on with a webhook", Config{Tunnels: []Tunnel{{Enabled: true, Webhooks: hook}}}, "true", true},
		{"on with a rotation link", Config{Tunnels: []Tunnel{{Enabled: true, RotateKey: "k", RotateURL: "http://127.0.0.1:1/"}}}, "true", true},
		{"off with a webhook", Config{Tunnels: []Tunnel{{Webhooks: hook}}}, "true", false},
		{"on without a trigger", Config{Tunnels: []Tunnel{{Enabled: true, RotateKey: "k"}}}, "true", false},
		{"no HTTPS", Config{Tunnels: []Tunnel{{Enabled: true, Webhooks: hook}}}, "false", false},
	} {
		t.Setenv("SSL_ENABLED", c.ssl)
		if err := applyTriggerRoute(c.cfg); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		files, _ := filepath.Glob(filepath.Join(dir, "*.yml"))
		if exists := len(files) == 1; exists != c.exist || len(files) > 1 {
			t.Fatalf("%s: route files %v, want one: %v", c.name, files, c.exist)
		}
		if !c.exist {
			continue
		}
		if b, err := os.ReadFile(files[0]); err != nil || !strings.Contains(string(b), "Host(`proxy.example.com`)") {
			t.Fatalf("%s: route for the wrong host:\n%s", c.name, b)
		}
	}
}

// Each poll returns only the lines after the previous poll's last one (Docker's `since` includes
// its boundary), keeps lines sharing a timestamp, and leaves a line cut by the read cap for the
// next poll.
func TestNewLogLines(t *testing.T) {
	at := func(s string) time.Time {
		ts, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			t.Fatal(err)
		}
		return ts
	}
	raw := []byte("2026-01-01T00:00:01.000000005Z read before\n" +
		"2026-01-01T00:00:01.000000006Z one\n" +
		"2026-01-01T00:00:01.000000006Z two\n" +
		"no timestamp\n" +
		"2026-01-01T00:00:02Z three\n")
	lines, last := newLogLines(raw, at("2026-01-01T00:00:01.000000005Z"), false)
	if !slices.Equal(lines, []string{"one", "two", "three"}) || !last.Equal(at("2026-01-01T00:00:02Z")) {
		t.Fatalf("got %q, last %v", lines, last)
	}
	again, last2 := newLogLines(raw, last, false)
	if len(again) != 0 || !last2.Equal(last) {
		t.Fatalf("a line was read twice: %q", again)
	}
	cut, last3 := newLogLines(raw[:len(raw)-4], at("2026-01-01T00:00:01.000000005Z"), true)
	if !slices.Equal(cut, []string{"one", "two"}) || !last3.Equal(at("2026-01-01T00:00:01.000000006Z")) {
		t.Fatalf("a partial line was read: %q, last %v", cut, last3)
	}
}

// A tunnel's ID turns it on or off, so it must name exactly one tunnel.
func TestTunnelIDsUnique(t *testing.T) {
	hook := func() []Webhook {
		wh := Webhook{Name: "w", Method: "GET", Format: "query", URL: "http://127.0.0.1:1/"}
		ensureWebhookSecrets(&wh)
		return []Webhook{wh}
	}
	for _, ids := range [][2]string{{"same", "same"}, {"", "other"}} {
		cfg := Config{Tunnels: []Tunnel{{ID: ids[0], Name: "a", Webhooks: hook()}, {ID: ids[1], Name: "b", Webhooks: hook()}}}
		if err := ValidateConfig(cfg); err == nil {
			t.Errorf("ids %q accepted", ids)
		}
	}
}

package traefik

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"api/internal/adguard"
	"api/internal/helper"
	"api/internal/router"
)

// PersistVPNOnlyMode and LoadVPNOnlyMode are hooks main.go wires up to the
// settings package. They exist as package-level function variables (instead
// of importing settings directly) because settings already imports us
// transitively via headscale → domains → traefik, and Go doesn't allow the
// reverse edge. Both are optional — nil-safe callers skip persistence.
var (
	PersistVPNOnlyMode func(mode string) error
	LoadVPNOnlyMode    func() (string, error)
)

// PersistTrustedNetworks saves the admin's extra trusted networks (settings.SetTrustedNetworks),
// wired by main.go for the same import-cycle reason. Nil-safe: the edit then lasts until restart.
var PersistTrustedNetworks func(extras []string) error

// Firewall-block (L7) toggle hooks, wired by main.go for the same import-cycle reason.
// PersistFWBlock/LoadFWBlock persist the on/off flag; RegenerateDomains re-renders the
// domain routes so the toggle takes effect on them too.
var (
	PersistFWBlock    func(on bool) error
	LoadFWBlock       func() (bool, error)
	RegenerateDomains func() error
	// RegenerateFleetRoute re-renders the fleet install route (traefik/dynamic/fleet.yml)
	// so the FWBlock toggle takes effect on /agent too, the same way RegenerateDomains
	// does for domain routes. Wired by main.go to the fleet service; nil-safe.
	RegenerateFleetRoute func() error
)

// fwBlockRouters are the panel's own routers that carry the block middleware: the HTTP redirect
// on the server IP / admin domain ("ui"), their HTTPS UI and API, and the panel domain's.
var fwBlockRouters = []string{"ui", "ui-ip-secure", "unified-api-ip-secure", "ui-secure", "unified-api-secure"}

// vpnOnlyRouters are the routers the VPN-only gate is applied to. It MUST include the API routers,
// not just the UI: the SPA (ui) and the API it calls (unified-api) are one admin surface, and the
// only off-VPN caller of admin-domain /api/* would be an attacker. Agents use the separate mTLS
// listener + /agent route (not /api/*), and the public triggers live on the proxy domain, so none
// of them are affected. Kept in sync with fwBlockRouters (same routers).
var vpnOnlyRouters = fwBlockRouters

// Sentinel middleware names - used throughout the codebase
const (
	MiddlewareSentinelVPN       = "sentinel_vpn"
	MiddlewareSentinelVPNSilent = "sentinel_vpn_silent"
	MiddlewareSentinelDrop      = "sentinel_drop"
	MiddlewareSentinelFWBlock   = "sentinel_fw_block"
	MiddlewareRedirectHTTPS     = "redirect-to-https"
	// With @file suffix for router middleware lists
	MiddlewareSentinelVPNFile       = "sentinel_vpn@file"
	MiddlewareSentinelVPNSilentFile = "sentinel_vpn_silent@file"
	MiddlewareSentinelFWBlockFile   = "sentinel_fw_block@file"
)

// managedMiddlewares are the middlewares the panel adds by itself where they belong: the HTTP→HTTPS
// redirect (last, on the HTTP router of a site with HTTPS on) and the port-80 gate (on the whole
// entry point). A route's own list never carries them, even when it has them stored from before.
var managedMiddlewares = map[string]bool{MiddlewareRedirectHTTPS: true, "sentinel_web_gate": true}

// cloudflareListURL is where the sentinel plugin fetches the panel's live Cloudflare list (the
// same URL the core template gives its sentinel middlewares).
func cloudflareListURL() string {
	return "http://host.docker.internal:" + helper.GetEnvOptional("API_PORT", "8081") + "/internal/cloudflare"
}

// Service handles Traefik operations
type Service struct {
	traefikAPI    string
	configPath    string
	staticPath    string
	accessLogPath string
}

var instance *Service

// New creates a new Traefik service
func New() *Service {
	configDir := helper.GetEnv("TRAEFIK_CONFIG")
	configPath := configDir + "/core.yml"

	instance = &Service{
		traefikAPI:    helper.GetEnv("TRAEFIK_API"),
		configPath:    configPath,
		staticPath:    helper.GetEnv("TRAEFIK_STATIC"),
		accessLogPath: helper.GetEnv("TRAEFIK_LOGS"),
	}
	return instance
}

// Handlers returns the handler map for the router
func (s *Service) Handlers() router.ServiceHandlers {
	return router.ServiceHandlers{
		"GetOverview":  s.handleOverview,
		"GetConfig":    s.handleGetConfig,
		"UpdateConfig": s.handleUpdateConfig,
		"GetVPNOnly":   s.handleGetVPNOnly,
		"SetVPNOnly":   s.handleSetVPNOnly,
		"GetFWBlock":   s.handleGetFWBlock,
		"SetFWBlock":   s.handleSetFWBlock,
		"GetResolvers": s.handleGetResolvers,
	}
}

// handleGetResolvers returns the list of certificate resolver names defined in traefik.yml.
// Populates the UI dropdown for per-route resolver override.
func (s *Service) handleGetResolvers(w http.ResponseWriter, r *http.Request) {
	names := []string{}
	if s.staticPath != "" {
		if data, err := os.ReadFile(s.staticPath); err == nil {
			var static struct {
				CertificatesResolvers map[string]interface{} `yaml:"certificatesResolvers"`
			}
			if err := yaml.Unmarshal(data, &static); err == nil {
				for k := range static.CertificatesResolvers {
					names = append(names, k)
				}
			}
		}
	}
	sort.Strings(names)
	router.JSON(w, map[string]interface{}{"resolvers": names})
}

// traefikClient is a shared client with a timeout, so a stalled Traefik API
// can't hang requests forever (handleOverview fans out 4 calls per request).
var traefikClient = &http.Client{Timeout: helper.HTTPClientTimeout}

func (s *Service) fetchTraefikAPI(path string) (map[string]interface{}, error) {
	resp, err := traefikClient.Get(s.traefikAPI + path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Service) fetchTraefikAPIArray(path string) ([]interface{}, error) {
	resp, err := traefikClient.Get(s.traefikAPI + path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result []interface{}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}
	return result, nil
}

// handleOverview fetches overview, routers, services, and middlewares in parallel
func (s *Service) handleOverview(w http.ResponseWriter, r *http.Request) {
	type result struct {
		data interface{}
		err  error
	}

	// Fetch all endpoints in parallel
	overviewCh := make(chan result, 1)
	routersCh := make(chan result, 1)
	servicesCh := make(chan result, 1)
	middlewaresCh := make(chan result, 1)

	go func() {
		data, err := s.fetchTraefikAPI("/overview")
		overviewCh <- result{data, err}
	}()
	go func() {
		data, err := s.fetchTraefikAPIArray("/http/routers")
		routersCh <- result{data, err}
	}()
	go func() {
		data, err := s.fetchTraefikAPIArray("/http/services")
		servicesCh <- result{data, err}
	}()
	go func() {
		data, err := s.fetchTraefikAPIArray("/http/middlewares")
		middlewaresCh <- result{data, err}
	}()

	// Collect results
	overview := <-overviewCh
	routers := <-routersCh
	services := <-servicesCh
	middlewares := <-middlewaresCh

	// Check for errors on overview (required)
	if overview.err != nil {
		router.JSONError(w, overview.err.Error(), http.StatusFailedDependency)
		return
	}

	// Build combined response (use empty arrays for failed fetches)
	response := map[string]interface{}{
		"overview": overview.data,
	}

	if routers.err == nil {
		response["routers"] = routers.data
	} else {
		response["routers"] = []interface{}{}
	}

	if services.err == nil {
		response["services"] = services.data
	} else {
		response["services"] = []interface{}{}
	}

	if middlewares.err == nil {
		response["middlewares"] = middlewares.data
	} else {
		response["middlewares"] = []interface{}{}
	}

	router.JSON(w, response)
}

// TraefikConfig holds traefik configuration
type TraefikConfig struct {
	RateLimitAverage  int      `json:"rateLimitAverage"`
	RateLimitBurst    int      `json:"rateLimitBurst"`
	StrictRateAverage int      `json:"strictRateAverage"`
	StrictRateBurst   int      `json:"strictRateBurst"`
	SecurityHeaders   bool     `json:"securityHeaders"`
	IPAllowlist       []string `json:"ipAllowlist"`
	LockedRanges      []string `json:"lockedRanges"` // the VPN ranges: always in IPAllowlist, can't be removed
	IPAllowEnabled    bool     `json:"ipAllowEnabled"`
	DashboardEnabled  bool     `json:"dashboardEnabled"`
}

// GetConfig returns current traefik configuration
func (s *Service) GetConfig() *TraefikConfig {
	data, err := os.ReadFile(s.configPath)
	if err != nil {
		return nil
	}

	content := string(data)

	// Fetch middlewares once and extract all rate limit values
	middlewares, _ := helper.GetYAMLPath(content, "http.middlewares")
	mwMap, _ := middlewares.(map[string]interface{})
	if mwMap == nil {
		mwMap = make(map[string]interface{})
	}

	config := &TraefikConfig{
		RateLimitAverage:  getNestedInt(mwMap, []string{"rate-limit", "rateLimit", "average"}, 100),
		RateLimitBurst:    getNestedInt(mwMap, []string{"rate-limit", "rateLimit", "burst"}, 200),
		StrictRateAverage: getNestedInt(mwMap, []string{"rate-limit-strict", "rateLimit", "average"}, 10),
		StrictRateBurst:   getNestedInt(mwMap, []string{"rate-limit-strict", "rateLimit", "burst"}, 20),
		SecurityHeaders:   mwMap["security-headers"] != nil,
		IPAllowlist:       extractIPList(content),
		LockedRanges:      helper.VPNRanges(),
		IPAllowEnabled:    mwMap[MiddlewareSentinelVPN] != nil,
		DashboardEnabled:  true,
	}

	if s.staticPath != "" {
		if staticData, err := os.ReadFile(s.staticPath); err == nil {
			staticContent := string(staticData)
			if val, err := helper.GetYAMLPath(staticContent, "api.dashboard"); err == nil {
				if b, ok := val.(bool); ok {
					config.DashboardEnabled = b
				}
			}
		}
	}

	return config
}

func (s *Service) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	config := s.GetConfig()
	if config == nil {
		router.JSONError(w, "Failed to read config", http.StatusInternalServerError)
		return
	}
	router.JSON(w, config)
}

func (s *Service) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	var config struct {
		RateLimitAverage int      `json:"rateLimitAverage"`
		RateLimitBurst   int      `json:"rateLimitBurst"`
		StrictRateAvg    int      `json:"strictRateAverage"`
		StrictRateBurst  int      `json:"strictRateBurst"`
		SecurityHeaders  bool     `json:"securityHeaders"`
		IPAllowlist      []string `json:"ipAllowlist"`
		IPAllowEnabled   bool     `json:"ipAllowEnabled"`
		DashboardEnabled *bool    `json:"dashboardEnabled,omitempty"`
	}
	if !router.DecodeJSONOrError(w, r, &config) {
		return
	}

	// The allow-list is the trusted networks: the locked VPN ranges plus the admin's extras. Keep
	// only the extras (a locked range can't be removed) and save them, so a rebuild can't lose them.
	extras, err := helper.TrustedExtrasFrom(config.IPAllowlist)
	if err != nil {
		router.JSONError(w, "Invalid IP allowlist: "+err.Error(), http.StatusBadRequest)
		return
	}
	// The dashboard's listen address comes from the environment; a missing or broken one refuses
	// the change before anything is written, never a guessed address.
	dashAddr := ""
	if config.DashboardEnabled != nil && s.staticPath != "" {
		if dashAddr, err = dashboardAddress(*config.DashboardEnabled); err != nil {
			router.JSONError(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	// A new trusted network widens who counts as inside (past VPN-only, Cloudflare-only and the
	// port-80 gate), and switching the dashboard on publishes it on every interface: step-up
	// re-auth. Removing a network, switching the dashboard off or the rate limits need none.
	current := helper.TrustedExtras()
	opensDashboard := false
	if config.DashboardEnabled != nil && *config.DashboardEnabled {
		now := s.GetConfig()
		opensDashboard = now == nil || !now.DashboardEnabled
	}
	if (opensDashboard || slices.ContainsFunc(extras, func(e string) bool { return !slices.Contains(current, e) })) && !router.StepUp(w, r) {
		return
	}
	if PersistTrustedNetworks != nil {
		if err := PersistTrustedNetworks(extras); err != nil {
			router.JSONError(w, "Failed to save IP allowlist: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}
	helper.SetTrustedExtras(extras)

	data, err := os.ReadFile(s.configPath)
	if err != nil {
		router.JSONError(w, "Failed to read config", http.StatusInternalServerError)
		return
	}

	content := string(data)

	// Update all values using proper YAML parsing
	content, err = helper.UpdateYAMLPaths(content, append([]helper.YAMLUpdate{
		{Path: "http.middlewares.rate-limit.rateLimit.average", Value: config.RateLimitAverage},
		{Path: "http.middlewares.rate-limit.rateLimit.burst", Value: config.RateLimitBurst},
		{Path: "http.middlewares.rate-limit-strict.rateLimit.average", Value: config.StrictRateAvg},
		{Path: "http.middlewares.rate-limit-strict.rateLimit.burst", Value: config.StrictRateBurst},
	}, trustedNetworkUpdates()...))
	if err != nil {
		log.Printf("Warning: some YAML updates failed: %v", err)
	}

	if err := os.WriteFile(s.configPath, []byte(content), 0644); err != nil {
		router.JSONError(w, "Failed to write config: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// A private route LAN devices may use carries its own copy of the trusted networks (lanSentinel).
	if RegenerateDomains != nil {
		if err := RegenerateDomains(); err != nil {
			log.Printf("trusted networks: domain route regen: %v", err)
		}
	}

	// Update static config for dashboard if provided
	restartRequired := false
	if config.DashboardEnabled != nil && s.staticPath != "" {
		if staticData, err := os.ReadFile(s.staticPath); err == nil {
			staticContent := string(staticData)

			// Update dashboard enabled and address using proper YAML parsing
			newStaticContent, err := helper.UpdateYAMLPaths(staticContent, []helper.YAMLUpdate{
				{Path: "api.dashboard", Value: *config.DashboardEnabled},
				{Path: "entryPoints.traefik.address", Value: dashAddr},
			})
			if err != nil {
				log.Printf("Warning: some static config updates failed: %v", err)
			}

			if newStaticContent != staticContent {
				if err := os.WriteFile(s.staticPath, []byte(newStaticContent), 0644); err != nil {
					log.Printf("Failed to update static config: %v", err)
				} else {
					restartRequired = true
				}
			}
		}
	}

	log.Printf("Traefik config updated")
	router.JSON(w, map[string]interface{}{
		"status":          "updated",
		"restartRequired": restartRequired,
	})
}

// dashboardAddress is where Traefik's dashboard listens: every interface when public, else only
// Traefik's own container address (TRAEFIK_CONTAINER_IP). Both come from the environment; a
// missing or invalid value is an error.
func dashboardAddress(public bool) (string, error) {
	port, err := strconv.Atoi(strings.TrimSpace(os.Getenv("TRAEFIK_PORT")))
	if err != nil || port < 1 || port > 65535 {
		return "", errors.New("TRAEFIK_PORT in .env is missing or invalid")
	}
	if public {
		return ":" + strconv.Itoa(port), nil
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(os.Getenv("TRAEFIK_CONTAINER_IP")))
	if err != nil || !ip.Is4() || ip.IsUnspecified() {
		return "", errors.New("TRAEFIK_CONTAINER_IP in .env is missing or invalid")
	}
	return netip.AddrPortFrom(ip, uint16(port)).String(), nil
}

// getNestedInt extracts an int from a nested map path, returns defaultVal if not found
func getNestedInt(data map[string]interface{}, keys []string, defaultVal int) int {
	current := data
	for i, key := range keys {
		val, ok := current[key]
		if !ok {
			return defaultVal
		}
		if i == len(keys)-1 {
			// Last key - expect int
			switch v := val.(type) {
			case int:
				return v
			case int64:
				return int(v)
			case float64:
				return int(v)
			default:
				return defaultVal
			}
		}
		// Navigate deeper
		current, ok = val.(map[string]interface{})
		if !ok {
			return defaultVal
		}
	}
	return defaultVal
}

func extractIPList(content string) []string {
	path := "http.middlewares." + MiddlewareSentinelVPN + ".plugin.sentinel.ipFilter.sourceRange"
	val, err := helper.GetYAMLPath(content, path)
	if err != nil {
		return nil
	}

	// Convert to string slice
	list, ok := val.([]interface{})
	if !ok {
		return nil
	}

	var ips []string
	for _, item := range list {
		if s, ok := item.(string); ok {
			ips = append(ips, s)
		}
	}
	return ips
}

// trustedNetworkUpdates sets both VPN-only middlewares' allow-list to the trusted networks.
func trustedNetworkUpdates() []helper.YAMLUpdate {
	list := helper.TrustedNetworks()
	return []helper.YAMLUpdate{
		{Path: "http.middlewares." + MiddlewareSentinelVPN + ".plugin.sentinel.ipFilter.sourceRange", ListValue: list},
		{Path: "http.middlewares." + MiddlewareSentinelVPNSilent + ".plugin.sentinel.ipFilter.sourceRange", ListValue: list},
	}
}

// RestoreTrustedNetworks writes the trusted networks into the VPN-only allow-list. Called once at
// api startup: manage.sh regenerates core.yml with the VPN ranges only, and this adds back the
// extras saved from Settings.
func (s *Service) RestoreTrustedNetworks() {
	data, err := os.ReadFile(s.configPath)
	if err != nil {
		log.Printf("trusted networks: could not read %s: %v", s.configPath, err)
		return
	}
	content, err := helper.UpdateYAMLPaths(string(data), trustedNetworkUpdates())
	if err != nil {
		log.Printf("trusted networks: %v", err)
		return
	}
	if content == string(data) {
		return
	}
	if err := os.WriteFile(s.configPath, []byte(content), 0644); err != nil {
		log.Printf("trusted networks: could not write %s: %v", s.configPath, err)
	}
}

// middlewareExists checks if a middleware is defined in the config
func middlewareExists(content, middlewareName string) bool {
	path := "http.middlewares." + middlewareName
	_, err := helper.GetYAMLPath(content, path)
	return err == nil
}

// routerHasMiddleware checks if a router has a specific middleware
func routerHasMiddleware(content, routerName, middlewareName string) bool {
	path := "http.routers." + routerName + ".middlewares"
	has, err := helper.ArrayContainsYAMLItem(content, path, middlewareName)
	return err == nil && has
}

// addMiddlewareToRouter adds a middleware to a router's middleware list
func (s *Service) addMiddlewareToRouter(routerName, middlewareName string) error {
	data, err := os.ReadFile(s.configPath)
	if err != nil {
		return fmt.Errorf("failed to read config: %w", err)
	}

	content := string(data)

	// Check if middleware exists
	if !middlewareExists(content, middlewareName) {
		return fmt.Errorf("middleware '%s' does not exist", middlewareName)
	}

	// Check if router exists
	routerPath := "http.routers." + routerName
	if _, err := helper.GetYAMLPath(content, routerPath); err != nil {
		return fmt.Errorf("router '%s' not found", routerName)
	}

	// Insert middleware into router's middlewares array, ahead of a redirect: a redirect answers
	// at once, so a gate after it would never run.
	path := "http.routers." + routerName + ".middlewares"
	newContent, err := helper.InsertYAMLArrayItem(content, path, middlewareName, MiddlewareRedirectHTTPS)
	if err != nil {
		return fmt.Errorf("failed to add middleware: %w", err)
	}

	if newContent == content {
		return nil // Already has it, no change
	}

	if err := os.WriteFile(s.configPath, []byte(newContent), 0644); err != nil {
		return fmt.Errorf("failed to write config: %w", err)
	}

	log.Printf("Added middleware '%s' to router '%s'", middlewareName, routerName)
	return nil
}

// removeMiddlewareFromRouter removes a middleware from a router's middleware list
func (s *Service) removeMiddlewareFromRouter(routerName, middlewareName string) error {
	data, err := os.ReadFile(s.configPath)
	if err != nil {
		return fmt.Errorf("failed to read config: %w", err)
	}

	content := string(data)

	// Remove middleware from router's middlewares array
	path := "http.routers." + routerName + ".middlewares"
	newContent, err := helper.RemoveYAMLArrayItem(content, path, middlewareName)
	if err != nil {
		// Path might not exist (no middlewares), that's fine
		return nil
	}

	if newContent == content {
		return nil // Wasn't there, no change
	}

	if err := os.WriteFile(s.configPath, []byte(newContent), 0644); err != nil {
		return fmt.Errorf("failed to write config: %w", err)
	}

	log.Printf("Removed middleware '%s' from router '%s'", middlewareName, routerName)
	return nil
}

// RestoreFWBlock reconciles the panel routers' sentinel_fw_block attachment to `on`, and
// re-renders the domain routes. Called at startup (so state matches the persisted setting
// after manage.sh regenerates core.yml) and on every toggle. Idempotent: it removes the
// middleware first, then re-adds it only when enabled, so it never double-attaches.
func (s *Service) RestoreFWBlock(on bool) {
	for _, rtr := range fwBlockRouters {
		s.removeMiddlewareFromRouter(rtr, MiddlewareSentinelFWBlock)
		if on {
			if err := s.addMiddlewareToRouter(rtr, MiddlewareSentinelFWBlock); err != nil {
				// Router may not exist (e.g. *-secure with SSL off) — log and continue.
				log.Printf("fw-block: router %s: %v", rtr, err)
			}
		}
	}
	if RegenerateDomains != nil {
		if err := RegenerateDomains(); err != nil {
			log.Printf("fw-block: domain route regen: %v", err)
		}
	}
	if RegenerateFleetRoute != nil {
		if err := RegenerateFleetRoute(); err != nil {
			log.Printf("fw-block: fleet route regen: %v", err)
		}
	}
}

// handleGetFWBlock reports whether L7 firewall-block enforcement is on.
func (s *Service) handleGetFWBlock(w http.ResponseWriter, r *http.Request) {
	on := true
	if LoadFWBlock != nil {
		if v, err := LoadFWBlock(); err == nil {
			on = v
		}
	}
	router.JSON(w, map[string]bool{"enabled": on})
}

// handleSetFWBlock persists the toggle and re-applies it to the panel + domain routers.
func (s *Service) handleSetFWBlock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !router.DecodeJSONOrError(w, r, &req) {
		return
	}
	if PersistFWBlock != nil {
		if err := PersistFWBlock(req.Enabled); err != nil {
			router.JSONError(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	s.RestoreFWBlock(req.Enabled)
	router.JSON(w, map[string]bool{"enabled": req.Enabled})
}

// GetVPNOnlyMode returns the current VPN-only mode ("off", "403", or "silent")
func (s *Service) GetVPNOnlyMode() string {
	data, err := os.ReadFile(s.configPath)
	if err != nil {
		return "off"
	}

	content := string(data)
	if routerHasMiddleware(content, "ui", MiddlewareSentinelVPNSilent) {
		return "silent"
	} else if routerHasMiddleware(content, "ui", MiddlewareSentinelVPN) {
		return "403"
	}
	return "off"
}

// handleGetVPNOnly returns VPN-only mode status for the UI
func (s *Service) handleGetVPNOnly(w http.ResponseWriter, r *http.Request) {
	router.JSON(w, map[string]string{"mode": s.GetVPNOnlyMode()})
}

// handleSetVPNOnly sets VPN-only mode for the UI
// mode: "off", "403", or "silent"
func (s *Service) handleSetVPNOnly(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
	}
	if !router.DecodeJSONOrError(w, r, &req) {
		return
	}

	// Validate mode
	if req.Mode != "off" && req.Mode != "403" && req.Mode != "silent" {
		router.JSONError(w, "invalid mode: must be 'off', '403', or 'silent'", http.StatusBadRequest)
		return
	}
	// Switching it off puts the panel UI and API on the open internet: step-up re-auth.
	if req.Mode == "off" && s.GetVPNOnlyMode() != "off" && !router.StepUp(w, r) {
		return
	}

	// Routers to update (HTTP and HTTPS) — UI *and* API, so /api/* is gated too.
	routers := vpnOnlyRouters

	// Remove both middlewares from all routers first
	for _, rtr := range routers {
		s.removeMiddlewareFromRouter(rtr, MiddlewareSentinelVPN)
		s.removeMiddlewareFromRouter(rtr, MiddlewareSentinelVPNSilent)
	}

	// Add the appropriate middleware to all routers
	var err error
	for _, routerName := range routers {
		switch req.Mode {
		case "403":
			err = s.addMiddlewareToRouter(routerName, MiddlewareSentinelVPN)
		case "silent":
			err = s.addMiddlewareToRouter(routerName, MiddlewareSentinelVPNSilent)
		}
		if err != nil {
			// Log but continue - router may not exist (e.g., SSL not enabled)
			log.Printf("Warning: could not update router %s: %v", routerName, err)
			err = nil // Reset error so we continue
		}
	}

	// Keep the panel's own domain reachable inside the VPN.
	//
	// When mode is "403" or "silent", the panel's public HTTPS listener refuses
	// requests from outside the VPN CIDR. Clients on the VPN must reach the
	// panel using its real hostname so the browser accepts the real cert
	// (needed for HTTPS-only features like Service Worker + Push notifications).
	// The only reliable way is a DNS override: teach AdGuard to answer the
	// panel's hostname with the WG server IP. When mode is "off", drop the
	// override so the hostname resolves publicly again.
	syncPanelDomainRewrite(req.Mode)

	// Persist the choice so RestoreVPNOnlyMode can re-apply the middleware at
	// next boot even if manage.sh regenerates core.yml from template.
	if PersistVPNOnlyMode != nil {
		if err := PersistVPNOnlyMode(req.Mode); err != nil {
			log.Printf("vpn-only: could not persist mode %q: %v", req.Mode, err)
		}
	}

	router.JSON(w, map[string]string{"mode": req.Mode})
}

// RestoreVPNOnlyMode reads the persisted VPN-only mode from the settings table
// and re-applies the corresponding sentinel middleware to the ui/ui-secure
// routers. Meant to be called once at api startup, after Traefik service
// registration. Silent no-op when no mode was ever set or mode is "off".
//
// This is what makes the toggle survive:
//   - `docker restart api`  (yaml file is preserved by bind mount, so nothing
//     to restore — but this runs anyway, and is idempotent)
//   - `docker compose down && up`  (same as above)
//   - `manage.sh` re-run  (regenerates core.yml from template, wiping the
//     runtime middleware attachments — restore rewrites them)
func (s *Service) RestoreVPNOnlyMode() {
	if LoadVPNOnlyMode == nil {
		return // main.go didn't wire the loader — nothing to restore
	}
	stored, err := LoadVPNOnlyMode()
	if err != nil || stored == "" || stored == "off" {
		return
	}
	if stored != "403" && stored != "silent" {
		log.Printf("vpn-only: ignoring invalid stored mode %q", stored)
		return
	}

	middleware := MiddlewareSentinelVPN
	if stored == "silent" {
		middleware = MiddlewareSentinelVPNSilent
	}

	// Skip only when the mode is ALREADY applied to BOTH the UI and the API routers. (Checking the
	// UI alone would wrongly short-circuit on an older build that gated only the UI, leaving the API
	// publicly reachable — the very bug this closes.)
	if data, err := os.ReadFile(s.configPath); err == nil {
		c := string(data)
		if routerHasMiddleware(c, "ui", middleware) && routerHasMiddleware(c, "unified-api-ip-secure", middleware) {
			return
		}
	}

	for _, routerName := range vpnOnlyRouters {
		// Clear both middlewares first so we don't stack duplicates.
		s.removeMiddlewareFromRouter(routerName, MiddlewareSentinelVPN)
		s.removeMiddlewareFromRouter(routerName, MiddlewareSentinelVPNSilent)
		if err := s.addMiddlewareToRouter(routerName, middleware); err != nil {
			// Router may not exist (e.g. ui-secure when SSL is disabled) — log
			// but continue. The other routers still get the middleware.
			log.Printf("vpn-only restore: router %s: %v", routerName, err)
		}
	}
	log.Printf("vpn-only: restored mode %q to ui + api routers", stored)
}

// syncPanelDomainRewrite adds or removes an AdGuard DNS rewrite for the panel's
// own hostname whenever VPN-only mode changes.
//
// AdGuard's /control/rewrite/add endpoint appends without deduplicating, so
// naively calling AddRewrite on every toggle produces duplicates when the user
// switches between "silent" and "403". We always delete any existing rewrite
// first (safe when none exists), then re-add if the new mode is non-off.
// Result: exactly one row after any transition.
//
// Failures are logged but do not fail the request — AdGuard being down or
// missing credentials must not block the middleware toggle.
func syncPanelDomainRewrite(mode string) {
	domain := strings.TrimSpace(helper.GetEnvOptional("SSL_DOMAIN", ""))
	if domain == "" {
		domain = strings.TrimSpace(helper.GetEnvOptional("ADMIN_DOMAIN", ""))
	}
	if domain == "" {
		log.Printf("vpn-only: no SSL_DOMAIN or ADMIN_DOMAIN configured, skipping AdGuard rewrite sync")
		return
	}

	vpnIP := helper.WGServerIP()

	// Purge every existing rewrite for this domain — covers both the current
	// one AND any leftover duplicates from earlier bugged runs (silent→403→…).
	// DeleteRewrite is idempotent on the AdGuard side; ignoring its per-call
	// error is fine because a missing row still leaves us at count=0.
	removed := 0
	if existing, err := adguard.GetRewrites(); err == nil {
		for _, r := range existing {
			if r.Domain == domain {
				if err := adguard.DeleteRewrite(r.Domain, r.Answer); err == nil {
					removed++
				}
			}
		}
	} else {
		log.Printf("vpn-only: could not list AdGuard rewrites: %v (continuing)", err)
	}

	if mode == "off" {
		log.Printf("vpn-only: removed %d AdGuard rewrite(s) for %s", removed, domain)
		return
	}

	if vpnIP == "" {
		log.Printf("vpn-only: WG_SERVER_IP is not a valid IPv4 address, no AdGuard rewrite for %s", domain)
		return
	}
	// mode is "403" or "silent" — add exactly one rewrite so VPN clients reach
	// the panel via its real hostname (cert matches, HTTPS features enabled).
	if err := adguard.AddRewrite(domain, vpnIP); err != nil {
		log.Printf("vpn-only: could not add AdGuard rewrite %s → %s: %v", domain, vpnIP, err)
	} else {
		log.Printf("vpn-only: purged %d stale + added AdGuard rewrite %s → %s", removed, domain, vpnIP)
	}
}

// validMiddlewareName / validCertResolver constrain values that are written into the
// generated dynamic YAML unquoted. Without this a value containing a newline or YAML
// metacharacter could inject sibling keys or corrupt the whole file (breaking Traefik
// for every route). Middleware refs look like "sentinel-vpn@file"; resolver names like
// "letsencrypt-dnschallenge".
var (
	validMiddlewareName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._@-]*$`)
	validCertResolver   = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
)

// IsValidMiddlewareName reports whether s is a safe Traefik middleware reference.
func IsValidMiddlewareName(s string) bool { return validMiddlewareName.MatchString(s) }

// IsValidCertResolver reports whether s is a safe Traefik cert-resolver name.
func IsValidCertResolver(s string) bool { return validCertResolver.MatchString(s) }

// escapeYAMLString escapes a string for safe YAML output
func escapeYAMLString(s string) string {
	// Replace backslashes first, then other special chars
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	s = strings.ReplaceAll(s, "\t", `\t`)
	return s
}

// SentinelConfig represents per-domain sentinel middleware configuration
type SentinelConfig struct {
	Enabled   bool   `json:"enabled"`
	ErrorMode string `json:"errorMode,omitempty"` // "403", "404", "503", "silent"
	IPFilter  struct {
		SourceRange []string `json:"sourceRange,omitempty"`
	} `json:"ipFilter,omitempty"`
	Maintenance *struct {
		Enabled bool   `json:"enabled"`
		Message string `json:"message,omitempty"`
	} `json:"maintenance,omitempty"`
	TimeAccess *struct {
		Enabled    bool     `json:"enabled,omitempty"`
		Timezone   string   `json:"timezone,omitempty"`
		Days       []string `json:"days,omitempty"`       // mon, tue, wed, thu, fri, sat, sun
		AllowRange string   `json:"allowRange,omitempty"` // "HH:MM-HH:MM"
		DenyRange  string   `json:"denyRange,omitempty"`  // "HH:MM-HH:MM"
	} `json:"timeAccess,omitempty"`
	Headers []struct {
		Name      string   `json:"name"`
		Values    []string `json:"values,omitempty"`
		MatchType string   `json:"matchType,omitempty"` // "one", "all", "none"
		Regex     string   `json:"regex,omitempty"`
		Required  bool     `json:"required,omitempty"`
		Contains  bool     `json:"contains,omitempty"`
	} `json:"headers,omitempty"`
	UserAgents *struct {
		Enabled bool     `json:"enabled,omitempty"`
		Block   []string `json:"block,omitempty"`
		Allow   []string `json:"allow,omitempty"`
	} `json:"userAgents,omitempty"`
}

// sentinelMW is a per-route sentinel middleware written into the domain routes file.
type sentinelMW struct {
	name   string
	config *SentinelConfig
}

// DomainRouteConfig represents a domain route for Traefik config generation
type DomainRouteConfig struct {
	Domain         string
	TargetIP       string
	TargetPort     int
	HTTPSBackend   bool
	SkipCertVerify bool // skip TLS verification for HTTPS backends
	BackendSNI     bool // name the route's domain to an HTTPS backend in the TLS handshake
	Middlewares    []string
	AccessMode     string          // "vpn" or "public"
	FrontendSSL    bool            // use websecure entrypoint with TLS
	CertResolver   string          // explicit resolver name; empty = auto (wildcard/public/vpn tree)
	SentinelConfig *SentinelConfig // per-domain sentinel middleware config
	LANSources     []string        // addresses of the LAN devices that may use this private route
}

// GenerateDomainRoutes writes domain routes to Traefik's dynamic config directory
func GenerateDomainRoutes(configDir string, routes []DomainRouteConfig, fwBlockEnabled bool) error {
	var sb strings.Builder

	sb.WriteString("# Domain Routes - Auto-generated, do not edit manually\n")
	sb.WriteString("# Generated at: " + time.Now().Format(time.RFC3339) + "\n\n")

	if len(routes) == 0 {
		sb.WriteString("# No routes configured\n")
	} else {
		sb.WriteString("http:\n")
		sb.WriteString("  routers:\n")

		// Track routes that need per-domain middlewares
		var sentinelMiddlewares []sentinelMW

		for _, route := range routes {
			name := helper.SanitizeDomainName(route.Domain)

			// Build middlewares list. Filter invalid names (emission backstop): these
			// are written into the YAML unquoted, so a bad value would corrupt the file.
			// Each appears once, and the ones the panel adds itself where they belong
			// (managedMiddlewares) are left out whatever the route has stored.
			middlewares := make([]string, 0, len(route.Middlewares))
			seen := map[string]bool{}
			for _, mw := range route.Middlewares {
				base, _, _ := strings.Cut(mw, "@")
				if managedMiddlewares[base] || seen[base] {
					continue
				}
				seen[base] = true
				if IsValidMiddlewareName(mw) {
					middlewares = append(middlewares, mw)
				} else {
					log.Printf("traefik: skipping invalid middleware name %q on domain %s", mw, route.Domain)
				}
			}

			// LAN devices let in: the route's own VPN-only gate replaces the shared one.
			if cfg, rest, ok := lanSentinel(route, middlewares); ok {
				mwName := fmt.Sprintf("sentinel_lan-%s", name)
				middlewares = append([]string{mwName}, rest...)
				sentinelMiddlewares = append(sentinelMiddlewares, sentinelMW{mwName, cfg})
			}

			// Add per-domain sentinel config middleware if configured and enabled
			if route.SentinelConfig != nil && route.SentinelConfig.Enabled {
				mwName := fmt.Sprintf("sentinel_domain-%s", name)
				middlewares = append([]string{mwName}, middlewares...) // prepend
				sentinelMiddlewares = append(sentinelMiddlewares, sentinelMW{mwName, route.SentinelConfig})
			}

			// Global firewall-block enforcement: when the Settings toggle is on, every
			// domain route also checks the panel's block list (matched against the real
			// client IP, so it works behind Cloudflare). Feeds both the HTTP and HTTPS
			// routers below via this one middlewares list (once, if it was also ticked).
			if fwBlockEnabled && !seen[MiddlewareSentinelFWBlock] {
				middlewares = append(middlewares, MiddlewareSentinelFWBlockFile)
			}

			// Build rule based on domain type (wildcard vs exact)
			isWildcard := helper.IsWildcardDomain(route.Domain)
			var rule string
			var priority string
			if isWildcard {
				baseDomain := helper.WildcardBaseDomain(route.Domain)
				escapedDomain := strings.ReplaceAll(baseDomain, ".", "\\.")
				rule = fmt.Sprintf("HostRegexp(`^(.+\\.)?%s$`)", escapedDomain)
				priority = "40"
			} else {
				rule = fmt.Sprintf("Host(`%s`)", route.Domain)
				priority = "50"
			}

			// HTTP router (web entrypoint) - always created. With HTTPS on it only redirects
			// there (after the route's own gates), so the site is never served unencrypted.
			webMiddlewares := middlewares
			if route.FrontendSSL {
				webMiddlewares = append(append([]string{}, middlewares...), MiddlewareRedirectHTTPS+"@file")
			}
			sb.WriteString(fmt.Sprintf("    domain-%s:\n", name))
			sb.WriteString(fmt.Sprintf("      rule: '%s'\n", rule))
			sb.WriteString(fmt.Sprintf("      service: domain-%s-svc\n", name))
			sb.WriteString(fmt.Sprintf("      priority: %s\n", priority))
			sb.WriteString("      entryPoints:\n")
			sb.WriteString("        - web\n")
			if len(webMiddlewares) > 0 {
				sb.WriteString("      middlewares:\n")
				for _, mw := range webMiddlewares {
					sb.WriteString(fmt.Sprintf("        - %s\n", mw))
				}
			}
			sb.WriteString("\n")

			// HTTPS router (websecure entrypoint) - only if FrontendSSL is enabled
			if route.FrontendSSL {
				sb.WriteString(fmt.Sprintf("    domain-%s-secure:\n", name))
				sb.WriteString(fmt.Sprintf("      rule: '%s'\n", rule))
				sb.WriteString(fmt.Sprintf("      service: domain-%s-svc\n", name))
				sb.WriteString(fmt.Sprintf("      priority: %s\n", priority))
				sb.WriteString("      entryPoints:\n")
				sb.WriteString("        - websecure\n")
				if len(middlewares) > 0 {
					sb.WriteString("      middlewares:\n")
					for _, mw := range middlewares {
						sb.WriteString(fmt.Sprintf("        - %s\n", mw))
					}
				}
				// TLS configuration
				// Explicit user-selected resolver wins over the auto tree below.
				// Invalid names are ignored (fall through to the auto tree) so a bad
				// value can't be written unquoted into the YAML.
				if route.CertResolver != "" && IsValidCertResolver(route.CertResolver) {
					sb.WriteString("      tls:\n")
					sb.WriteString(fmt.Sprintf("        certResolver: %s\n", route.CertResolver))
					sb.WriteString("        domains:\n")
					sb.WriteString(fmt.Sprintf("          - main: \"%s\"\n", route.Domain))
				} else if isWildcard {
					// Wildcard: use DNS-01 resolver. Cover BOTH the apex and the wildcard so
					// e.g. `example.com` + `*.example.com` end up in one Let's Encrypt cert.
					baseDomain := helper.WildcardBaseDomain(route.Domain)
					sb.WriteString("      tls:\n")
					sb.WriteString("        certResolver: letsencrypt-dnschallenge\n")
					sb.WriteString("        domains:\n")
					sb.WriteString(fmt.Sprintf("          - main: \"%s\"\n", baseDomain))
					sb.WriteString(fmt.Sprintf("            sans:\n              - \"%s\"\n", route.Domain))
				} else if route.AccessMode == "public" {
					// Public mode: use Let's Encrypt HTTP challenge
					sb.WriteString("      tls:\n")
					sb.WriteString("        certResolver: letsencrypt\n")
					sb.WriteString("        domains:\n")
					sb.WriteString(fmt.Sprintf("          - main: \"%s\"\n", route.Domain))
				} else {
					// VPN mode: use default/self-signed cert
					sb.WriteString("      tls: {}\n")
				}
				sb.WriteString("\n")
			}
		}

		sb.WriteString("  services:\n")
		var transports []serversTransport
		for _, route := range routes {
			name := helper.SanitizeDomainName(route.Domain)
			protocol := "http"
			if route.HTTPSBackend {
				protocol = "https"
			}
			sb.WriteString(fmt.Sprintf("    domain-%s-svc:\n", name))
			sb.WriteString("      loadBalancer:\n")
			if t, ok := backendTransport(route); ok {
				sb.WriteString(fmt.Sprintf("        serversTransport: %s\n", t.name))
				if !slices.Contains(transports, t) {
					transports = append(transports, t)
				}
			}
			sb.WriteString("        servers:\n")
			sb.WriteString(fmt.Sprintf("          - url: \"%s://%s:%d\"\n", protocol, route.TargetIP, route.TargetPort))
			sb.WriteString("\n")
		}

		if len(transports) > 0 {
			sb.WriteString("  serversTransports:\n")
			for _, t := range transports {
				sb.WriteString(fmt.Sprintf("    %s:\n", t.name))
				if t.serverName != "" {
					sb.WriteString(fmt.Sprintf("      serverName: \"%s\"\n", t.serverName))
				}
				if t.skipVerify {
					sb.WriteString("      insecureSkipVerify: true\n")
				}
			}
			sb.WriteString("\n")
		}

		// Generate per-domain sentinel middlewares
		if len(sentinelMiddlewares) > 0 {
			sb.WriteString("  middlewares:\n")
			for _, mw := range sentinelMiddlewares {
				sb.WriteString(fmt.Sprintf("    %s:\n", mw.name))
				sb.WriteString("      plugin:\n")
				sb.WriteString("        sentinel:\n")

				// IP Filter
				if len(mw.config.IPFilter.SourceRange) > 0 {
					sb.WriteString("          ipFilter:\n")
					sb.WriteString("            sourceRange:\n")
					for _, ip := range mw.config.IPFilter.SourceRange {
						sb.WriteString(fmt.Sprintf("              - \"%s\"\n", escapeYAMLString(ip)))
					}
				}

				// Which peers may name the visitor (CF-Connecting-IP): the panel's live list.
				sb.WriteString(fmt.Sprintf("          cloudflareListUrl: \"%s\"\n", cloudflareListURL()))

				// Error Mode (whitelist valid values)
				errorMode := mw.config.ErrorMode
				switch errorMode {
				case "403", "404", "503", "silent":
					// valid
				default:
					errorMode = "403"
				}
				sb.WriteString(fmt.Sprintf("          errorMode: \"%s\"\n", errorMode))

				// Maintenance Mode
				if mw.config.Maintenance != nil && mw.config.Maintenance.Enabled {
					sb.WriteString("          maintenance:\n")
					sb.WriteString("            enabled: true\n")
					if mw.config.Maintenance.Message != "" {
						sb.WriteString(fmt.Sprintf("            message: \"%s\"\n", escapeYAMLString(mw.config.Maintenance.Message)))
					}
				}

				// Time Access
				if mw.config.TimeAccess != nil && (len(mw.config.TimeAccess.Days) > 0 || mw.config.TimeAccess.AllowRange != "" || mw.config.TimeAccess.DenyRange != "") {
					sb.WriteString("          timeAccess:\n")
					sb.WriteString("            enabled: true\n")
					if mw.config.TimeAccess.Timezone != "" {
						sb.WriteString(fmt.Sprintf("            timezone: \"%s\"\n", escapeYAMLString(mw.config.TimeAccess.Timezone)))
					}
					if len(mw.config.TimeAccess.Days) > 0 {
						sb.WriteString("            days:\n")
						for _, day := range mw.config.TimeAccess.Days {
							sb.WriteString(fmt.Sprintf("              - \"%s\"\n", escapeYAMLString(day)))
						}
					}
					if mw.config.TimeAccess.AllowRange != "" {
						sb.WriteString(fmt.Sprintf("            allowRange: \"%s\"\n", escapeYAMLString(mw.config.TimeAccess.AllowRange)))
					}
					if mw.config.TimeAccess.DenyRange != "" {
						sb.WriteString(fmt.Sprintf("            denyRange: \"%s\"\n", escapeYAMLString(mw.config.TimeAccess.DenyRange)))
					}
				}

				// Headers
				if len(mw.config.Headers) > 0 {
					sb.WriteString("          headers:\n")
					for _, h := range mw.config.Headers {
						sb.WriteString(fmt.Sprintf("            - name: \"%s\"\n", escapeYAMLString(h.Name)))
						if len(h.Values) > 0 {
							sb.WriteString("              values:\n")
							for _, v := range h.Values {
								sb.WriteString(fmt.Sprintf("                - \"%s\"\n", escapeYAMLString(v)))
							}
						}
						if h.MatchType != "" {
							matchType := h.MatchType
							switch matchType {
							case "one", "all", "none":
								// valid
							default:
								matchType = "one"
							}
							sb.WriteString(fmt.Sprintf("              matchType: \"%s\"\n", matchType))
						}
						if h.Regex != "" {
							sb.WriteString(fmt.Sprintf("              regex: \"%s\"\n", escapeYAMLString(h.Regex)))
						}
						if h.Required {
							sb.WriteString("              required: true\n")
						}
						if h.Contains {
							sb.WriteString("              contains: true\n")
						}
					}
				}

				// User Agents
				if mw.config.UserAgents != nil && (len(mw.config.UserAgents.Block) > 0 || len(mw.config.UserAgents.Allow) > 0) {
					sb.WriteString("          userAgents:\n")
					sb.WriteString("            enabled: true\n")
					if len(mw.config.UserAgents.Block) > 0 {
						sb.WriteString("            block:\n")
						for _, ua := range mw.config.UserAgents.Block {
							sb.WriteString(fmt.Sprintf("              - \"%s\"\n", escapeYAMLString(ua)))
						}
					}
					if len(mw.config.UserAgents.Allow) > 0 {
						sb.WriteString("            allow:\n")
						for _, ua := range mw.config.UserAgents.Allow {
							sb.WriteString(fmt.Sprintf("              - \"%s\"\n", escapeYAMLString(ua)))
						}
					}
				}

				sb.WriteString("\n")
			}
		}
	}

	// Write to domains.yml
	configPath := configDir + "/domains.yml"
	if err := os.WriteFile(configPath, []byte(sb.String()), 0644); err != nil {
		return fmt.Errorf("failed to write config: %v", err)
	}

	log.Printf("Generated Traefik domain routes config with %d routes", len(routes))
	return nil
}

// CertificateInfo holds certificate data parsed from acme.json
type CertificateInfo struct {
	Domain    string    `json:"domain"`
	NotBefore time.Time `json:"notBefore,omitempty"`
	NotAfter  time.Time `json:"notAfter,omitempty"`
	Issuer    string    `json:"issuer,omitempty"`
	Status    string    `json:"status"` // "valid", "warning", "critical", "expired", "pending", "error"
	DaysLeft  int       `json:"daysLeft,omitempty"`
	Error     string    `json:"error,omitempty"`    // error message if status is "error"
	Resolver  string    `json:"resolver,omitempty"` // the certResolver that issued it (acme.json key)
}

// acmeStorage represents the structure of acme.json.
// Keyed by resolver name ("letsencrypt", "letsencrypt-dnschallenge", …) so we
// surface certificates from every resolver Traefik uses, not just the default one.
type acmeCertRecord struct {
	Domain struct {
		Main string   `json:"main"`
		SANs []string `json:"sans"`
	} `json:"domain"`
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
}

type acmeResolver struct {
	Account struct {
		Email string `json:"Email"`
	} `json:"Account"`
	Certificates []acmeCertRecord `json:"Certificates"`
}

type acmeStorage map[string]acmeResolver

// GetCertificates parses acme.json and returns certificate info
func GetCertificates() ([]CertificateInfo, error) {
	acmePath := helper.GetEnvOptional("TRAEFIK_ACME", "/traefik/acme.json")

	data, err := os.ReadFile(acmePath)
	if err != nil {
		if os.IsNotExist(err) {
			return []CertificateInfo{}, nil // No certificates yet
		}
		return nil, fmt.Errorf("failed to read acme.json: %v", err)
	}

	if len(data) == 0 {
		return []CertificateInfo{}, nil
	}

	var storage acmeStorage
	if err := json.Unmarshal(data, &storage); err != nil {
		return nil, fmt.Errorf("failed to parse acme.json: %v", err)
	}

	certs := []CertificateInfo{}
	now := time.Now()

	for resolverName, resolver := range storage {
		for _, cert := range resolver.Certificates {
			// Decode certificate to get expiration
			certPEM, err := base64.StdEncoding.DecodeString(cert.Certificate)
			if err != nil {
				log.Printf("Warning: failed to decode certificate for %s: %v", cert.Domain.Main, err)
				continue
			}

			block, _ := pem.Decode(certPEM)
			if block == nil {
				log.Printf("Warning: failed to decode PEM block for %s", cert.Domain.Main)
				continue
			}

			x509Cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				log.Printf("Warning: failed to parse certificate for %s: %v", cert.Domain.Main, err)
				continue
			}

			daysLeft := int(x509Cert.NotAfter.Sub(now).Hours() / 24)
			status := "valid"
			if daysLeft <= 0 {
				status = "expired"
			} else if daysLeft <= 7 {
				status = "critical"
			} else if daysLeft <= 30 {
				status = "warning"
			}

			certs = append(certs, CertificateInfo{
				Domain:    cert.Domain.Main,
				NotBefore: x509Cert.NotBefore,
				NotAfter:  x509Cert.NotAfter,
				Issuer:    x509Cert.Issuer.CommonName,
				Status:    status,
				DaysLeft:  daysLeft,
				Resolver:  resolverName,
			})
		}
	}

	return certs, nil
}

// GetACMEError checks traefik.log for ACME errors for a specific domain
func GetACMEError(domain string) string {
	logPath := helper.GetEnv("TRAEFIK_MAIN_LOG")

	data, err := os.ReadFile(logPath)
	if err != nil {
		return ""
	}

	lines := strings.Split(string(data), "\n")
	// Start from end, look for recent errors
	startIdx := len(lines) - 500
	if startIdx < 0 {
		startIdx = 0
	}

	domainLower := strings.ToLower(domain)
	for i := len(lines) - 1; i >= startIdx; i-- {
		line := lines[i]
		lineLower := strings.ToLower(line)

		// Check if line contains domain and is an ACME/certificate error
		if strings.Contains(lineLower, domainLower) &&
			(strings.Contains(lineLower, "unable to obtain") ||
				(strings.Contains(lineLower, "acme") && strings.Contains(lineLower, "error"))) {

			// Try to extract meaningful error message
			// Format 1: msg="..." (key=value format)
			if idx := strings.Index(line, "msg="); idx != -1 {
				msg := line[idx+4:]
				if strings.HasPrefix(msg, "\"") {
					msg = msg[1:]
					if endIdx := strings.Index(msg, "\""); endIdx != -1 {
						msg = msg[:endIdx]
					}
				}
				if len(msg) > 200 {
					msg = msg[:200] + "..."
				}
				return msg
			}

			// Format 2: "msg":"..." (JSON format)
			if idx := strings.Index(line, "\"msg\":\""); idx != -1 {
				msg := line[idx+7:]
				if endIdx := strings.Index(msg, "\""); endIdx != -1 {
					msg = msg[:endIdx]
				}
				if len(msg) > 200 {
					msg = msg[:200] + "..."
				}
				return msg
			}

			// Format 3: error="..."
			if idx := strings.Index(line, "error=\""); idx != -1 {
				msg := line[idx+7:]
				if endIdx := strings.Index(msg, "\""); endIdx != -1 {
					msg = msg[:endIdx]
				}
				if len(msg) > 200 {
					msg = msg[:200] + "..."
				}
				return msg
			}

			// Fallback: check for rate limit
			if strings.Contains(lineLower, "ratelimited") || strings.Contains(lineLower, "rate limit") {
				return "Rate limited by Let's Encrypt"
			}

			return "Certificate generation failed"
		}
	}
	return ""
}

// fleetRouteFile is the dynamic config file for the /agent install route.
const fleetRouteFile = "fleet.yml"

var hostnameRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)

// GenerateFleetRoute writes the Traefik route that publishes the panel's self-extracting
// agent installer at https://<domain>/agent/<token> (443, panel's real cert → the install
// command needs no --cacert). It routes to the api and is deliberately EXEMPT from
// VPN-Only (new machines enroll from off-VPN). rate-limit-strict + security-headers are
// always applied; sentinel_fw_block only when the "Enforce Firewall on Proxied Traffic"
// toggle is on (fwBlockEnabled), mirroring domain routes. Invalid domain ⇒ error (the
// value is written unquoted into a Host() rule).
func GenerateFleetRoute(configDir, domain string, apiPort string, fwBlockEnabled bool) error {
	if !hostnameRe.MatchString(domain) {
		return fmt.Errorf("invalid panel domain %q", domain)
	}
	// NB: no sentinel_deny_agents here — the installer is fetched with curl, whose
	// user-agent is on the crawler/bot denylist; that middleware would 444 the install.
	mws := []string{"rate-limit-strict@file", "security-headers@file"}
	if fwBlockEnabled {
		mws = append(mws, MiddlewareSentinelFWBlockFile)
	}
	var sb strings.Builder
	sb.WriteString("# Fleet install route (/agent) - Auto-generated, do not edit manually\n")
	sb.WriteString("# Generated at: " + time.Now().Format(time.RFC3339) + "\n\n")
	sb.WriteString("http:\n  routers:\n")
	sb.WriteString("    fleet-install:\n")
	sb.WriteString(fmt.Sprintf("      rule: 'Host(`%s`) && PathPrefix(`/agent`)'\n", domain))
	sb.WriteString("      service: fleet-install-api\n")
	sb.WriteString("      priority: 60\n") // above the ui catch-all so /agent wins
	sb.WriteString("      entryPoints:\n        - websecure\n")
	sb.WriteString("      middlewares:\n")
	for _, mw := range mws {
		sb.WriteString(fmt.Sprintf("        - %s\n", mw))
	}
	sb.WriteString("      tls: {}\n\n")
	sb.WriteString("  services:\n    fleet-install-api:\n      loadBalancer:\n        servers:\n")
	sb.WriteString(fmt.Sprintf("          - url: \"http://host.docker.internal:%s\"\n", apiPort))

	if err := writeRouteFile(configDir, fleetRouteFile, sb.String()); err != nil {
		return err
	}
	log.Printf("traefik: wrote fleet install route (Host %s, fw_block=%v)", domain, fwBlockEnabled)
	return nil
}

// RemoveFleetRoute deletes the fleet install route file (listener turned off / no domain).
// A missing file is not an error.
func RemoveFleetRoute(configDir string) error { return removeRouteFile(configDir, fleetRouteFile) }

// proxyTriggerRouteFile is the dynamic config file for the proxy domain's public triggers.
const proxyTriggerRouteFile = "proxy-triggers.yml"

// GenerateProxyTriggerRoute writes the route that serves the proxy domain's public triggers
// (/api/restart and /api/hook) over HTTPS, with the domain's own Let's Encrypt certificate, on
// the normal and the direct entrance (callers reach the proxy domain directly, never through
// Cloudflare). The panel writes it only while a turned-on tunnel has a trigger; without it the
// proxy domain's drop routers (core.yml) silently drop every path. Invalid domain => error (the
// value is written into a Host() rule).
func GenerateProxyTriggerRoute(configDir, domain string) error {
	if !hostnameRe.MatchString(domain) {
		return fmt.Errorf("invalid proxy domain %q", domain)
	}
	var sb strings.Builder
	sb.WriteString("# Proxy domain triggers (rotation + webhooks) - Auto-generated, do not edit manually\n\n")
	sb.WriteString("http:\n  routers:\n")
	sb.WriteString("    proxy-rotate-secure:\n")
	sb.WriteString(fmt.Sprintf("      rule: \"Host(`%s`) && (PathPrefix(`/api/restart`) || PathPrefix(`/api/hook`))\"\n", domain))
	sb.WriteString("      service: unified-api@file\n")
	sb.WriteString("      priority: 100\n") // above the proxy domain's drop routers (50)
	sb.WriteString("      middlewares:\n        - security-headers@file\n")
	sb.WriteString("      entryPoints:\n        - websecure\n        - direct\n")
	sb.WriteString("      tls:\n        certResolver: letsencrypt\n        domains:\n")
	sb.WriteString(fmt.Sprintf("          - main: \"%s\"\n", domain))
	if err := writeRouteFile(configDir, proxyTriggerRouteFile, sb.String()); err != nil {
		return err
	}
	log.Printf("traefik: wrote proxy trigger route (Host %s)", domain)
	return nil
}

// RemoveProxyTriggerRoute deletes the proxy domain's trigger route, so every path on it is
// dropped. A missing file is not an error.
func RemoveProxyTriggerRoute(configDir string) error {
	return removeRouteFile(configDir, proxyTriggerRouteFile)
}

// writeRouteFile writes one of the panel's own dynamic config files whole.
func writeRouteFile(configDir, name, content string) error {
	if err := os.WriteFile(filepath.Join(configDir, name), []byte(content), 0644); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	return nil
}

// removeRouteFile deletes one of the panel's own dynamic config files; a missing file is fine.
func removeRouteFile(configDir, name string) error {
	if err := os.Remove(filepath.Join(configDir, name)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", name, err)
	}
	return nil
}

// GetPendingSSLDomains returns domains that have SSL enabled but no certificate yet
func GetPendingSSLDomains() ([]CertificateInfo, error) {
	// Get existing certificates
	existingCerts, err := GetCertificates()
	if err != nil {
		return nil, err
	}

	// Create map of domains that have certs
	certMap := make(map[string]bool)
	for _, c := range existingCerts {
		certMap[c.Domain] = true
	}

	// Read domains.yml to find domains with frontendSsl=true
	dynamicPath := helper.GetEnvOptional("TRAEFIK_DYNAMIC", "/traefik/dynamic")
	domainsFile := filepath.Join(dynamicPath, "domains.yml")

	data, err := os.ReadFile(domainsFile)
	if err != nil {
		return []CertificateInfo{}, nil // No domains file yet
	}

	// Parse YAML to find domains with SSL enabled
	var pending []CertificateInfo
	lines := strings.Split(string(data), "\n")
	var currentDomain string
	var hasCertResolver bool

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)

		// Look for router definitions like "domain-wiki-example-com-secure:"
		if strings.HasSuffix(trimmed, "-secure:") && strings.HasPrefix(trimmed, "domain-") {
			currentDomain = ""
			hasCertResolver = false
		}

		// Look for Host rule to extract domain
		if strings.Contains(trimmed, "Host(`") && currentDomain == "" {
			start := strings.Index(trimmed, "Host(`") + 6
			end := strings.Index(trimmed[start:], "`")
			if end > 0 {
				currentDomain = trimmed[start : start+end]
			}
		}

		// Check if this router uses certResolver
		if strings.Contains(trimmed, "certResolver:") {
			hasCertResolver = true
		}

		// At end of router block, check if it's pending
		if currentDomain != "" && hasCertResolver {
			if !certMap[currentDomain] {
				// No cert exists - check for error
				acmeError := GetACMEError(currentDomain)
				status := "pending"
				if acmeError != "" {
					status = "error"
				}
				pending = append(pending, CertificateInfo{
					Domain: currentDomain,
					Status: status,
					Error:  acmeError,
				})
				certMap[currentDomain] = true // Avoid duplicates
			}
			currentDomain = ""
			hasCertResolver = false
		}
	}

	return pending, nil
}

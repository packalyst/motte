// Package turbotunnels manages the optional turbotunnels forward-proxy
// container from the admin panel.
//
// The container image is built locally (build: ./turbotunnels) and cannot be
// pulled from a registry; the docker-socket-proxy also blocks image builds. So
// the panel never builds — it only creates/starts/stops/removes the container
// from the already-built image. Config (which tunnels to run, on which ports,
// with which credentials) lives encrypted in the database and is injected into
// the container as TUNNELS_JSON at create time, so changing tunnels is just a
// recreate — no rebuild.
package turbotunnels

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"api/internal/firewall"
	"api/internal/helper"
	"api/internal/traefik"
)

// ContainerName is the fixed name of the turbotunnels container.
const ContainerName = "turbotunnels"

// labelConfigHash records, on the running container, a hash of the config it
// was created from. Comparing it to the current saved config detects "you
// edited a tunnel but haven't restarted yet" drift.
const labelConfigHash = "turbotunnels.config_hash"

// mu serializes every change to the saved tunnels and the container, so concurrent clicks can't race.
var mu sync.Mutex

// Status is the lifecycle state reported to the UI.
type Status struct {
	Status      string       `json:"status"` // running, stopped, not_created, error
	ContainerUp bool         `json:"containerUp"`
	Exists      bool         `json:"exists"`
	Image       string       `json:"image"`
	LastCheck   time.Time    `json:"lastCheck"`
	Error       string       `json:"error,omitempty"`
	Tunnels     []TunnelInfo `json:"tunnels"` // configured proxies + example commands
	Drift       bool         `json:"drift"`   // the running proxy is out of date: saved tunnels or image changed
}

// imageName returns the locally-built image name. docker-compose tags built images as
// "<project>-<service>", so we derive it from COMPOSE_PROJECT_NAME (passed into the api
// container) to track whatever compose actually built — this is what keeps the name correct
// after a migrate/rename that changes the project. An explicit TURBOTUNNELS_IMAGE overrides
// everything; a hardcoded fallback covers a bare run with neither set.
func imageName() string {
	if v := helper.GetEnvOptional("TURBOTUNNELS_IMAGE", ""); v != "" {
		return v
	}
	if p := helper.GetEnvOptional("COMPOSE_PROJECT_NAME", ""); p != "" {
		return p + "-turbotunnels"
	}
	return "motte-turbotunnels"
}

// containerSpec versions how the container itself is created; bump it when that changes so a
// container made the old way shows as needing a restart. 2: no capabilities (CapDrop ALL).
const containerSpec = "2"

// configHash returns a stable short hash of the tunnel config as the container
// sees it (the injected TUNNELS_JSON) and of its spec, used for drift detection.
func configHash(tunnelsJSON string) string {
	sum := sha256.Sum256([]byte(containerSpec + "\n" + tunnelsJSON))
	return hex.EncodeToString(sum[:8])
}

// GetStatus inspects the container and reports its lifecycle state, always
// including the configured tunnels (from the encrypted store) so the UI can
// show endpoints + commands whether or not the container is running.
func GetStatus() Status {
	status := Status{Status: "not_created", Image: imageName(), LastCheck: time.Now(), Tunnels: []TunnelInfo{}}

	cfg, err := LoadConfig()
	if err != nil {
		status.Status = "error"
		status.Error = err.Error()
		return status
	}
	status.Tunnels = tunnelInfos(cfg)

	tj, err := cfg.tunnelsJSON()
	if err != nil {
		status.Status = "error"
		status.Error = "Failed to encode tunnels"
		return status
	}
	st, err := inspectContainer()
	if err != nil {
		status.Status = "error"
		status.Error = err.Error()
		return status
	}
	if !st.exists {
		return status // not created yet (or no tunnel is on) — a normal state, not an error
	}

	status.Exists = true
	status.ContainerUp = st.running
	switch {
	case st.restarting:
		status.Status = "error"
		status.Error = "The proxy keeps restarting: check its logs."
	case st.running:
		status.Status = "running"
	default:
		status.Status = "stopped"
	}
	// Out of date: the saved tunnels changed, or the image was rebuilt since the container was made.
	img, imgErr := currentImageID()
	status.Drift = st.hash != configHash(tj) || (imgErr == nil && st.imageID != img)
	return status
}

// containerState is what the panel reads back from the turbotunnels container.
type containerState struct {
	exists, running, restarting bool
	hash                        string // the config hash label it was created with
	imageID                     string // the image it runs
}

// inspectContainer reads the container's state; a missing container is not an error.
func inspectContainer() (containerState, error) {
	resp, err := helper.DockerRequest("GET", "/containers/"+ContainerName+"/json", nil)
	if err != nil {
		return containerState{}, fmt.Errorf("Docker API error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return containerState{}, nil
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return containerState{}, fmt.Errorf("Docker API status %d: %s", resp.StatusCode, string(body))
	}
	var info struct {
		Image string `json:"Image"`
		State struct {
			Running    bool `json:"Running"`
			Restarting bool `json:"Restarting"`
		} `json:"State"`
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return containerState{}, fmt.Errorf("failed to parse container info")
	}
	return containerState{
		exists:     true,
		running:    info.State.Running,
		restarting: info.State.Restarting,
		hash:       info.Config.Labels[labelConfigHash],
		imageID:    info.Image,
	}, nil
}

// currentImageID returns the ID of the locally-built image a new container would run.
func currentImageID() (string, error) {
	resp, err := helper.DockerRequest("GET", "/images/"+imageName()+"/json", nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("image lookup: status %d", resp.StatusCode)
	}
	var img struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&img); err != nil || img.ID == "" {
		return "", fmt.Errorf("image lookup: unreadable answer")
	}
	return img.ID, nil
}

// SetEnabled turns one tunnel on or off and applies it at once.
func SetEnabled(id string, on bool) error {
	return setEnabled(func(t Tunnel) bool { return t.ID == id }, on)
}

// SetAllEnabled turns every tunnel on or off and applies it at once.
func SetAllEnabled(on bool) error {
	return setEnabled(func(Tunnel) bool { return true }, on)
}

// setEnabled turns the tunnels match picks on or off, saves, and applies the result.
func setEnabled(match func(Tunnel) bool, on bool) error {
	mu.Lock()
	defer mu.Unlock()

	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	if len(cfg.Tunnels) == 0 {
		return fmt.Errorf("no tunnels configured — add a tunnel first")
	}
	found := false
	for i := range cfg.Tunnels {
		if match(cfg.Tunnels[i]) {
			cfg.Tunnels[i].Enabled = on
			found = true
		}
	}
	if !found {
		return fmt.Errorf("no such tunnel")
	}
	if err := SaveConfig(cfg); err != nil {
		return err
	}
	return apply(cfg, false)
}

// SaveEdited stores a config edited in the UI. Whether a tunnel is on is never taken from the
// edit: it keeps its saved state, and a new tunnel starts off. The proxy container is not
// recreated (the UI offers a restart, see Status.Drift), but the proxy domain's trigger route
// follows at once, so a trigger removed from a turned-on tunnel stops being routed.
func SaveEdited(cfg Config) error {
	mu.Lock()
	defer mu.Unlock()

	saved, err := LoadConfig()
	if err != nil {
		return err
	}
	on := make(map[string]bool, len(saved.Tunnels))
	for _, t := range saved.Tunnels {
		on[t.ID] = t.Enabled
	}
	for i := range cfg.Tunnels {
		cfg.Tunnels[i].Enabled = on[cfg.Tunnels[i].ID]
	}
	if err := SaveConfig(cfg); err != nil {
		return err
	}
	return applyTriggerRoute(cfg)
}

// QuickDeploy creates one direct tunnel with generated credentials on the first free port,
// turned on, when there is no tunnel yet, and applies the config.
func QuickDeploy() error {
	mu.Lock()
	defer mu.Unlock()

	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	if len(cfg.Tunnels) == 0 {
		user, pass := GenCredentials()
		cfg.Tunnels = []Tunnel{{
			ID:        newTunnelID(),
			Name:      "Quick proxy",
			Enabled:   true,
			Listeners: []Listener{{Protocol: "http", Port: firstFreePort(3128)}},
			User:      user,
			Pass:      pass,
		}}
		if err := SaveConfig(cfg); err != nil {
			return err
		}
	}
	return apply(cfg, false)
}

// Restart recreates the container from the saved config (picking up edited tunnels and a
// rebuilt image), or removes it when no tunnel is on.
func Restart() error {
	mu.Lock()
	defer mu.Unlock()

	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	return apply(cfg, true)
}

// Reconcile brings the container and the trigger route in line with the saved config, without
// recreating a container that already matches. Run once when the api starts.
func Reconcile() {
	mu.Lock()
	defer mu.Unlock()

	cfg, err := LoadConfig()
	if err == nil {
		err = apply(cfg, false)
	}
	if err != nil {
		log.Printf("turbotunnels: reconcile: %v", err)
	}
}

// apply makes the running state match cfg (the caller holds mu): the container runs exactly
// the turned-on tunnels' listeners, or does not exist when none has any; the proxy domain's
// trigger route exists only while a turned-on tunnel has a trigger. force recreates a running
// container even when it already matches. The firewall is resynced whatever happens, so a
// failure never leaves a removed container's ports listed.
func apply(cfg Config, force bool) error {
	defer reconcileFirewall()
	routeErr := applyTriggerRoute(cfg)
	return errors.Join(applyContainer(cfg, force), routeErr)
}

// applyContainer is apply's container half.
func applyContainer(cfg Config, force bool) error {
	if len(cfg.listenPorts()) == 0 {
		return removeIfExists()
	}
	if !force {
		tj, err := cfg.tunnelsJSON()
		if err != nil {
			return fmt.Errorf("failed to encode tunnels: %w", err)
		}
		if st, err := inspectContainer(); err == nil && st.running && !st.restarting && st.hash == configHash(tj) {
			return nil // already runs exactly this config
		}
	}
	if err := removeIfExists(); err != nil {
		return err
	}
	if err := createContainer(cfg); err != nil {
		return err
	}
	if err := startContainer(); err != nil {
		// Never leave a created-but-not-started container behind.
		if rmErr := removeIfExists(); rmErr != nil {
			log.Printf("turbotunnels: removing the container that failed to start: %v", rmErr)
		}
		return err
	}
	return nil
}

// applyTriggerRoute writes the proxy domain's trigger route while a turned-on tunnel has a
// trigger (and HTTPS with a proxy domain is set up), and removes it otherwise, so the proxy
// domain then drops every path.
func applyTriggerRoute(cfg Config) error {
	dir := helper.TraefikConfigDir()
	domain := strings.TrimSpace(helper.GetEnvOptional("PROXY_DOMAIN", ""))
	if domain == "" || !helper.SSLEnabled() || !cfg.servesTriggers() {
		return traefik.RemoveProxyTriggerRoute(dir)
	}
	return traefik.GenerateProxyTriggerRoute(dir, domain)
}

// removeIfExists force-removes the container; a missing one is fine. turbotunnels is
// stateless, so this is always safe. A removal Docker refuses is an error: the caller
// must not report the proxy as gone while it still runs.
func removeIfExists() error {
	resp, err := helper.DockerRequest("DELETE", "/containers/"+ContainerName+"?force=true", nil)
	if err != nil {
		return fmt.Errorf("failed to remove the proxy container: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("failed to remove the proxy container (status %d): %s", resp.StatusCode, string(body))
	}
	return nil
}

// startContainer starts the created container.
func startContainer() error {
	resp, err := helper.DockerRequest("POST", "/containers/"+ContainerName+"/start", nil)
	if err != nil {
		return fmt.Errorf("failed to start container: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("failed to start container (status %d): %s", resp.StatusCode, string(body))
	}
	return nil
}

// createContainer creates the turbotunnels container from the locally-built
// image, publishing each turned-on tunnel's listen port on 0.0.0.0 and injecting
// those tunnels as TUNNELS_JSON.
func createContainer(cfg Config) error {
	tunnelsJSON, err := cfg.tunnelsJSON()
	if err != nil {
		return fmt.Errorf("failed to encode tunnels: %w", err)
	}

	exposed := map[string]interface{}{}
	bindings := map[string]interface{}{}
	for _, port := range cfg.listenPorts() {
		key := portString(port)
		exposed[key] = struct{}{}
		// Bind on all interfaces (0.0.0.0). Every tunnel is auth-protected, only
		// turned-on tunnels are published, and brute-force is handled by the
		// turbotunnels jail.
		bindings[key] = []map[string]string{{"HostPort": fmt.Sprintf("%d", port)}}
	}

	config := map[string]interface{}{
		"Image":    imageName(),
		"Hostname": ContainerName,
		"Labels":   map[string]string{labelConfigHash: configHash(tunnelsJSON)},
		"Env": []string{
			"TUNNELS_JSON=" + tunnelsJSON,
		},
		"ExposedPorts": exposed,
		"HostConfig": map[string]interface{}{
			"RestartPolicy": map[string]interface{}{"Name": "unless-stopped"},
			"PortBindings":  bindings,
			"LogConfig":     helper.DockerLogConfig(),
			// The proxy runs unprivileged on high ports and needs no capability; without NET_RAW it
			// also can't forge Traefik's address on vpn-network, which domain routes to LAN devices
			// are let in from.
			"CapDrop": []string{"ALL"},
		},
		"NetworkingConfig": map[string]interface{}{
			"EndpointsConfig": map[string]interface{}{
				helper.DockerNetwork: map[string]interface{}{
					"IPAMConfig": map[string]interface{}{
						"IPv4Address": helper.GetEnvOptional("TURBOTUNNELS_CONTAINER_IP", "172.18.0.5"),
					},
				},
			},
		},
	}

	body, err := json.Marshal(config)
	if err != nil {
		return fmt.Errorf("failed to marshal container config: %v", err)
	}

	createResp, err := helper.DockerRequest("POST", "/containers/create?name="+ContainerName, body)
	if err != nil {
		return fmt.Errorf("failed to create container: %v", err)
	}
	defer createResp.Body.Close()

	if createResp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("image %q not found — build it once with: docker compose --profile turbotunnels build", imageName())
	}
	if createResp.StatusCode != http.StatusCreated {
		respBody, _ := io.ReadAll(createResp.Body)
		return fmt.Errorf("failed to create container (status %d): %s", createResp.StatusCode, string(respBody))
	}
	return nil
}

// reconcileFirewall resyncs Docker-published ports into the firewall and
// schedules a reapply, so tunnel ports are allowed on start and removed on
// stop. Safe to call before the firewall service is ready (no-op then).
func reconcileFirewall() {
	if fw := firewall.GetService(); fw != nil {
		fw.SyncAndReapply()
	}
}

// demuxDockerLog strips the 8-byte multiplexing headers Docker prepends to each
// frame of a non-TTY log stream ([stream(1),0,0,0,size(4)] + payload) and
// returns the concatenated payloads.
func demuxDockerLog(b []byte) []byte {
	var out bytes.Buffer
	for len(b) >= 8 {
		size := int(binary.BigEndian.Uint32(b[4:8]))
		b = b[8:]
		if size <= 0 || size > len(b) {
			out.Write(b) // malformed/plain stream — emit the remainder as-is
			break
		}
		out.Write(b[:size])
		b = b[size:]
	}
	return out.Bytes()
}

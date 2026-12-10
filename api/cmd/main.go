package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"api/internal/adguard"
	"api/internal/alerts"
	"api/internal/auth"
	"api/internal/auth/pwa"
	"api/internal/backup"
	"api/internal/certs"
	"api/internal/clients"
	"api/internal/config"
	"api/internal/database"
	"api/internal/dhcp"
	"api/internal/docker"
	"api/internal/domains"
	"api/internal/events"
	"api/internal/firewall"
	"api/internal/fleet"
	"api/internal/geolocation"
	"api/internal/headscale"
	"api/internal/helper"
	"api/internal/logs"
	"api/internal/logs/sources"
	"api/internal/nftables"
	"api/internal/retention"
	"api/internal/router"
	"api/internal/routines"
	"api/internal/routinesapi"
	"api/internal/server"
	"api/internal/serverstats"
	"api/internal/settings"
	"api/internal/setup"
	"api/internal/stats"
	"api/internal/traefik"
	"api/internal/turbotunnels"
	"api/internal/vpn"
	"api/internal/wireguard"
	"api/internal/ws"
)

// version identifies this panel build (short commit sha); override at link time with
// -ldflags "-X main.version=x.y.z". Stamped into backup files for compatibility.
var version = "dev"

// branch is the git branch this panel was built from, injected via -X main.branch. Used by
// the panel update-check to compare against the correct branch tip on the source repo.
var branch = ""

func main() {
	// One-shot re-key subcommands (`api --rekey` / `--rekey-check`) run with the
	// main api stopped and exit without starting the servers.
	if maybeRunRekey() {
		return
	}

	// Initialize stats (records start time for uptime)
	stats.Init()

	// Load endpoint configuration
	configPath := helper.GetEnv("CONFIG_PATH")
	cfg, err := config.Load(configPath)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}
	log.Printf("Loaded configuration v%s with %d services", cfg.Version, len(cfg.Services))

	// Surface the build version + branch to the API (/api/schema + update-check).
	router.PanelVersion = version
	router.PanelBranch = branch

	// Create router
	r := router.New(cfg)

	// Data directory for persistent storage
	dataDir := helper.GetEnv("DATA_DIR")

	// Initialize shared database
	if _, err := database.Init(dataDir); err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}

	// Trusted networks (VPN ranges + the admin's extras) before the firewall jails start reading them.
	settings.LoadTrustedNetworks()

	// Initialize encryption (must be before services that use encryption)
	helper.InitEncryption()
	if helper.WeakEncryptionKey {
		// DB is up (initialized above), so surface the weak-secret warning to the Activity
		// feed too — not just the startup log — so an operator actually sees it.
		events.Log("security", "weak_encryption_secret", events.SeverityWarning,
			"ENCRYPTION_SECRET is not a 32-byte hex key; secrets at rest use a weaker derived key. Rotate to `openssl rand -hex 32` (note: rotating invalidates existing encrypted secrets).")
	}

	// Start the background-routine supervisor before anything registers a routine,
	// so those jobs are visible/controllable on the Routines page. Push state
	// changes to the UI over WebSocket (no polling). The supervisor runs under a
	// cancellable context so shutdown can stop the loops before the DB is closed.
	routinesCtx, routinesCancel := context.WithCancel(context.Background())
	routines.SetBroadcaster(func(list []routines.Info) {
		ws.Broadcast("routines", map[string]interface{}{"routines": list})
	})
	routines.Init(routinesCtx)

	// Keep the Cloudflare edge-range list current so CF-Connecting-IP is trusted
	// only for requests that genuinely transit Cloudflare (falls back to the
	// bundled list if the refresh fails). Registers as a supervised routine.
	helper.StartCloudflareIPUpdater()

	// Initialize and register services
	// Auth must be first (other services depend on it)
	if config.IsServiceEnabled("auth") {
		authSvc, err := auth.New()
		if err != nil {
			log.Printf("Warning: Failed to initialize auth service: %v", err)
		} else {
			auth.SetService(authSvc) // Store instance for other packages
			authSvc.Start()          // Start background cleanup
			r.RegisterService("auth", authSvc.Handlers())

			// Register auth resolver for middleware: validates the session and surfaces the
			// principal (identity + role + scope) for role enforcement and handlers.
			router.SetAuthResolver(func(token string) (*router.Principal, bool) {
				u, err := authSvc.ValidateSession(token)
				if err != nil || u == nil {
					return nil, false
				}
				return &router.Principal{
					UserID:      u.ID,
					Username:    u.Username,
					Role:        u.Role,
					ScopeKind:   u.ScopeKind,
					ScopeValues: u.ScopeValues,
					Locked:      authSvc.IsSessionLocked(token),
				}, true
			})

			// Register step-up re-auth so packages that can't import auth (wireguard, headscale)
			// can gate destructive actions via router.StepUp.
			router.SetStepUpFunc(authSvc.StepUpRequest)

			log.Println("Auth service registered")
		}
	}

	// Initialize PWA service (depends on auth)
	if config.IsServiceEnabled("pwa") {
		if auth.GetService() != nil {
			if pwaSvc, err := pwa.Init(); err != nil {
				log.Printf("Warning: Failed to initialize PWA service: %v", err)
			} else {
				r.RegisterService("pwa", pwaSvc.Handlers())
				log.Println("PWA service registered")
			}
		}
	}

	// Setup service (depends on auth for encryption)
	if config.IsServiceEnabled("setup") {
		setupSvc := setup.New()
		r.RegisterService("setup", setupSvc.Handlers())
		log.Println("Setup service registered")
	}

	// Events service: cross-subsystem activity feed (always on — cheap, no deps)
	r.RegisterService("events", events.New().Handlers())
	r.RegisterService("routines", routinesapi.New().Handlers())
	log.Println("Events service registered")

	// Settings service (depends on auth for encryption)
	if config.IsServiceEnabled("settings") {
		settingsSvc := settings.New()
		r.RegisterService("settings", settingsSvc.Handlers())
		log.Println("Settings service registered")

		// Set up Headscale config provider for helper package
		helper.SetHeadscaleConfigProvider(func() (*helper.HeadscaleConfig, error) {
			url, err := settings.GetSetting("headscale_api_url")
			if err != nil {
				return nil, err
			}
			apiKey, err := settings.GetSettingEncrypted("headscale_api_key")
			if err != nil {
				return nil, err
			}
			return &helper.HeadscaleConfig{
				URL:    helper.NormalizeHeadscaleURL(url),
				APIKey: apiKey,
			}, nil
		})
	}

	// Geolocation service (must be before firewall, as firewall depends on it)
	if config.IsServiceEnabled("geolocation") {
		geoSvc, err := geolocation.New(dataDir + "/geolocation")
		if err != nil {
			log.Printf("Warning: Failed to initialize geolocation service: %v", err)
		} else {
			geolocation.SetService(geoSvc)
			r.RegisterService("geolocation", geoSvc.Handlers())

			// Wire up settings callbacks for geolocation
			settings.GetGeoSettings = func() interface{} { return geoSvc.GetSettings() }
			settings.GetGeoStatus = func() interface{} { return geoSvc.GetStatus() }

			log.Println("Geolocation service registered")
		}
	}

	// Initialize nftables service (used by firewall and VPN ACL)
	nftSvc, err := nftables.New()
	if err != nil {
		log.Printf("Warning: Failed to initialize nftables service: %v", err)
	} else {
		// Set WebSocket broadcast function
		nftSvc.SetBroadcastFunc(ws.Broadcast)

		// Register VPN ACL table
		db, _ := database.GetDB()
		nftSvc.RegisterTable(nftables.NewVPNACLTable(db))
		// Register Cloudflare-only table (restricts 80/443 to Cloudflare edge ranges
		// when the web_cloudflare_only setting is on — see nftables/cf_only.go).
		nftSvc.RegisterTable(nftables.NewCloudflareOnlyTable(db))

		// Let the settings service trigger a firewall re-apply when the Cloudflare-only
		// toggle changes (function pointer avoids a settings→nftables import cycle).
		settings.RequestFirewallApply = func() { nftSvc.RequestApply() }
		// Re-apply when the Cloudflare edge-range list refreshes, so the cf_only set
		// tracks Cloudflare's ranges automatically.
		helper.SetCloudflareUpdateHook(func() { nftSvc.RequestApply() })

		log.Println("nftables service initialized")
	}

	var fwSvc *firewall.Service
	if config.IsServiceEnabled("firewall") {
		svc, err := firewall.New(dataDir, nftSvc)
		if err != nil {
			log.Printf("Warning: Failed to initialize firewall service: %v", err)
		} else {
			fwSvc = svc
			r.RegisterService("firewall", fwSvc.Handlers())
			log.Println("Firewall service registered")
		}
	}
	// If the firewall is enabled but its layer (nftables or the firewall service) didn't come
	// up, the gate is NOT being managed. Flag it so the UI shows a visible warning rather than
	// leaving the operator to spot it in the boot log. (Not fatal: crashing here would lock the
	// operator out, which is the very failure mode we're guarding against elsewhere.)
	if config.IsServiceEnabled("firewall") && (nftSvc == nil || fwSvc == nil) {
		log.Printf("WARNING: firewall enabled but NOT active (nftables/firewall init failed) — rules are not being managed")
		helper.SetFirewallActive(false)
	}

	if config.IsServiceEnabled("wireguard") {
		wgSvc, err := wireguard.New(dataDir + "/wireguard")
		if err != nil {
			log.Printf("Warning: Failed to initialize wireguard service: %v", err)
		} else {
			wireguard.SetService(wgSvc) // Store instance for other packages
			r.RegisterService("wireguard", wgSvc.Handlers())
			log.Println("WireGuard service registered")
		}
	}

	// DHCP (managed private networks): gateways isolated LAN segments, runs DHCP-only dnsmasq,
	// and gates VPN reachability through the nft forward chain. Needs the nftables service for
	// the reachability table (nil → reachability not enforced, logged at apply).
	var dhcpSvc *dhcp.Service
	if config.IsServiceEnabled("dhcp") {
		if dhcpDB, err := database.GetDB(); err != nil {
			log.Printf("Warning: Failed to initialize dhcp service: %v", err)
		} else {
			// LAN grants of Headscale nodes live in the Headscale policy too; keep it in step.
			var headscalePolicy func()
			if config.IsServiceEnabled("vpn") {
				headscalePolicy = func() {
					if err := vpn.GenerateAndApplyHeadscaleACL(); err != nil {
						log.Printf("dhcp: Headscale policy: %v", err)
					}
				}
			}
			dhcpSvc = dhcp.New(dhcpDB, nftSvc, headscalePolicy)
			r.RegisterService("dhcp", dhcpSvc.Handlers())
			// Re-apply live state (interface, dnsmasq, FORWARD punch-through, reachability) on boot:
			// a plain restart otherwise leaves Docker's flushed FORWARD chain dropping segment traffic.
			go dhcpSvc.ReconcileAll()
			dhcpSvc.RegisterPresence() // which LAN devices are really online, once a minute
			log.Println("DHCP service registered")
		}
	}

	var traefikSvc *traefik.Service
	if config.IsServiceEnabled("traefik") {
		traefikSvc = traefik.New()
		r.RegisterService("traefik", traefikSvc.Handlers())

		// Wire up settings callbacks for traefik
		settings.GetTraefikConfig = func() interface{} { return traefikSvc.GetConfig() }
		settings.GetTraefikVPNOnly = traefikSvc.GetVPNOnlyMode

		// Wire up VPN-only mode persistence (settings imports traefik transitively,
		// so traefik can't import settings — dependency inversion via function vars).
		traefik.PersistVPNOnlyMode = func(mode string) error {
			return settings.SetSetting("vpn_only_mode", mode)
		}
		traefik.LoadVPNOnlyMode = func() (string, error) {
			return settings.GetSetting("vpn_only_mode")
		}

		traefik.PersistTrustedNetworks = settings.SetTrustedNetworks

		// L7 firewall-block toggle persistence (same dependency-inversion pattern).
		traefik.PersistFWBlock = settings.SetTraefikFWBlock
		traefik.LoadFWBlock = func() (bool, error) { return settings.GetTraefikFWBlock(), nil }

		// Re-apply the persisted VPN-only mode. Needed after manage.sh regenerates
		// core.yml from template (which wipes any middleware the user previously
		// attached via the UI toggle).
		traefikSvc.RestoreVPNOnlyMode()
		traefikSvc.RestoreTrustedNetworks()

		log.Println("Traefik service registered")
	}

	if config.IsServiceEnabled("headscale") {
		headscaleSvc := headscale.New()
		r.RegisterService("headscale", headscaleSvc.Handlers())
		log.Println("Headscale service registered")
	}

	if config.IsServiceEnabled("adguard") {
		adguardSvc := adguard.New()
		r.RegisterService("adguard", adguardSvc.Handlers())

		// Wire up credentials provider to get from settings
		adguard.CredentialsProvider = func() (string, string) {
			u, _ := settings.GetSetting("adguard_username")
			p, _ := settings.GetSettingEncrypted("adguard_password")
			return u, p
		}

		// First-boot bootstrap: manage.sh writes plaintext password to this
		// file so we can encrypt it into the settings DB, then delete it.
		bootstrapAdGuardPasswordFromFile("/adguard/.password.bootstrap")

		log.Println("AdGuard service registered")
	}

	var dockerSvc *docker.Service
	if config.IsServiceEnabled("docker") {
		dockerSvc = docker.New()
		r.RegisterService("docker", dockerSvc.Handlers())
		log.Println("Docker service registered")
	}

	var vpnSvc *vpn.Service
	if config.IsServiceEnabled("vpn") {
		vpnSvc = vpn.New()
		r.RegisterService("vpn", vpnSvc.Handlers())

		// Wire up settings callback for VPN router status
		settings.GetVPNRouterStatus = func() interface{} {
			status := vpn.GetRouterStatus()
			return &status
		}

		// Start traffic sync goroutine
		vpn.StartTrafficSync()

		log.Println("VPN ACL service registered")
	}

	if config.IsServiceEnabled("domains") {
		domainsSvc := domains.New()
		// Wire the L7 firewall-block toggle (hook avoids a domains -> settings import cycle).
		domains.FWBlockEnabled = settings.GetTraefikFWBlock
		// Routes to LAN devices open a firewall path for Traefik: rebuild it when routes change.
		if nftSvc != nil {
			domains.RoutesApplied = nftSvc.RequestApply
		}
		r.RegisterService("domains", domainsSvc.Handlers())

		// Now that domains can regenerate routes, let the traefik toggle drive it, and
		// reconcile the block middleware to the persisted setting (survives core.yml regen).
		if traefikSvc != nil {
			traefik.RegenerateDomains = domains.ApplyRoutes
			traefikSvc.RestoreFWBlock(settings.GetTraefikFWBlock())
		}
		log.Println("Domains service registered")
	}

	if config.IsServiceEnabled("turbotunnels") {
		ttSvc := turbotunnels.New()
		r.RegisterService("turbotunnels", ttSvc.Handlers())
		// Public rotation trigger at /api/restart/{key} (bypasses session auth).
		r.RegisterService("rotate", ttSvc.RotateHandlers())
		// Public webhook trigger at /api/hook/{keys...} (bypasses session auth).
		r.RegisterService("webhook", ttSvc.WebhookHandlers())
		// Mirror the proxy's log markers: auth failures → the firewall jail
		// file (ban brute-forcers), authenticated connections → the logs table
		// (shown on the Logs page).
		turbotunnels.StartLogStreamer()
		// Match the proxy container and the proxy domain's trigger route to the saved
		// tunnels (only turned-on ones are served); in the background, it talks to Docker.
		go turbotunnels.Reconcile()
		log.Println("Turbotunnels service registered")
	}

	if config.IsServiceEnabled("logs") {
		logsSvc, err := logs.New()
		if err != nil {
			log.Printf("Warning: Failed to initialize logs service: %v", err)
		} else {
			// Register watchers
			logsSvc.RegisterWatcher("traefik", sources.NewTraefikWatcher(logsSvc.GetDB(), logsSvc.GetConfig()))
			logsSvc.RegisterWatcher("adguard", sources.NewAdGuardWatcher(logsSvc.GetDB(), logsSvc.GetConfig()))
			logsSvc.RegisterWatcher("outbound", sources.NewOutboundWatcher(logsSvc.GetDB(), logsSvc.GetConfig()))
			logsSvc.RegisterWatcher("conntrack", sources.NewConntrackWatcher(logsSvc.GetDB(), logsSvc.GetConfig()))
			logsSvc.Start()
			r.RegisterService("logs", logsSvc.Handlers())
			log.Println("Logs service registered")
		}
	}

	// Central aggregate retention: one settings-driven window prunes every rollup
	// table (fleet_metrics, fw/l7 samples, log_rollups) — traffic_usage excluded. Runs
	// once at boot then daily; saving the setting also triggers an immediate sweep.
	if rDB, dberr := database.GetDB(); dberr == nil {
		settings.OnRetentionChange = func() { retention.Sweep(rDB.DB, settings.GetRetentionDays()) }
		go retention.Start(context.Background(), rDB.DB, settings.GetRetentionDays)
	}

	// Host-security ("Server" page): read-only host telemetry. Uses the same host
	// access the container already has (network_mode:host, pid:host, /var/log:ro).
	// Declared here so the server service's supply-chain hook can read fleet state lazily —
	// fleet is initialized further down, and the hook only runs at request time.
	var flSvc *fleet.Service
	if config.IsServiceEnabled("server") {
		if srvDB, dberr := database.GetDB(); dberr == nil {
			srvSvc := server.New(srvDB.DB)
			srvSvc.Certs = func() []server.CertInfo {
				certs, err := traefik.GetCertificates()
				if err != nil {
					return nil
				}
				out := make([]server.CertInfo, 0, len(certs))
				for _, c := range certs {
					out = append(out, server.CertInfo{Domain: c.Domain, DaysLeft: c.DaysLeft, Status: c.Status})
				}
				return out
			}
			srvSvc.GeoLookup = func(ip string) (string, string) {
				if g := geolocation.GetService(); g != nil {
					if res, lerr := g.LookupIP(ip); lerr == nil && res != nil {
						return res.ASName, res.CountryCode
					}
				}
				return "", ""
			}
			// Live supply-chain posture for the Host page (read at request time so it
			// reflects the running fleet + build state; no network calls).
			srvSvc.PanelInfo = func() *server.SupplyChain {
				sc := &server.SupplyChain{
					SigningEnabled: fleet.SigningEnabled(),
					Forge:          helper.GetEnvOptional("SOURCE_FORGE", ""),
					SourceRepo:     helper.GetEnvOptional("SOURCE_REPO", ""),
					PanelVersion:   version,
					PanelBranch:    branch,
				}
				if flSvc != nil {
					sc.FleetEnabled = true
					sc.FleetPort = flSvc.Port()
					sc.AgentLatest = flSvc.AgentVersionCached()
				}
				return sc
			}
			r.RegisterService("server", srvSvc.Handlers())
			log.Println("Server security service registered")
		}
	}

	// Fleet (Phase 2): panel-side CA + agent enrollment + machine registry + a
	// managed mTLS listener. On/off + port come from Settings (fleet_enabled /
	// fleet_port), NOT env. When enabled it auto-opens its port through the firewall
	// (reusing the allowed-ports mechanism) and auto-detects its own IPs for the cert.
	if config.IsServiceEnabled("fleet") {
		if flDB, dberr := database.GetDB(); dberr == nil {
			db := flDB.DB
			// Open/close the fleet port via the firewall's allowed-ports table, then
			// re-apply nftables — the same path essential ports use.
			openPort := func(port int) error {
				if fwSvc == nil {
					return nil
				}
				_, err := db.Exec(`INSERT OR IGNORE INTO firewall_entries
					(entry_type, value, action, direction, protocol, source, name, essential, enabled)
					VALUES ('port', ?, 'allow', 'inbound', 'tcp', 'system', 'motte-agent-fleet', 1, 1)`,
					strconv.Itoa(port))
				fwSvc.RequestApply()
				return err
			}
			closePort := func(port int) error {
				if fwSvc == nil {
					return nil
				}
				_, err := db.Exec(`DELETE FROM firewall_entries WHERE entry_type='port' AND name='motte-agent-fleet' AND value=?`,
					strconv.Itoa(port))
				fwSvc.RequestApply()
				return err
			}
			sslDomain := helper.GetEnvOptional("SSL_DOMAIN", "")
			// Source the panel's explicit blocklist for the "push blocks" command.
			var blockedIPs func() ([]string, error)
			if fwSvc != nil {
				blockedIPs = fwSvc.ExplicitBlockedCIDRs
			}
			var ferr error
			flSvc, ferr = fleet.New(db, sslDomain, openPort, closePort, blockedIPs, settings.GetTraefikFWBlock)
			if ferr != nil {
				log.Printf("Fleet init failed: %v", ferr)
				flSvc = nil
			} else {
				r.RegisterService("fleet", flSvc.Handlers())
				flSvc.SetBroadcast(ws.Broadcast)                 // push machine reports to the UI live over WS
				flSvc.SetBroadcastFiltered(ws.BroadcastFiltered) // ...scope-filtered so out-of-scope users don't see them
				// Let the FWBlock toggle re-render the /agent route too (like domain routes).
				if traefikSvc != nil {
					traefik.RegenerateFleetRoute = flSvc.ApplyInstallRoute
				}
				flSvc.ReloadFromSettings() // start the listener + install route if enabled
				log.Printf("Fleet service registered (CA %s)", flSvc.CA().Fingerprint())
			}
		}
	}

	// All clients: VPN clients, fleet machines and LAN devices as one merged, scope-filtered list,
	// with a "changed" signal on the clients WS channel while the page is open.
	if config.IsServiceEnabled("clients") {
		clSvc := clients.New(vpnSvc, flSvc, dhcpSvc)
		r.RegisterService("clients", clSvc.Handlers())
		clSvc.Watch()
		clSvc.SyncAdGuard()
		routines.RegisterDaemon("clients-watch", "Signal the All clients page when a client appears, disappears or changes state (idles when no page is watching)")
		routines.RegisterDaemon("clients-adguard-sync", "Every 5 minutes, remove the AdGuard entries and allow rules the panel made for clients that are gone or moved address")
	}

	// Backup & migrate: passphrase-encrypted export + faithful-replace import of the
	// panel config. Import writes rows, then this reconciler re-applies live state
	// (nftables, WireGuard peers, headscale ACL, fleet listener). Callbacks are
	// injected so this package never imports the subsystems (no cycle).
	backupSvc := backup.New(backup.Deps{
		DB:           database.Get,
		PanelVersion: version,
		WireGuardKey: func() string {
			if wg := wireguard.GetService(); wg != nil {
				return wg.ServerPrivateKey()
			}
			return ""
		},
		RestoreWireGuardKey: func(key string) error {
			if wg := wireguard.GetService(); wg != nil {
				return wg.ReplaceServerKey(key)
			}
			return nil // WireGuard is off here: nothing to apply the key to
		},
		Reconcile: func() []string {
			var done []string
			if fwSvc != nil {
				fwSvc.SyncAndReapply()
				done = append(done, "firewall")
			}
			if vpnSvc != nil {
				if added, removed, err := vpnSvc.SyncClients(); err != nil {
					log.Printf("backup import: vpn SyncClients failed: %v", err)
				} else {
					log.Printf("backup import: vpn synced (%d added, %d removed)", added, removed)
				}
				// ApplyRules regenerates + applies the Headscale ACL internally, so no
				// separate GenerateAndApplyHeadscaleACL call here. Only report "vpn"
				// reconciled when it actually succeeds.
				if err := vpnSvc.ApplyRules(); err != nil {
					log.Printf("backup import: vpn ApplyRules failed: %v", err)
				} else {
					done = append(done, "vpn")
				}
			}
			if flSvc != nil {
				flSvc.ReloadFromSettings()
				done = append(done, "fleet")
			}
			// The restored trusted networks: into memory for the jails, then into Traefik below.
			settings.LoadTrustedNetworks()
			// Domain routes and the L7 block setting come from the database: write them to Traefik.
			if traefikSvc != nil {
				traefikSvc.RestoreFWBlock(settings.GetTraefikFWBlock())
				traefikSvc.RestoreTrustedNetworks()
				done = append(done, "domains")
			}
			return done
		},
	})
	r.RegisterService("backup", backupSvc.Handlers())
	backupSvc.Start() // off-host scheduled-backup ticker
	log.Println("Backup & migrate service registered")

	// Resource-threshold alerts (CPU/memory/disk → webhook + push).
	if alertSvc, err := alerts.New(); err != nil {
		log.Printf("Alerts service unavailable: %v", err)
	} else {
		r.RegisterService("alerts", alertSvc.Handlers())
		alertSvc.Start()
		log.Println("Alerts service registered")
	}

	// Certificates: every certificate the panel depends on, and warnings before they expire.
	if cDB, err := database.GetDB(); err != nil {
		log.Printf("Certificates service unavailable: %v", err)
	} else if certSvc, err := certs.New(cDB.DB, flSvc); err != nil {
		log.Printf("Certificates service unavailable: %v", err)
	} else {
		r.RegisterService("certs", certSvc.Handlers())
		certSvc.Start()
		log.Println("Certificates service registered")
	}

	// Initialize WebSocket service
	wsSvc := ws.New()
	stats.SetWsClientsProvider(ws.ClientCount)
	log.Println("WebSocket service initialized")

	// Live host resource stats: one /proc collector, broadcast to all
	// subscribers, gated on the subscriber count so it idles when unwatched.
	go serverstats.New(ws.Broadcast, ws.ChannelSubscriberCount).Run()
	routines.RegisterDaemon("server-stats-collector", "Sample host /proc stats for the live dashboard (idles when no page is watching)")

	// Set up node status checker for real-time updates
	if vpnSvc != nil {
		ws.SetNodeStatusProvider(
			func() { vpnSvc.SyncClients() },
			vpn.GetNodeStatusList,
		)
	}

	// Set up overview stats provider for dashboard
	ws.SetOverviewStatsProvider(func() ws.OverviewStats {
		// Get system stats
		sysStats := stats.GetSystemStats()

		// Get traffic stats
		totalTx, totalRx, _ := vpn.GetTrafficTotals()
		rateTx, rateRx := vpn.GetTrafficRates()
		peerStats, _ := vpn.GetPeerTrafficStats()

		// Convert peer stats
		peers := make([]ws.PeerTrafficInfo, len(peerStats))
		for i, p := range peerStats {
			peers[i] = ws.PeerTrafficInfo{
				Name: p.Name,
				IP:   p.IP,
				Tx:   p.Tx,
				Rx:   p.Rx,
			}
		}

		// Get docker stats (if available, uses cache)
		var dockerInfo *docker.DockerInfo
		var diskUsage *docker.DiskUsage
		if dockerSvc != nil {
			dockerInfo, diskUsage = dockerSvc.GetOverviewStats()
		}

		// Assemble core-service health for the dashboard health row. Container-based
		// services report "up" when running; WireGuard runs on the host, so it's
		// checked via its interface. Profile-gated add-ons (turbotunnels) are only
		// listed when actually deployed, so a stopped optional add-on isn't
		// misreported as "down".
		upDown := func(ok bool) string {
			if ok {
				return "up"
			}
			return "down"
		}
		services := []ws.ServiceHealth{
			{Key: "wireguard", Name: "WireGuard", Status: upDown(vpn.WireGuardUp())},
		}
		if dockerSvc != nil {
			running := map[string]bool{}
			present := map[string]bool{}
			// Cached, non-blocking: this runs on the broadcast hot path.
			for _, c := range dockerSvc.GetContainersCached() {
				name := strings.TrimPrefix(c.Name, "/")
				present[name] = true
				running[name] = c.State == "running"
			}
			for _, svc := range []struct{ key, name, container string }{
				{"traefik", "Traefik", "traefik"},
				{"headscale", "Headscale", "headscale"},
				{"adguard", "AdGuard", "adguard"},
			} {
				services = append(services, ws.ServiceHealth{Key: svc.key, Name: svc.name, Status: upDown(running[svc.container])})
			}
			if present["turbotunnels"] {
				services = append(services, ws.ServiceHealth{Key: "turbotunnels", Name: "Tunnels", Status: upDown(running["turbotunnels"])})
			}
		}

		// Last-hour security summary for the Overview widgets (cached 30s inside).
		var security *ws.SecurityStats
		if fwSvc != nil {
			security = fwSvc.DashboardSecurity()
		}

		// Live WG sessions ("Online now") folded into the stats push so PeersCard
		// reads them from the store instead of polling /api/wg/sessions.
		var sessions []ws.SessionInfo
		if wg := wireguard.GetService(); wg != nil {
			for _, se := range wg.GetActiveSessions() {
				sessions = append(sessions, ws.SessionInfo{
					ID: se.ID, Name: se.Name, IP: se.IP, Endpoint: se.Endpoint,
					EndpointIP: se.EndpointIP, LastHandshake: se.LastHandshake, Rx: se.Rx, Tx: se.Tx,
				})
			}
		}

		return ws.OverviewStats{
			System: ws.SystemStats{
				Uptime:       sysStats.Uptime,
				MemAlloc:     sysStats.MemAlloc,
				MemSys:       sysStats.MemSys,
				NumGoroutine: sysStats.NumGoroutine,
				NumGC:        sysStats.NumGC,
				WsClients:    sysStats.WsClients,
			},
			Traffic: ws.TrafficStats{
				TotalTx: totalTx,
				TotalRx: totalRx,
				RateTx:  rateTx,
				RateRx:  rateRx,
				ByPeer:  peers,
			},
			Services:   services,
			DockerInfo: dockerInfo,
			DiskUsage:  diskUsage,
			Security:   security,
			Sessions:   sessions,
		}
	})

	// Set up docker provider for real-time container updates
	if dockerSvc != nil {
		// Cached, non-blocking: this runs on the broadcast hot path.
		ws.SetDockerProvider(func() []docker.Container {
			return dockerSvc.GetContainersCached()
		})

		// Live per-container stats (subscriber-gated in the broadcaster).
		ws.SetContainerStatsProvider(dockerSvc.GetAllContainerStats)

		// Set up docker log streamer
		ws.SetDockerLogStreamer(&dockerLogAdapter{svc: dockerSvc})
	}

	// Start status checker (checks both nodes and docker)
	wsCfg := config.GetWebSocketConfig()
	ws.StartStatusChecker(time.Duration(wsCfg.StatusCheckIntervalSec) * time.Second)

	// Build router
	handler := r.Build()

	// Add WebSocket endpoint (needs special handling, not REST)
	mux := http.NewServeMux()
	mux.Handle("/api/ws", http.HandlerFunc(wsSvc.HandleWebSocket))

	// Fleet browser console WebSocket (point 7). Mounted directly so the WS upgrade bypasses the
	// REST auth middleware; the handler authenticates the session itself and validates a one-time
	// step-up grant + per-host enable + scope before bridging to the machine's agent channel.
	if flSvc != nil {
		mux.Handle("/api/fleet/console/ws", http.HandlerFunc(flSvc.HandleBrowserConsole))
		// Console-events WS: pushes the global session list + serves snapshots/kills (no polling).
		mux.Handle("/api/fleet/console/events", http.HandlerFunc(flSvc.HandleConsoleEvents))
	}

	// Internal-only block-list feed for the Traefik sentinel plugin (fetched container-to-
	// container over the Docker network, never routed by Traefik). Registered on the mux
	// directly so it bypasses the auth middleware; the handler refuses proxied requests.
	if fwSvc != nil {
		mux.Handle("/internal/blocklist", http.HandlerFunc(fwSvc.HandleInternalBlocklist))
		// Sentinel posts its periodic L7 block count here (internal-only, refuses proxied).
		mux.Handle("/internal/l7block", http.HandlerFunc(fwSvc.HandleInternalL7Block))
		// Cloudflare's live edge ranges, so the sentinel plugin trusts the same list as the panel.
		mux.Handle("/internal/cloudflare", http.HandlerFunc(fwSvc.HandleInternalCloudflare))
		// Who may use port 80 while Cloudflare-only is on (the sentinel port-80 gate).
		mux.Handle("/internal/webgate", http.HandlerFunc(fwSvc.HandleInternalWebGate))
		// The gate's dropped addresses (Traefik only), for the 'webgate' jail.
		mux.Handle("/internal/webgate/drops", http.HandlerFunc(fwSvc.HandleInternalWebGateDrops))
	}

	// Self-extracting agent installer. Registered on the mux directly (bypasses auth —
	// a new machine has no session; the one-time token in the path is the credential).
	// Reached via Traefik/443 on the panel domain; the fleet route (fleet.yml) applies
	// rate-limit + blocklist middleware in front of it.
	if flSvc != nil {
		mux.HandleFunc("GET /agent/{token}", flSvc.HandleInstallScript)
	}

	mux.Handle("/", handler)

	// Create server with timeouts
	port := helper.GetEnv("API_PORT")
	server := &http.Server{
		Addr:         ":" + port,
		Handler:      mux,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Channel to signal shutdown completion
	done := make(chan bool, 1)

	// Handle shutdown signals
	go func() {
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
		sig := <-sigChan
		log.Printf("Received signal %v, initiating graceful shutdown...", sig)

		// Create shutdown context with timeout
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		// Stop accepting new connections and wait for existing ones
		if err := server.Shutdown(ctx); err != nil {
			log.Printf("Error during server shutdown: %v", err)
		}

		// Stop WebSocket status checker
		ws.StopStatusChecker()

		// Stop the background routines before closing the DB, so no tick fires an
		// Exec against a closed pool.
		routinesCancel()

		// Close database
		if err := database.Close(); err != nil {
			log.Printf("Error closing database: %v", err)
		}

		log.Println("Graceful shutdown completed")
		done <- true
	}()

	// Start server
	log.Printf("Unified API server starting on port %s", port)
	if err := server.ListenAndServe(); err != http.ErrServerClosed {
		log.Fatalf("Server error: %v", err)
	}

	// Wait for shutdown to complete
	<-done
}

// dockerLogAdapter adapts docker.Service to ws.DockerLogStreamer interface
type dockerLogAdapter struct {
	svc *docker.Service
}

func (a *dockerLogAdapter) StreamLogs(containerName string, onLog func(ws.DockerLogEntry), stop <-chan struct{}) error {
	return a.svc.StreamLogs(containerName, func(entry docker.LogEntry) {
		onLog(ws.DockerLogEntry{
			Timestamp: entry.Timestamp,
			Message:   entry.Message,
			Stream:    entry.Stream,
		})
	}, stop)
}

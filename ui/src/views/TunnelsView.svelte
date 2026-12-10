<script>
  import { onMount, onDestroy } from 'svelte'
  import { toast, apiGet, apiPost, apiPut, confirm, setConfirmLoading } from '../stores/app.js'
  import { subscribeToLogs, unsubscribeFromLogs, dockerLogsStore } from '../stores/websocket.js'
  import { withTz } from '../lib/utils/format.js'
  import Icon from '../components/Icon.svelte'
  import Badge from '../components/Badge.svelte'
  import Button from '../components/Button.svelte'
  import Modal from '../components/Modal.svelte'
  import Input from '../components/Input.svelte'
  import Select from '../components/Select.svelte'
  import Checkbox from '../components/Checkbox.svelte'
  import EmptyState from '../components/EmptyState.svelte'
  import ContentBlock from '../components/ContentBlock.svelte'
  import InfoCard from '../components/InfoCard.svelte'
  import DropdownButton from '../components/DropdownButton.svelte'
  import StatStrip from '../components/StatStrip.svelte'

  let { loading = $bindable(true) } = $props()

  // Live container status (running/stopped/…) + per-tunnel display info.
  let status = $state(null)
  // The editable config (source of truth for tunnels), loaded from /config.
  let config = $state({ tunnels: [] })
  let stats = $state(null)
  let vpnClients = $state([])          // for the upstream-node selector
  let testResults = $state({})         // tunnel id -> { testing, ok, exitIp, latencyMs, error }
  let busy = $state(false)
  let refreshTimer = null

  // Logs viewer modal (live stream, reusing the Docker logs WS channel).
  let showLogsModal = $state(false)
  let logsAutoScroll = $state(true)
  let logsElement = $state(null)

  // Modal form state.
  let showModal = $state(false)
  let modalMode = $state('create') // create | edit
  let editIndex = $state(-1)
  let form = $state(blankForm())

  const running = $derived(status?.status === 'running')
  const drift = $derived(status?.drift === true)
  const anyOn = $derived(config.tunnels.some((t) => t.enabled))
  const allOn = $derived(config.tunnels.length > 0 && config.tunnels.every((t) => t.enabled))
  // A tunnel is served when it is on and, if it has proxy ports, the proxy runs.
  const serving = (t) => t.enabled && (!(t.listeners || []).length || running)
  // Merge the running display info (host, example command) into each config
  // tunnel by id, so the card can show a copy-paste command when running.
  const infoById = $derived(
    Object.fromEntries((status?.tunnels || []).map((t) => [t.id, t]))
  )

  // Proxy header: how its state reads, and the 24h usage cells.
  const proxyState = $derived(
    running ? { label: 'Running', variant: 'success', tile: 'text-success' }
    : status?.status === 'error' ? { label: 'Error', variant: 'destructive', tile: 'text-destructive' }
    : status?.status === 'stopped' ? { label: 'Stopped', variant: 'warning', tile: 'text-warning' }
    : { label: 'Not running', variant: 'muted', tile: '' }
  )
  const usage = $derived([
    { icon: 'activity', tone: 'success', value: stats?.requests ?? 0, label: 'requests · 24h' },
    { icon: 'ban', tone: 'destructive', value: stats?.failed ?? 0, label: 'failed · 24h' },
    { icon: 'users', tone: 'info', value: stats?.clients ?? 0, label: 'unique clients' },
    { icon: 'world', tone: 'primary', value: stats?.topDest || '—', label: 'top destination', mono: true },
  ])

  // Search / filter by tunnel name.
  let searchQuery = $state('')
  const filteredTunnels = $derived(
    config.tunnels.filter((t) => (t.name || '').toLowerCase().includes(searchQuery.toLowerCase()))
  )

  // Collapsible cards: expanded state keyed by tunnel id (collapsed by default).
  let expanded = $state({})
  function toggleExpand(id) {
    expanded = { ...expanded, [id]: !expanded[id] }
  }

  function blankForm() {
    return {
      id: '',
      name: '',
      protocols: ['http'],                 // create can pick multiple → one listener each
      ports: { http: '3128', socks5: '1080' },
      user: '',
      pass: '',
      chained: true, // manual "Add tunnel" defaults to chained; Quick-deploy is direct
      upstream: { host: '', user: '', pass: '', ports: { http: '', socks5: '' } },
      rotateUrl: '',
      webhookEnabled: false,
      webhooks: [],
    }
  }

  // A fresh webhook for the editor. keys[] stays empty until saved (server mints
  // them); keyCount drives how many are generated.
  function blankWebhook() {
    return {
      id: '', name: '', method: 'POST', format: 'json', url: '',
      keyCount: 'random', keys: [],
      params: [{ name: '', required: true, pattern: '', maxLen: '' }],
      fixed: [],
      minIntervalSec: 0,
    }
  }

  // Toggle a protocol on the tunnel (one listener each). A tunnel can serve both.
  function toggleProto(p) {
    form.protocols = form.protocols.includes(p)
      ? form.protocols.filter((x) => x !== p)
      : [...form.protocols, p]
  }

  // ---- Webhook editor helpers (operate on form.webhooks) -----------------
  function addWebhook() { form.webhooks = [...form.webhooks, blankWebhook()] }
  function removeWebhook(i) { form.webhooks = form.webhooks.filter((_, k) => k !== i) }
  function addParam(wh) { wh.params = [...wh.params, { name: '', required: false, pattern: '', maxLen: '' }] }
  function removeParam(wh, j) { wh.params = wh.params.filter((_, k) => k !== j) }
  function addFixed(wh) { wh.fixed = [...wh.fixed, { key: '', value: '' }] }
  function removeFixed(wh, j) { wh.fixed = wh.fixed.filter((_, k) => k !== j) }
  // Clearing keys marks the set for regeneration on save (server re-mints keyCount keys).
  function markRegen(wh) { wh.keys = []; toast('Keys will be regenerated on save', 'info') }
  // A GET has no body by convention — targets read the query string and ignore a
  // body — so GET is locked to the "query" format.
  function syncMethodFormat(wh) { if (wh.method === 'GET') wh.format = 'query' }

  async function loadStatus() {
    try {
      status = await apiGet('/api/turbotunnels/status')
    } catch (e) {
      status = { status: 'error', error: e.message, tunnels: [] }
    }
  }

  async function loadConfig() {
    try {
      const cfg = await apiGet('/api/turbotunnels/config')
      config = { tunnels: cfg.tunnels || [] }
    } catch (e) {
      toast('Failed to load tunnel config: ' + e.message, 'error')
    }
  }

  async function loadStats() {
    try {
      stats = await apiGet('/api/turbotunnels/stats')
    } catch {
      // non-fatal — stats are best-effort
    }
  }

  // Combined status + stats in one request — used by the periodic poll so it
  // makes a single call instead of two.
  async function loadOverview() {
    try {
      const o = await apiGet('/api/turbotunnels/overview')
      if (o?.status) status = o.status
      if (o?.stats) stats = o.stats
    } catch (e) {
      status = { status: 'error', error: e.message, tunnels: [] }
    }
  }

  function formatLastSeen(ts) {
    if (!ts) return ''
    // SQLite CURRENT_TIMESTAMP is UTC "YYYY-MM-DD HH:MM:SS"; render in local time.
    const d = new Date(String(ts).replace(' ', 'T') + 'Z')
    return isNaN(d.getTime()) ? '' : d.toLocaleString(undefined, withTz())
  }

  async function loadClients() {
    try {
      vpnClients = await apiGet('/api/vpn/clients')
    } catch {
      vpnClients = []
    }
  }

  // Fill the upstream host when a VPN node is picked from the dropdown.
  function onUpstreamNode(e) {
    const ip = e.target.value
    if (ip) form.upstream.host = ip
  }

  // Probe a tunnel end-to-end (through the proxy) and stash the result by id.
  // Probe one listener (protocol+port) of a tunnel; result keyed by id:protocol.
  async function testTunnel(t, l) {
    const key = `${t.id}:${l.protocol}`
    testResults = { ...testResults, [key]: { testing: true } }
    try {
      const res = await apiPost('/api/turbotunnels/test', { protocol: l.protocol, port: l.port, user: t.user, pass: t.pass })
      testResults = { ...testResults, [key]: res }
      toast(res.ok ? `${t.name} (${l.protocol}) is up — exit ${res.exitIp}` : `${t.name} (${l.protocol}) failed: ${res.error}`, res.ok ? 'success' : 'error')
    } catch (e) {
      testResults = { ...testResults, [key]: { error: e.message } }
      toast('Test failed: ' + e.message, 'error')
    }
  }

  // Regenerate a tunnel's rotation key (clears it → backend assigns a new one).
  // No restart needed: the key is used by the panel's rotation endpoint, not the
  // proxy container.
  async function regenerateRotationKey(t) {
    const idx = config.tunnels.indexOf(t)
    if (idx < 0) return
    const next = { tunnels: config.tunnels.map((x, k) => (k === idx ? { ...x, rotateKey: '' } : x)) }
    busy = true
    try {
      status = await apiPut('/api/turbotunnels/config', next)
      await loadConfig()
      toast('Rotation key regenerated', 'success')
    } catch (e) {
      toast('Failed: ' + e.message, 'error')
    } finally {
      busy = false
    }
  }

  async function refresh() {
    await Promise.all([loadStatus(), loadConfig(), loadStats(), loadClients()])
    loading = false
  }

  // ---- Lifecycle actions -------------------------------------------------

  async function lifecycle(action, label) {
    busy = true
    try {
      status = await apiPost('/api/turbotunnels/' + action)
      toast(label, 'success')
    } catch (e) {
      toast('Failed: ' + e.message, 'error')
      await loadStatus()
    } finally {
      busy = false
    }
  }

  // Start all / Stop all turn every tunnel on or off; the reloaded config shows the switches.
  async function setAll(on) {
    await lifecycle(on ? 'start' : 'stop', on ? 'All tunnels on' : 'All tunnels off')
    await loadConfig()
  }
  // Restart recreates the proxy from the saved tunnels (or removes it when none is on).
  const restart = () => lifecycle('restart', 'Proxy restarted')

  // Turn one tunnel on or off. With proxy ports and a running proxy, that recreates it, which
  // drops active connections: say so first.
  async function setEnabled(t, on) {
    if ((t.listeners || []).length && running) {
      const ok = await confirm({
        title: on ? `Turn "${t.name}" on?` : `Turn "${t.name}" off?`,
        message: 'The proxy restarts to apply this and briefly drops active connections.',
        confirmText: on ? 'Turn on' : 'Turn off',
      })
      if (!ok) return
    }
    busy = true
    try {
      status = await apiPost('/api/turbotunnels/enabled', { id: t.id, enabled: on })
      await loadConfig()
      toast(on ? `${t.name} is on` : `${t.name} is off`, 'success')
    } catch (e) {
      toast('Failed: ' + e.message, 'error')
      await loadStatus()
    } finally {
      busy = false
    }
  }

  async function quickDeploy() {
    busy = true
    try {
      status = await apiPost('/api/turbotunnels/quick-deploy')
      await loadConfig()
      toast('Direct proxy deployed', 'success')
    } catch (e) {
      toast('Quick deploy failed: ' + e.message, 'error')
    } finally {
      busy = false
    }
  }

  // ---- Config editing ----------------------------------------------------

  async function generateCreds(target) {
    try {
      const c = await apiPost('/api/turbotunnels/credentials')
      target.user = c.user
      target.pass = c.pass
    } catch (e) {
      toast('Failed to generate credentials: ' + e.message, 'error')
    }
  }

  function openCreate() {
    modalMode = 'create'
    editIndex = -1
    form = blankForm()
    generateCreds(form) // start with strong auto-generated creds
    showModal = true
  }

  function openEdit(index) {
    const t = config.tunnels[index]
    modalMode = 'edit'
    editIndex = index
    const listeners = t.listeners || []
    const ports = { http: '3128', socks5: '1080' }
    const upPorts = { http: '', socks5: '' }
    for (const l of listeners) {
      ports[l.protocol] = String(l.port ?? '')
      if (l.upstreamPort) upPorts[l.protocol] = String(l.upstreamPort)
    }
    form = {
      id: t.id || '',
      name: t.name || '',
      protocols: listeners.map((l) => l.protocol), // empty = webhook-only
      ports,
      user: t.user || '',
      pass: t.pass || '',
      chained: !!(t.upstream && t.upstream.host),
      upstream: {
        host: t.upstream?.host || '',
        user: t.upstream?.user || '',
        pass: t.upstream?.pass || '',
        ports: upPorts,
      },
      rotateUrl: t.rotateUrl || '',
      webhookEnabled: (t.webhooks || []).length > 0,
      webhooks: (t.webhooks || []).map((wh) => ({
        id: wh.id || '',
        name: wh.name || '',
        method: wh.method || 'POST',
        format: wh.format || 'json',
        url: wh.url || '',
        keyCount: (wh.keys || []).length || 1,
        keys: wh.keys || [],
        params: (wh.params || []).map((p) => ({ name: p.name || '', required: !!p.required, pattern: p.pattern || '', maxLen: p.maxLen ? String(p.maxLen) : '' })),
        fixed: Object.entries(wh.fixed || {}).map(([key, value]) => ({ key, value })),
        minIntervalSec: wh.minIntervalSec || 0,
      })),
    }
    showModal = true
  }

  // Regenerate a single webhook's keys (clears them → server re-mints keyCount
  // keys). Keeps the count by sending the same number of blank slots.
  async function regenerateWebhookKeys(t, webhookId) {
    const idx = config.tunnels.indexOf(t)
    if (idx < 0) return
    const next = { tunnels: config.tunnels.map((x, k) => {
      if (k !== idx) return x
      return { ...x, webhooks: (x.webhooks || []).map((wh) => wh.id === webhookId ? { ...wh, keys: (wh.keys || []).map(() => '') } : wh) }
    }) }
    busy = true
    try {
      status = await apiPut('/api/turbotunnels/config', next)
      await loadConfig()
      toast('Webhook keys regenerated', 'success')
    } catch (e) {
      toast('Failed: ' + e.message, 'error')
    } finally {
      busy = false
    }
  }

  // Build one tunnel with a listener per selected protocol (shared identity).
  function buildTunnelFromForm() {
    const hasProxy = form.protocols.length > 0
    return {
      id: form.id,
      name: form.name.trim(),
      listeners: hasProxy ? form.protocols.map((proto) => ({
        protocol: proto,
        port: Number(form.ports[proto]),
        upstreamPort: form.chained ? Number(form.upstream.ports[proto]) : 0,
      })) : [],
      user: hasProxy ? form.user.trim() : '',
      pass: hasProxy ? form.pass : '',
      upstream: (hasProxy && form.chained)
        ? { host: form.upstream.host.trim(), user: form.upstream.user.trim(), pass: form.upstream.pass }
        : { host: '', user: '', pass: '' },
      rotateUrl: hasProxy ? form.rotateUrl.trim() : '',
      webhooks: form.webhookEnabled ? form.webhooks.map(buildWebhook) : [],
    }
  }

  // Serialize one editor webhook to the backend shape. Keys are sent as-is when
  // their count is unchanged, else as blank slots so the server (re)mints them.
  function buildWebhook(wh) {
    // "random" picks 1–3 keys; otherwise the chosen count (clamped).
    const count = wh.keyCount === 'random'
      ? 1 + Math.floor(Math.random() * 3)
      : Math.min(3, Math.max(1, Number(wh.keyCount) || 1))
    // Keep existing keys only when the count is an explicit, matching number.
    const keys = (wh.keyCount !== 'random' && wh.keys && wh.keys.length === count)
      ? wh.keys
      : Array.from({ length: count }, () => '')
    return {
      id: wh.id,
      name: wh.name.trim(),
      method: wh.method,
      format: wh.format,
      url: wh.url.trim(),
      keys,
      params: wh.params
        .filter((p) => p.name.trim())
        .map((p) => ({ name: p.name.trim(), required: !!p.required, pattern: p.pattern.trim(), maxLen: Number(p.maxLen) || 0 })),
      fixed: Object.fromEntries(wh.fixed.filter((f) => f.key.trim()).map((f) => [f.key.trim(), f.value])),
      minIntervalSec: Number(wh.minIntervalSec) || 0,
    }
  }

  async function saveTunnel() {
    const hasProxy = form.protocols.length > 0
    const hasWebhooks = form.webhookEnabled && form.webhooks.length > 0
    if (!hasProxy && !hasWebhooks) {
      toast('Pick at least one protocol (HTTP/SOCKS5) or add a webhook.', 'error')
      return
    }
    if (hasProxy && form.chained && !form.upstream.host.trim()) {
      toast('A chained tunnel needs an upstream host — pick a node or enter one.', 'error')
      return
    }
    if (form.webhookEnabled) {
      for (const wh of form.webhooks) {
        if (!wh.name.trim()) { toast('Every webhook needs a name.', 'error'); return }
        if (!wh.url.trim()) { toast(`Webhook "${wh.name || '(unnamed)'}" needs a target URL.`, 'error'); return }
      }
    }
    // Build one tunnel (with a listener per protocol), then persist the document.
    const built = buildTunnelFromForm()
    const next = { tunnels: [...config.tunnels] }
    if (modalMode === 'create') next.tunnels.push(built)
    else next.tunnels[editIndex] = built

    busy = true
    try {
      status = await apiPut('/api/turbotunnels/config', next)
      await loadConfig() // pull back with server-assigned IDs
      showModal = false
      toast(modalMode === 'create' ? 'Tunnel added: turn it on to serve it' : 'Tunnel updated', 'success')
      const applied = await maybeOfferRestart()
      // Test-on-save: once the proxy runs the new config, verify each listener of a tunnel that is on.
      if (applied) {
        const saved = config.tunnels.find((x) => x.name === built.name)
        if (saved?.enabled) for (const l of saved.listeners || []) testTunnel(saved, l)
      }
    } catch (e) {
      // Validation errors come back as the message — show them inline.
      toast(e.message, 'error')
    } finally {
      busy = false
    }
  }

  async function deleteTunnel(index) {
    const t = config.tunnels[index]
    const confirmed = await confirm({
      title: 'Delete tunnel',
      message: `Delete "${t.name}" (${(t.listeners || []).map((l) => `${l.protocol}:${l.port}`).join(', ')})?`,
      description: 'Its rotation link and webhooks stop at once; its proxy ports after a restart.',
    })
    if (!confirmed) return
    setConfirmLoading(true)
    const next = { tunnels: config.tunnels.filter((_, i) => i !== index) }
    try {
      status = await apiPut('/api/turbotunnels/config', next)
      config = next
      toast('Tunnel deleted', 'success')
      await maybeOfferRestart()
    } catch (e) {
      toast('Failed to delete: ' + e.message, 'error')
    } finally {
      setConfirmLoading(false)
    }
  }

  // After a config change, if the running proxy no longer matches it the change isn't
  // live until a restart — offer it explicitly so the user understands connections drop.
  // Returns true if the proxy ended up (re)started with the new config.
  async function maybeOfferRestart() {
    if (!running || !drift) return false
    // No tunnels left → the running proxy has nothing to serve; a restart removes it.
    if (config.tunnels.length === 0) {
      const ok = await confirm({
        title: 'Stop the proxy?',
        message: 'No tunnels are configured anymore, so the running proxy has nothing left to serve.',
        description: 'Stopping ends the running container.',
        confirmText: 'Stop now',
        cancelText: 'Later',
      })
      if (ok) await restart()
      return false
    }
    const ok = await confirm({
      title: 'Restart proxy to apply?',
      message: 'The proxy is running. Applying this change restarts it and briefly drops active connections.',
      description: 'You can also restart later from the toolbar.',
      confirmText: 'Restart now',
      cancelText: 'Later',
    })
    if (ok) {
      await restart()
      return true
    }
    return false
  }

  function openLogs() {
    showLogsModal = true
    subscribeToLogs('turbotunnels')
  }

  function closeLogs() {
    showLogsModal = false
    unsubscribeFromLogs()
  }

  // Log line styling + timestamp formatting (matches the Docker logs viewer).
  function getLogLevel(message) {
    const lower = (message || '').toLowerCase()
    if (lower.includes('error') || lower.includes('fatal') || lower.includes('panic')) return 'error'
    if (lower.includes('warn')) return 'warn'
    if (lower.includes('debug') || lower.includes('trace')) return 'debug'
    if (lower.includes('info')) return 'info'
    return 'default'
  }

  function getLogClass(log) {
    if (log.stream === 'stderr') return 'text-destructive'
    const level = getLogLevel(log.message)
    if (level === 'error') return 'text-destructive'
    if (level === 'warn') return 'text-warning'
    if (level === 'debug') return 'text-muted-foreground'
    if (level === 'info') return 'text-info'
    return 'text-foreground'
  }

  function formatTimestamp(ts) {
    if (!ts) return ''
    try {
      const d = new Date(ts)
      const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec']
      return `${months[d.getMonth()]} ${String(d.getDate()).padStart(2,'0')} ${ts.substring(11,19)}`
    } catch {
      return ts.substring(11, 19)
    }
  }

  // Auto-scroll the log view as new lines stream in.
  $effect(() => {
    const logs = $dockerLogsStore
    if (logsAutoScroll && logsElement && logs.length > 0) {
      logsElement.scrollTop = logsElement.scrollHeight
    }
  })

  onMount(() => {
    refresh()
    // Light polling so running/stopped state stays fresh while the page is open.
    refreshTimer = setInterval(loadOverview, 5000)
  })
  onDestroy(() => {
    clearInterval(refreshTimer)
    unsubscribeFromLogs()
  })
</script>

<div class="space-y-4">
  <InfoCard
    icon="arrows-right-left"
    title="Tunnels"
    description="Authenticated HTTP forward proxies. Direct tunnels exit from this server; chained tunnels forward through another proxy. A tunnel serves nothing (proxy ports, rotation link, webhooks) until you turn it on."
    descriptionClass="hidden sm:block"
  >
    <div class="kt-btn-group shrink-0 self-center">
      {#if running}
        <Button variant="secondary" icon="refresh" onclick={restart} disabled={busy}>Restart</Button>
      {/if}
      {#if !allOn}
        <Button variant="secondary" icon="play" onclick={() => setAll(true)} disabled={busy || config.tunnels.length === 0}>Start all</Button>
      {/if}
      {#if anyOn}
        <Button variant="destructive" icon="player-stop" onclick={() => setAll(false)} disabled={busy}>Stop all</Button>
      {/if}
      <Button variant="outline" icon="file-text" onclick={openLogs}>Logs</Button>
    </div>
  </InfoCard>

  <!-- The proxy: its state and controls, the last 24h across all tunnels, and anything wrong -->
  <div class="panel">
    <div class="panel-head">
      <span class="panel-icon {proxyState.tile}"><Icon name="server" size={17} /></span>
      <div class="min-w-0 flex-1">
        <div class="panel-title flex items-center gap-2">
          Proxy
          <!-- state: at the row's end on a phone, beside the title from sm up -->
          {#if status}<span class="ml-auto sm:ml-0"><Badge variant={proxyState.variant} size="sm"><span class="mr-1 inline-block h-1.5 w-1.5 rounded-full bg-current"></span>{proxyState.label}</Badge></span>{/if}
        </div>
        <div class="panel-sub">{config.tunnels.filter((t) => t.enabled).length} of {config.tunnels.length} tunnel{config.tunnels.length === 1 ? '' : 's'} on</div>
      </div>
    </div>

    <!-- Usage across all tunnels, last 24h -->
    <StatStrip items={usage} label="Usage, last 24 hours" />

    {#if drift && running}
      <div class="mt-3 flex items-center gap-3 rounded-lg border border-warning/30 bg-warning/10 px-3 py-2 text-sm">
        <Icon name="alert-triangle" size={16} class="shrink-0 text-warning" />
        <span class="flex-1">The running proxy is out of date (saved changes or a new image): restart to apply.</span>
        <Button size="sm" variant="secondary" icon="refresh" onclick={restart} disabled={busy}>Restart</Button>
      </div>
    {/if}
    {#if status?.status === 'error' && status.error}
      <div class="mt-3 flex items-start gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2">
        <Icon name="alert-triangle" size={16} class="mt-0.5 shrink-0 text-destructive" />
        <div class="text-xs text-foreground [overflow-wrap:anywhere]">{status.error}</div>
      </div>
    {/if}
  </div>

  <!-- Tunnels list -->
  <section aria-label="Tunnels" class="space-y-2">
  <div class="flex flex-wrap items-center gap-2">
    <h2 class="flex min-w-0 flex-1 items-center gap-2 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground after:h-px after:flex-1 after:bg-border">
      Tunnels <span class="font-normal normal-case tracking-normal">{config.tunnels.length}</span>
    </h2>
    {#if config.tunnels.length > 3}
      <Input type="search" bind:value={searchQuery} placeholder="Search tunnels…" prefixIcon="search" class="w-full sm:w-56" />
    {/if}
    <button type="button" class="link-action" onclick={openCreate}><Icon name="plus" size={12} />Add tunnel</button>
  </div>
  {#if config.tunnels.length === 0}
    <EmptyState
      icon="arrows-right-left"
      title="No tunnels yet"
      description="Deploy a one-click direct proxy on this server, or add a custom tunnel.">
      <div class="flex items-center gap-2 justify-center">
        <Button icon="bolt" onclick={quickDeploy} disabled={busy}>Quick deploy direct proxy</Button>
        <Button variant="outline" icon="plus" onclick={openCreate}>Add tunnel</Button>
      </div>
    </EmptyState>
  {:else if filteredTunnels.length === 0}
    <EmptyState
      icon="search"
      title="No matching tunnels"
      description="No tunnel names match your search." />
  {:else}
    <div class="space-y-2">
      {#each filteredTunnels as t (t.id || t.name)}
        {@const i = config.tunnels.indexOf(t)}
        {@const info = infoById[t.id]}
        {@const chained = !!(t.upstream && t.upstream.host)}
        {@const isOpen = !!expanded[t.id]}
        {@const use = stats?.perUser?.[t.user]}
        {@const tags = [
          (t.listeners || []).length && { label: chained ? 'Chained' : 'Direct', variant: chained ? 'warning' : 'muted' },
          t.rotateUrl && { label: 'Rotating', variant: 'secondary' },
          (t.webhooks || []).length && { label: 'Webhook', variant: 'primary' },
        ].filter(Boolean)}
        <div class="rounded-xl border border-border bg-card">
          <!-- Summary row (tap toggles the connection details): what it is, where it listens, its
               last 24h. Secrets (credentials, keys, URLs) only appear expanded. -->
          <div
            class="flex cursor-pointer select-none flex-wrap items-center gap-x-4 gap-y-3 px-4 py-3 transition hover:bg-muted/30 {isOpen ? 'rounded-t-xl' : 'rounded-xl'}"
            role="button" tabindex="0" aria-expanded={isOpen}
            onclick={() => toggleExpand(t.id)}
            onkeydown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleExpand(t.id) } }}
          >
            <div class="flex min-w-0 flex-1 items-center gap-3 sm:basis-64">
              <!-- the tile is desktop only; a phone shows the status dot by the name -->
              <span class="relative hidden h-9 w-9 shrink-0 place-items-center rounded-lg sm:grid {serving(t) ? 'bg-success/10 text-success' : 'bg-muted text-muted-foreground'}">
                <Icon name="arrows-right-left" size={16} />
                <span class="absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-full border-2 border-card {serving(t) ? 'bg-success' : 'bg-muted-foreground/50'}" title={serving(t) ? 'Serving' : t.enabled ? 'Proxy not running' : 'Off'}></span>
              </span>
              <div class="min-w-0 flex-1">
                <div class="relative flex items-center gap-2">
                  <span class="h-2 w-2 shrink-0 rounded-full sm:hidden {serving(t) ? 'bg-success' : 'bg-muted-foreground/50'}" title={serving(t) ? 'Serving' : t.enabled ? 'Proxy not running' : 'Off'}></span>
                  <span class="min-w-0 flex-1 truncate text-sm font-semibold text-foreground">{t.name}</span>
                  <!-- phone: the on/off switch beside the name -->
                  <span class="sm:hidden" onclick={(e) => e.stopPropagation()} role="presentation">
                    <Checkbox variant="switch" controlled checked={!!t.enabled} disabled={busy} aria-label={`${t.enabled ? 'Turn off' : 'Turn on'} ${t.name}`} onchange={() => setEnabled(t, !t.enabled)} />
                  </span>
                  <!-- phone: details toggle + edit/delete (⋯) as one group -->
                  <div class="kt-btn-group sm:hidden" onclick={(e) => e.stopPropagation()} role="presentation">
                    <Button variant="outline" size="xs" aria-expanded={isOpen} onclick={() => toggleExpand(t.id)}>
                      Details <Icon name="chevron-down" size={14} class="transition-transform {isOpen ? 'rotate-180' : ''}" />
                    </Button>
                    <DropdownButton variant="outline" size="xs" ariaLabel="Tunnel actions" items={[
                      { label: 'Edit', icon: 'pencil', onclick: () => openEdit(i) },
                      { label: 'Delete', icon: 'trash', variant: 'destructive', onclick: () => deleteTunnel(i) },
                    ]} />
                  </div>
                </div>
                {#if tags.length || chained}
                  <!-- phone: a dashed rule under the name, then a quiet line; desktop: badges -->
                  <div class="mt-2.5 border-t border-dashed border-border pt-2.5 sm:mt-0.5 sm:border-0 sm:pt-0">
                    {#if tags.length}<div class="text-xs text-muted-foreground sm:hidden">{tags.map((g) => g.label).join(' · ')}</div>{/if}
                    <div class="flex flex-wrap items-center gap-1">
                      {#each tags as g}<span class="hidden sm:inline-flex"><Badge variant={g.variant} size="sm">{g.label}</Badge></span>{/each}
                      {#if chained}<span class="truncate font-mono text-[11px] text-muted-foreground">via {t.upstream.host}</span>{/if}
                    </div>
                  </div>
                {/if}
              </div>
            </div>
            <!-- listeners (protocol:port) and the last 24h: their own line on a phone -->
            <div class="order-3 flex w-full items-center justify-between gap-3 sm:order-none sm:w-auto sm:gap-4">
            <div class="flex flex-wrap items-center gap-1.5">
              {#each (t.listeners || []) as l}
                <span class="inline-flex items-center gap-1.5 rounded-md border border-border bg-muted/40 px-2 py-0.5 text-[11px]">
                  <span class="font-semibold text-info">{l.protocol.toUpperCase()}</span><span class="font-mono tabular-nums text-foreground">:{l.port}</span>
                </span>
              {/each}
            </div>
            <div class="flex shrink-0 flex-col text-right text-[11px] tabular-nums text-muted-foreground sm:w-28 sm:text-left">
              {#if use}
                <span><span class="font-semibold text-foreground">{use.requests}</span> req · <span class={use.failed ? 'font-semibold text-destructive' : ''}>{use.failed} failed</span></span>
                <span>{use.clients} client{use.clients === 1 ? '' : 's'}{formatLastSeen(use.lastSeen) ? ` · ${formatLastSeen(use.lastSeen)}` : ''}</span>
              {:else}
                <span>no traffic · 24h</span>
              {/if}
            </div>
            </div>
            <!-- desktop: the on/off switch, then edit, delete and the open/close toggle as one group -->
            <span class="hidden shrink-0 sm:inline-flex" onclick={(e) => e.stopPropagation()} role="presentation">
              <Checkbox variant="switch" controlled checked={!!t.enabled} disabled={busy} aria-label={`${t.enabled ? 'Turn off' : 'Turn on'} ${t.name}`} onchange={() => setEnabled(t, !t.enabled)} />
            </span>
            <div class="kt-btn-group hidden shrink-0 sm:flex" onclick={(e) => e.stopPropagation()} role="presentation">
              <Button variant="outline" size="xs" icon="pencil" tooltip="Edit tunnel" aria-label="Edit tunnel" onclick={() => openEdit(i)} />
              <Button variant="outline" size="xs" icon="trash" class="text-destructive hover:bg-destructive/10" tooltip="Delete tunnel" aria-label="Delete tunnel" onclick={() => deleteTunnel(i)} />
              <Button variant="outline" size="xs" icon="chevron-down" iconClass="transition-transform {isOpen ? 'rotate-180' : ''}"
                tooltip={isOpen ? 'Hide details' : 'Show details'} aria-label={isOpen ? 'Hide details' : 'Show details'} aria-expanded={isOpen} onclick={() => toggleExpand(t.id)} />
            </div>
          </div>

          <!-- Expanded body: endpoints, credentials, rotation and webhook URLs -->
          {#if isOpen}
            <div class="space-y-3 rounded-b-xl border-t border-dashed border-border bg-muted/10 px-4 py-4">
              <!-- Endpoints (one per protocol) -->
              <div class="space-y-2">
                {#each (t.listeners || []) as l}
                  {@const ep = (info?.endpoints || []).find((e) => e.protocol === l.protocol)}
                  {@const tr = testResults[`${t.id}:${l.protocol}`]}
                  <div class="rounded-md bg-muted/30 border border-border/50 p-2 space-y-1.5">
                    <div class="flex items-center justify-between gap-2">
                      <div class="flex items-center gap-2 min-w-0">
                        <Badge variant="info" size="sm">{l.protocol.toUpperCase()}</Badge>
                        <span class="font-mono text-xs truncate">{(info?.host || 'server')}:{l.port}</span>
                        {#if tr && !tr.testing}
                          <span class="text-[11px] flex items-center gap-1 shrink-0 {tr.ok ? 'text-success' : 'text-destructive'}">
                            <Icon name={tr.ok ? 'circle-check' : 'alert-triangle'} size={12} />
                            {tr.ok ? `${tr.exitIp} · ${tr.latencyMs}ms` : tr.error}
                          </span>
                        {/if}
                      </div>
                      <Button size="xs" variant="outline" icon="activity" onclick={() => testTunnel(t, l)}
                        disabled={!serving(t) || tr?.testing} title={serving(t) ? 'Test' : 'Turn the tunnel on to test'}>
                        {tr?.testing ? '...' : 'Test'}
                      </Button>
                    </div>
                    {#if ep?.command}
                      <ContentBlock variant="data" label="Command" value={ep.command} mono copyable padding="sm" />
                    {/if}
                  </div>
                {/each}
              </div>

              <!-- Shared credentials (proxy only) -->
              {#if (t.listeners || []).length}
                <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <ContentBlock variant="data" label="User" value={t.user} mono copyable padding="sm" />
                  <ContentBlock variant="data" label="Password" value={t.pass} mono copyable padding="sm" />
                </div>
              {/if}

              {#if info?.rotateTrigger}
                <ContentBlock variant="data" label="Rotation URL (secret)" value={info.rotateTrigger} mono copyable padding="sm">
                  {#snippet labelAction()}
                    <Button size="xs" variant="outline" icon="refresh" onclick={() => regenerateRotationKey(t)} disabled={busy}>Regenerate</Button>
                  {/snippet}
                </ContentBlock>
              {/if}

              <!-- Webhook trigger URLs (secret — contain the keys) -->
              {#each (info?.webhooks || []) as wh}
                <ContentBlock variant="data" label={`Webhook: ${wh.name} · ${wh.method}`} value={wh.triggerUrl} mono copyable padding="sm">
                  {#snippet labelAction()}
                    <Button size="xs" variant="outline" icon="refresh" onclick={() => regenerateWebhookKeys(t, wh.id)} disabled={busy}>Regenerate</Button>
                  {/snippet}
                </ContentBlock>
              {/each}
            </div>
          {/if}
        </div>
      {/each}
    </div>
  {/if}
  </section>
</div>

<!-- Add / edit modal -->
<Modal bind:open={showModal} title={modalMode === 'create' ? 'Add tunnel' : 'Edit tunnel'} size="xl" dismissible={false}>
  <div class="space-y-4">
    <Input label="Name" placeholder="My proxy" bind:value={form.name} prefixIcon="tag" />

    <!-- What this entry does: proxy protocol(s) and/or a webhook -->
    <div>
      <span class="text-sm font-medium text-foreground">Type</span>
      <p class="text-xs text-muted-foreground mb-2">
        HTTP / SOCKS5 add proxy listeners; Webhook adds trigger endpoints. A Webhook-only entry runs no proxy.
      </p>
      <div class="flex flex-wrap gap-2">
        <Checkbox variant="chip" icon="world" checked={form.protocols.includes('http')} onchange={() => toggleProto('http')} label="HTTP" />
        <Checkbox variant="chip" icon="plug-connected" checked={form.protocols.includes('socks5')} onchange={() => toggleProto('socks5')} label="SOCKS5" />
        <Checkbox variant="chip" color="info" icon="bolt" checked={form.webhookEnabled} onchange={() => form.webhookEnabled = !form.webhookEnabled} label="Webhook" />
      </div>
    </div>

    <!-- Proxy configuration: only when a proxy protocol is selected -->
    {#if form.protocols.length > 0}
      <!-- One port per selected protocol -->
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        {#if form.protocols.includes('http')}
          <Input label="HTTP port" type="number" placeholder="3128" bind:value={form.ports.http} prefixIcon="plug" />
        {/if}
        {#if form.protocols.includes('socks5')}
          <Input label="SOCKS5 port" type="number" placeholder="1080" bind:value={form.ports.socks5} prefixIcon="plug" />
        {/if}
      </div>

      <!-- Mode: direct vs chained (chosen first — it drives the rest) -->
      <div>
        <span class="text-sm font-medium text-foreground">Mode</span>
        <p class="text-xs text-muted-foreground mb-2">
          <b>Direct</b> exits from this server's IP. <b>Chained</b> forwards through another proxy (e.g. a VPN node) and exits from <i>its</i> IP.
        </p>
        <div class="flex gap-2">
          <Checkbox variant="chip" icon="arrow-up-right" checked={!form.chained}
            onchange={() => form.chained = false} label="Direct" />
          <Checkbox variant="chip" color="warning" icon="link" checked={form.chained}
            onchange={() => form.chained = true} label="Chained" />
        </div>
      </div>

      {#if form.chained}
        <div class="space-y-3 border-l-2 border-warning/40 pl-3">
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Select label="Upstream node" value={form.upstream.host} onchange={onUpstreamNode}>
              <option value="">Custom / external proxy…</option>
              {#each vpnClients as c}
                <option value={c.ip}>{c.name} ({c.ip})</option>
              {/each}
            </Select>
            <Input label="Upstream host" placeholder="1.2.3.4 or node IP" bind:value={form.upstream.host} prefixIcon="server" />
          </div>
          <p class="text-[11px] text-muted-foreground -mt-1">Pick a VPN node to reach it by its WG IP, or choose Custom and type any proxy host.</p>
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {#if form.protocols.includes('http')}
              <Input label="Upstream HTTP port" type="number" placeholder="3128" bind:value={form.upstream.ports.http} prefixIcon="plug" />
            {/if}
            {#if form.protocols.includes('socks5')}
              <Input label="Upstream SOCKS5 port" type="number" placeholder="1080" bind:value={form.upstream.ports.socks5} prefixIcon="plug" />
            {/if}
            <Input label="Upstream user (optional)" bind:value={form.upstream.user} prefixIcon="user" />
            <Input label="Upstream password (optional)" bind:value={form.upstream.pass} prefixIcon="key" />
          </div>
        </div>
      {/if}

      <!-- Proxy credentials (what clients use to connect TO this proxy) -->
      <div class="border-t border-border pt-4">
        <div class="flex items-center justify-between gap-2 mb-2">
          <div class="min-w-0">
            <span class="text-sm font-medium text-foreground">Proxy credentials</span>
            <p class="text-xs text-muted-foreground">What clients use to connect. Every tunnel is internet-facing, so a strong password is required.</p>
          </div>
          <Button size="xs" variant="outline" icon="refresh" onclick={() => generateCreds(form)}>Regenerate</Button>
        </div>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <Input label="Username" bind:value={form.user} prefixIcon="user" />
          <Input label="Password" bind:value={form.pass} prefixIcon="key" />
        </div>
      </div>

      <!-- Rotating IP URL -->
      <div class="border-t border-border pt-4">
        <Input label="Provider rotate URL (optional)" placeholder="https://provider.com/changeip?token=…" bind:value={form.rotateUrl} prefixIcon="refresh" />
        <p class="text-xs text-muted-foreground mt-1">The provider's "change IP" endpoint. We never expose it — we call it via a generated secret rotation URL shown on the tunnel card.</p>
      </div>
    {/if}

    <!-- Webhooks editor -->
    {#if form.webhookEnabled}
      <div class="border-t border-border pt-4 space-y-3">
        <div class="flex items-center justify-between gap-2">
          <div class="min-w-0">
            <span class="text-sm font-medium text-foreground">Webhooks</span>
            <p class="text-xs text-muted-foreground">Public trigger endpoints. Declared params are validated then forwarded to the target URL; the URL and keys are never exposed.</p>
          </div>
          <Button variant="outline" icon="plus" onclick={addWebhook}>Add</Button>
        </div>

        {#if form.webhooks.length === 0}
          <p class="text-xs text-muted-foreground italic">No webhooks yet — click Add.</p>
        {/if}

        {#each form.webhooks as wh, wi}
          <div class="rounded-lg border border-border bg-muted/20 p-3 space-y-3">
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-medium text-foreground">Webhook {wi + 1}</span>
              <Button size="xs" variant="outline" icon="trash" onclick={() => removeWebhook(wi)}>Remove</Button>
            </div>

            <!-- Name (1/3) + Target URL (2/3) -->
            <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <Input label="Name" placeholder="My webhook" bind:value={wh.name} prefixIcon="tag" />
              <div class="sm:col-span-2">
                <Input label="Target URL" placeholder="https://example.com/endpoint" bind:value={wh.url} prefixIcon="world" />
              </div>
            </div>

            <!-- Method / Format / Keys / Interval — 2-up on mobile, 4-up on desktop -->
            <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <Select label="Method" bind:value={wh.method} onchange={() => syncMethodFormat(wh)}>
                <option value="POST">POST</option>
                <option value="GET">GET</option>
              </Select>
              <Select label="Format" bind:value={wh.format} disabled={wh.method === 'GET'}>
                {#if wh.method === 'GET'}
                  <option value="query">Query</option>
                {:else}
                  <option value="json">JSON</option>
                  <option value="form">Form</option>
                  <option value="query">Query</option>
                {/if}
              </Select>
              <Select label="Keys" bind:value={wh.keyCount}>
                <option value="random">Random</option>
                <option value={1}>1 key</option>
                <option value={2}>2 keys</option>
                <option value={3}>3 keys</option>
              </Select>
              <Input label="Interval (s)" type="number" placeholder="0 = ∞" bind:value={wh.minIntervalSec} prefixIcon="clock" />
            </div>

            <!-- Accepted params -->
            <div class="rounded-md border border-border/60 bg-background/40 p-2.5">
              <div class="flex items-center justify-between mb-2">
                <span class="text-xs font-medium text-foreground">Accepted params</span>
                <Button size="xs" variant="outline" icon="plus" onclick={() => addParam(wh)}>Add param</Button>
              </div>
              {#if wh.params.length === 0}
                <p class="text-[11px] text-muted-foreground italic">No params — the trigger accepts no input.</p>
              {/if}
              {#each wh.params as p, pi}
                <div class="grid grid-cols-12 gap-2 items-center mb-2 last:mb-0">
                  <div class="col-span-6 sm:col-span-3"><Input placeholder="name" bind:value={p.name} /></div>
                  <div class="col-span-6 sm:col-span-4"><Input placeholder="pattern (regex, optional)" bind:value={p.pattern} /></div>
                  <div class="col-span-4 sm:col-span-2"><Input type="number" placeholder="maxLen" bind:value={p.maxLen} /></div>
                  <div class="col-span-5 sm:col-span-2 flex items-center"><Checkbox bind:checked={p.required} label="req" /></div>
                  <div class="col-span-3 sm:col-span-1 flex justify-end">
                    <Button variant="ghost-danger" size="xs" iconOnly icon="trash" onclick={() => removeParam(wh, pi)} title="Remove param" />
                  </div>
                </div>
              {/each}
            </div>

            <!-- Fixed values (optional) -->
            <div class="rounded-md border border-border/60 bg-background/40 p-2.5">
              <div class="flex items-center justify-between mb-2">
                <span class="text-xs font-medium text-foreground">Fixed values <span class="font-normal text-muted-foreground">(always sent, e.g. a token)</span></span>
                <Button size="xs" variant="outline" icon="plus" onclick={() => addFixed(wh)}>Add</Button>
              </div>
              {#if wh.fixed.length === 0}
                <p class="text-[11px] text-muted-foreground italic">None.</p>
              {/if}
              {#each wh.fixed as f, fi}
                <div class="grid grid-cols-12 gap-2 items-center mb-2 last:mb-0">
                  <div class="col-span-5 sm:col-span-4"><Input placeholder="field" bind:value={f.key} /></div>
                  <div class="col-span-6 sm:col-span-7"><Input placeholder="value" bind:value={f.value} /></div>
                  <div class="col-span-1 flex justify-end">
                    <Button variant="ghost-danger" size="xs" iconOnly icon="trash" onclick={() => removeFixed(wh, fi)} title="Remove" />
                  </div>
                </div>
              {/each}
            </div>

            {#if wh.id && wh.keys && wh.keys.length}
              <Button size="xs" variant="outline" icon="refresh" onclick={() => markRegen(wh)}>Regenerate keys</Button>
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  </div>

  {#snippet footer()}
    <div class="flex justify-between w-full">
      <Button variant="outline" onclick={() => showModal = false}>Cancel</Button>
      <Button variant="primary" onclick={saveTunnel} disabled={busy}>
        {modalMode === 'create' ? 'Add tunnel' : 'Save changes'}
      </Button>
    </div>
  {/snippet}
</Modal>

<!-- Logs viewer (live stream over the Docker logs WS channel) -->
<Modal bind:open={showLogsModal} title="Proxy logs" size="lg" onclose={closeLogs}>
  <div class="space-y-3">
    <div class="flex items-center justify-between">
      <div class="flex items-center gap-2">
        <div class="w-2 h-2 rounded-full bg-success animate-pulse"></div>
        <span class="text-sm text-muted-foreground">Live streaming</span>
        <Badge variant="muted" size="sm">{$dockerLogsStore.length} lines</Badge>
      </div>
      <Checkbox bind:checked={logsAutoScroll} label="Auto-scroll" />
    </div>

    <div bind:this={logsElement} class="bg-secondary border border-border rounded-lg max-h-[400px] overflow-auto">
      {#if $dockerLogsStore.length === 0}
        <div class="flex items-center justify-center py-12 text-muted-foreground">
          <div class="w-5 h-5 border-2 border-muted-foreground border-t-transparent rounded-full animate-spin mr-2"></div>
          Waiting for logs...
        </div>
      {:else}
        <table class="w-full text-xs font-mono">
          <thead class="sticky top-0 bg-secondary border-b border-border">
            <tr class="text-muted-foreground text-left">
              <th class="px-2 py-1.5 w-10 text-right">#</th>
              <th class="px-2 py-1.5 w-32">Timestamp</th>
              <th class="px-2 py-1.5">Message</th>
            </tr>
          </thead>
          <tbody>
            {#each $dockerLogsStore as log, i}
              <tr class="hover:bg-muted/30 border-b border-border/20 last:border-0">
                <td class="px-2 py-1 text-muted-foreground/40 text-right align-top select-none">{i + 1}</td>
                <td class="px-2 py-1 text-muted-foreground/60 align-top whitespace-nowrap">{formatTimestamp(log.timestamp)}</td>
                <td class="px-2 py-1 align-top break-all {getLogClass(log)}">{log.message}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </div>
  </div>

  {#snippet footer()}
    <Button onclick={closeLogs} variant="secondary">Close</Button>
  {/snippet}
</Modal>

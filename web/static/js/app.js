/* ═══════════════════════════════════════════════════════════
   Aegis-6 Dashboard — app.js
   Real-time updates via Server-Sent Events (SSE)
   ═══════════════════════════════════════════════════════════ */

// ── State ──
let recording = false;
let currentRuleFilter = "ALL";
let rulesCache = [];
let notesCache = [];
let mapInst = null,
  trackLine = null,
  trackPoints = [];
let showAlertMarkers = true,
  alertLayerGroup = null;
let wizardStep = 1,
  wizardHW = null;
let svcBannerDismissed = false;
let radarUrl = null,
  radarAvailable = false;
const chartData = { labels: [], rssi: [], jitter: [] };
let chartCtx;

// ── SSE Connection ──
let es = null;

function connectSSE() {
  es = new EventSource("/api/stream");

  es.onopen = () => {
    setDot("ws-dot", true);
    console.log("[Aegis-6] SSE connected");
  };

  es.onerror = () => {
    setDot("ws-dot", false);
    console.log("[Aegis-6] SSE error — reconnecting...");
  };

  // ── System Status ──
  es.addEventListener("status", (e) => {
    const stats = JSON.parse(e.data);
    if (!stats) return;
    $("wifi-count").textContent = stats.wifi_count || 0;
    $("ble-count").textContent = stats.ble_count || 0;
    $("chain-count").textContent = stats.chain_count || 0;
    $("rules-count").textContent = stats.rules_triggered || 0;
    $("alert-count").textContent = stats.alert_count || 0;
    $("uptime").textContent = stats.uptime || "--";
    $("ch-disp").textContent = stats.channel || "-";

    const ac = $("alert-card");
    if (ac) ac.classList.toggle("has-alerts", (stats.alert_count || 0) > 0);

    setDot("mon-dot", stats.monitor_mode);
    setDot("ble-dot", stats.ble_active);
    setDot("sidebar-mon-dot", stats.monitor_mode);
    setDot("sidebar-ble-dot", stats.ble_active);
    $("sys-mon").textContent = stats.monitor_mode ? "ON" : "OFF";
    $("sys-ble").textContent = stats.ble_active ? "ON" : "OFF";

    if (stats.gps) {
      const mode = stats.gps.mode;
      const label = mode >= 2 ? "3D Fix" : mode === 1 ? "2D" : "No Fix";
      $("gps-status").textContent = label;
      setDot("gps-dot", mode >= 2);
    }

    $("sys-cm").textContent = stats.countermeasures ? "ACTIVE" : "OFF";
  });

  // ── WiFi Devices ──
  es.addEventListener("devices", (e) => {
    const devices = JSON.parse(e.data);
    if (!devices) return;
    const tbody = $("wifi-data");
    const empty = $("wifi-empty");

    if (!devices.length) {
      tbody.innerHTML = "";
      empty.classList.add("show");
      return;
    }
    empty.classList.remove("show");

    tbody.innerHTML = devices
      .map(
        (d) =>
          "<tr>" +
          '<td class="mono">' + escapeHtml(d.bssid) + "</td>" +
          "<td>" + escapeHtml(d.ssid || "") + "</td>" +
          "<td>" + escapeHtml(d.vendor) + "</td>" +
          "<td>" + d.signal_dbm + "</td>" +
          "<td>" + (d.dist_ft ? d.dist_ft.toFixed(1) : "--") + "</td>" +
          "<td>" + d.channel + "</td>" +
          "<td>" + escapeHtml(d.security || "") + "</td>" +
          "<td>" + statusTag(d.anomaly_type || "STABLE", d.he_capable, "WIFI") + "</td>" +
          "<td>" +
          (d.authorized
            ? '<span class="tag tag-success">AUTH</span>'
            : '<button class="btn btn-sm btn-ghost" onclick="auth(\'' +
              d.bssid + "')\">AUTH</button>") +
          "</td></tr>",
      )
      .join("");
  });

  // ── BLE Devices ──
  es.addEventListener("ble_devices", (e) => {
    const devs = JSON.parse(e.data);
    if (!devs) return;
    const tbody = $("ble-data");
    const empty = $("ble-empty");

    if (!devs.length) {
      tbody.innerHTML = "";
      empty.classList.add("show");
      return;
    }
    empty.classList.remove("show");

    tbody.innerHTML = devs
      .map((d) => {
        const dist = d.distance_m ? d.distance_m.toFixed(1) + "m" : "--";
        const rpa = d.resolved_identity
          ? '<span class="tag tag-success" title="' +
            escapeHtml(d.resolved_identity) + '">IRK</span> '
          : "";
        return (
          "<tr>" +
          '<td class="mono">' + escapeHtml(d.mac) + "</td>" +
          "<td>" + escapeHtml(d.name || "--") + "</td>" +
          "<td>" + escapeHtml(d.vendor || "") + "</td>" +
          "<td>" + d.rssi + "</td>" +
          "<td>" + dist + "</td>" +
          "<td>" + rpa + statusTag("BLE", false, "BLE") + "</td></tr>"
        );
      })
      .join("");
  });

  // ── Alerts ──
  es.addEventListener("alerts", (e) => {
    const alerts = JSON.parse(e.data);
    if (!alerts) return;
    const el = $("alert-list");
    if (!alerts.length) {
      el.innerHTML = '<div class="empty-state-sm">No alerts</div>';
      return;
    }
    el.innerHTML = alerts
      .slice(0, 30)
      .map(
        (a) =>
          '<div class="alert-item ' + alertClass(a.anomaly_type) + '">' +
          '<div class="time">' + escapeHtml(a.timestamp) + "</div>" +
          "<b>" + escapeHtml(a.anomaly_type) + "</b><br>" +
          '<small class="mono">' + escapeHtml(a.bssid) + "</small>" +
          (a.details
            ? '<br><span class="text-muted">' + escapeHtml(a.details) + "</span>"
            : "") +
          "</div>",
      )
      .join("");
  });

  // ── Signals (chart) ──
  es.addEventListener("signals", (e) => {
    const data = JSON.parse(e.data);
    if (!data) return;
    chartData.labels = data.slice(0, 50).map((s) => {
      const t = s.timestamp || "";
      return t.split(" ").pop() || "";
    });
    chartData.rssi = data.slice(0, 50).map((s) => s.signal_dbm || -100);
    chartData.jitter = data.slice(0, 50).map((s) => s.jitter_ms || 0);
    if ($("tab-chart").classList.contains("active")) drawChart();
  });

  // ── Probes ──
  es.addEventListener("probes", (e) => {
    const probes = JSON.parse(e.data);
    if (!probes) return;
    const el = $("probe-list");
    if (!probes.length) {
      el.innerHTML = '<div class="empty-state-sm">No probes</div>';
      return;
    }
    el.innerHTML = probes
      .map(
        (p) =>
          '<div style="margin-bottom:6px">' +
          '<span class="mono">' + escapeHtml(p.client) + "</span><br>" +
          '<span class="text-muted">' +
          p.ssids.map(escapeHtml).join(", ") +
          "</span></div>",
      )
      .join("");
  });

  // ── Services ──
  es.addEventListener("services", (e) => {
    const svcData = JSON.parse(e.data);
    renderServiceStatus(svcData);
  });

  // ── Notes ──
  es.addEventListener("notes_data", (e) => {
    notesCache = JSON.parse(e.data);
    renderNotes();
  });

  // ── P2P Sessions ──
  es.addEventListener("p2p_sessions", (e) => {
    const sessions = JSON.parse(e.data);
    const el = $("p2p-list");
    if (!el) return;
    if (!sessions || !sessions.length) {
      el.innerHTML = '<div class="text-muted text-sm" style="padding:4px 8px">No P2P sessions</div>';
      return;
    }
    el.innerHTML = sessions
      .map(
        (s) =>
          '<div style="padding:4px 8px;border-bottom:1px solid var(--border)">' +
          '<span class="mono text-xs">' + escapeHtml(s.device_a) + "</span>" +
          ' ↔ <span class="mono text-xs">' + escapeHtml(s.device_b) + "</span>" +
          '<br><span class="text-muted text-xs">' + escapeHtml(s.action_type || "") +
          (s.duration_sec ? " — " + s.duration_sec + "s" : "") + "</span></div>",
      )
      .join("");
  });

  // ── Agent Findings ──
  es.addEventListener("agent_findings", (e) => {
    const findings = JSON.parse(e.data);
    if (findings && findings.length) {
      renderAgentFindings(findings);
    }
  });
}

// ═══════════════════════════════════════════════════════════
//  HELPERS
// ═══════════════════════════════════════════════════════════
function $(id) {
  return document.getElementById(id);
}

function setDot(id, on) {
  const el = $(id);
  if (el) el.className = "dot " + (on ? "dot-on" : "dot-off");
}

function escapeHtml(s) {
  if (!s) return "";
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
// Alias for template literals in notes
const esc = escapeHtml;

function toggleDropdown(id) {
  const menu = $(id);
  if (!menu) return;
  // Close all other dropdowns first
  document.querySelectorAll(".dropdown-menu").forEach((m) => {
    if (m.id !== id) m.classList.remove("show");
  });
  menu.classList.toggle("show");
}

async function safeFetch(url, opts) {
  try {
    const r = await fetch(url, opts);
    if (!r.ok) return null;
    return await r.json();
  } catch {
    return null;
  }
}

function statusTag(type, he, devType) {
  if (devType === "BLE") return '<span class="tag tag-ble">BLE</span>';
  let html = "";
  if (he) html += '<span class="wifi6">WiFi 6</span> ';
  if (!type || type === "STABLE") {
    html += '<span class="tag tag-success">STABLE</span>';
  } else if (
    type.includes("EVIL") || type.includes("KARMA") || type.includes("DEAUTH")
  ) {
    html += '<span class="tag tag-danger">' + escapeHtml(type) + "</span>";
  } else if (type.includes("CHAIN") || type.includes("BURST")) {
    html += '<span class="tag tag-chain">' + escapeHtml(type) + "</span>";
  } else {
    html += '<span class="tag tag-warn">' + escapeHtml(type) + "</span>";
  }
  return html;
}

function alertClass(type) {
  if (!type) return "";
  if (type.includes("CHAIN") || type.includes("P2P")) return "chain";
  if (type.includes("EVIL") || type.includes("KARMA") || type.includes("DEAUTH")) return "";
  return "warn";
}

// ═══════════════════════════════════════════════════════════
//  SERVICE STATUS RENDERER
// ═══════════════════════════════════════════════════════════
function renderServiceStatus(svcData) {
  if (!svcData) return;

  const panel = $("svc-panel");
  const banner = $("svc-banner");
  const entries = Object.entries(svcData);

  if (!entries.length) {
    panel.innerHTML =
      '<div class="text-muted text-sm" style="padding:4px 0">✓ All systems operational</div>';
  } else {
    panel.innerHTML = entries
      .map(([name, info]) => {
        const st = info.status || "unknown";
        return (
          '<div class="svc-row">' +
          '<span class="svc-dot ' + st + '"></span>' +
          '<span class="svc-name">' + escapeHtml(name) + "</span>" +
          '<span class="svc-badge ' + st + '">' + st + "</span></div>"
        );
      })
      .join("");
  }

  if (svcBannerDismissed) return;
  const down = entries.filter(([, v]) =>
    ["down", "crashed", "dead"].includes(v.status),
  );
  const degraded = entries.filter(([, v]) =>
    ["degraded", "unavailable"].includes(v.status),
  );

  if (down.length > 0) {
    banner.className = "svc-banner error";
    $("svc-banner-title").textContent =
      down.length + " subsystem" + (down.length > 1 ? "s" : "") + " down";
    $("svc-banner-detail").textContent = down.map(([n]) => n).join(", ");
  } else if (degraded.length > 0) {
    banner.className = "svc-banner warn";
    $("svc-banner-title").textContent =
      degraded.length + " subsystem" + (degraded.length > 1 ? "s" : "") + " limited";
    $("svc-banner-detail").textContent = degraded.map(([n]) => n).join(", ");
  } else {
    banner.className = "svc-banner";
  }
}

function dismissBanner() {
  svcBannerDismissed = true;
  $("svc-banner").style.display = "none";
}

// ═══════════════════════════════════════════════════════════
//  TABS
// ═══════════════════════════════════════════════════════════
function showTab(name, btnEl) {
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
  document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
  const panel = $("tab-" + name);
  if (panel) panel.classList.add("active");
  if (btnEl) btnEl.classList.add("active");

  if (name === "chart") drawChart();
  if (name === "map") initMap();
  if (name === "hw") loadHardware();
}

// ═══════════════════════════════════════════════════════════
//  CHART
// ═══════════════════════════════════════════════════════════
function initChart() {
  const canvas = $("chart");
  if (!canvas) return;
  chartCtx = canvas.getContext("2d");
}

function drawChart() {
  if (!chartCtx || !chartData.labels.length) return;
  const c = $("chart");
  const w = (c.width = c.parentElement.offsetWidth - 16);
  const h = (c.height = c.parentElement.offsetHeight - 16);
  chartCtx.clearRect(0, 0, w, h);

  const pad = 40, gw = w - pad * 2, gh = h - pad * 2;
  const maxR = Math.max(...chartData.rssi, -30);
  const minR = Math.min(...chartData.rssi, -100);
  const maxJ = Math.max(...chartData.jitter, 20);

  chartCtx.strokeStyle = "#263354";
  chartCtx.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const y = pad + (gh * i) / 4;
    chartCtx.beginPath();
    chartCtx.moveTo(pad, y);
    chartCtx.lineTo(w - pad, y);
    chartCtx.stroke();
  }

  chartCtx.strokeStyle = "#6366f1";
  chartCtx.lineWidth = 2;
  chartCtx.beginPath();
  chartData.rssi.forEach((v, i) => {
    const x = pad + (gw * i) / (chartData.rssi.length - 1);
    const y = pad + gh * (1 - (v - minR) / (maxR - minR));
    i === 0 ? chartCtx.moveTo(x, y) : chartCtx.lineTo(x, y);
  });
  chartCtx.stroke();

  chartCtx.strokeStyle = "#ef4444";
  chartCtx.lineWidth = 2;
  chartCtx.beginPath();
  chartData.jitter.forEach((v, i) => {
    const x = pad + (gw * i) / (chartData.jitter.length - 1);
    const y = pad + gh * (1 - v / maxJ);
    i === 0 ? chartCtx.moveTo(x, y) : chartCtx.lineTo(x, y);
  });
  chartCtx.stroke();

  chartCtx.fillStyle = "#7c8db0";
  chartCtx.font = "10px sans-serif";
  chartCtx.fillText("RSSI (dBm)", pad, pad - 8);
  chartCtx.fillText("Jitter (ms)", w - pad - 60, pad - 8);
}

// ═══════════════════════════════════════════════════════════
//  MAP
// ═══════════════════════════════════════════════════════════
function initMap() {
  if (mapInst) return;
  mapInst = L.map("map").setView([0, 0], 2);
  L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
    attribution: "&copy; OpenStreetMap contributors",
  }).addTo(mapInst);
  trackLine = L.polyline([], { color: "#6366f1", weight: 2 }).addTo(mapInst);
  alertLayerGroup = L.layerGroup().addTo(mapInst);
  updateMapTrack();
}

async function updateMapTrack() {
  if (!mapInst) return;
  const data = await safeFetch("/api/gps_track");
  if (!data || !data.length) return;
  trackPoints = data.map((p) => [p.lat, p.lon]);
  trackLine.setLatLngs(trackPoints);
  if (trackPoints.length > 0) {
    mapInst.setView(trackPoints[trackPoints.length - 1], 17);
  }
}

function mapCenterGPS() {
  if (trackPoints.length) mapInst.setView(trackPoints[trackPoints.length - 1], 17);
}
function mapClearTrack() {
  trackPoints = [];
  if (trackLine) trackLine.setLatLngs([]);
}
function mapToggleAlerts() {
  showAlertMarkers = !showAlertMarkers;
  if (alertLayerGroup) {
    showAlertMarkers ? alertLayerGroup.addTo(mapInst) : alertLayerGroup.remove();
  }
}

// ═══════════════════════════════════════════════════════════
//  RULES MODAL (fetch-based, SSE is server→client only)
// ═══════════════════════════════════════════════════════════
function openRulesModal() {
  $("rules-modal").classList.add("show");
  loadRules();
}
function closeRulesModal() {
  $("rules-modal").classList.remove("show");
}

async function loadRules() {
  const data = await safeFetch("/api/rules");
  if (!data) return;
  rulesCache = data.rules || [];
  $("rules-total").textContent = data.total_rules;
  $("rules-active").textContent = data.enabled_rules;
  const total = Object.values(data.trigger_counts || {}).reduce((a, b) => a + b, 0);
  $("rules-triggers").textContent = total;
  renderRules();
}

function filterRules(cat, evt) {
  currentRuleFilter = cat;
  document.querySelectorAll(".cat-btn").forEach((b) => b.classList.remove("active"));
  if (evt && evt.target) evt.target.classList.add("active");
  renderRules();
}

function renderRules() {
  const filtered =
    currentRuleFilter === "ALL"
      ? rulesCache
      : rulesCache.filter((r) => r.category === currentRuleFilter);
  const el = $("rules-list");

  if (!filtered.length) {
    el.innerHTML = '<div class="empty-state-sm">No rules in this category</div>';
    return;
  }

  el.innerHTML = filtered
    .map(
      (r) =>
        '<div class="rule-item' + (r.enabled ? "" : " disabled") + '">' +
        '<div class="rule-header">' +
        '<span class="rule-name">' + escapeHtml(r.name) + "</span>" +
        '<span class="tag tag-' + r.severity.toLowerCase() + '">' + r.severity + "</span>" +
        "</div>" +
        '<div class="rule-desc">' + escapeHtml(r.description) + "</div>" +
        '<div class="rule-footer">' +
        '<span class="text-muted">Triggers: ' + (r.trigger_count || 0) + "</span>" +
        '<button class="btn btn-sm ' + (r.enabled ? "btn-accent" : "btn-ghost") +
        '" onclick="toggleRule(\'' + r.id + "')\">" +
        (r.enabled ? "ON" : "OFF") +
        "</button></div></div>",
    )
    .join("");
}

async function toggleRule(ruleId) {
  const res = await safeFetch("/api/rules/" + ruleId + "/toggle", { method: "POST" });
  if (!res) return;
  const rule = rulesCache.find((r) => r.id === ruleId);
  if (rule) rule.enabled = res.enabled;
  $("rules-active").textContent = rulesCache.filter((r) => r.enabled).length;
  renderRules();
}

async function resetRuleCooldowns() {
  await fetch("/api/rules/reset_cooldowns", { method: "POST" });
}

// ═══════════════════════════════════════════════════════════
//  CHAINS MODAL
// ═══════════════════════════════════════════════════════════
function openChainsModal() {
  $("chains-modal").classList.add("show");
  loadChains();
}
function closeChainsModal() {
  $("chains-modal").classList.remove("show");
}

async function loadChains() {
  const data = await safeFetch("/api/chains");
  const el = $("chains-list");
  if (!data || !data.length) {
    el.innerHTML = '<div class="empty-state-sm">No chains detected</div>';
    return;
  }
  el.innerHTML = data
    .map(
      (c) =>
        '<div class="chain-item"><div><b>' + escapeHtml(c.type) +
        '</b> <span class="tag tag-chain">' + c.score.toFixed(2) + "</span></div>" +
        '<div class="devices">' + escapeHtml(c.devices) + "</div>" +
        '<div class="text-muted" style="margin-top:4px">Events: ' +
        c.count + " | First: " + escapeHtml(c.first) + "</div></div>",
    )
    .join("");
}

// ═══════════════════════════════════════════════════════════
//  SETTINGS MODAL
// ═══════════════════════════════════════════════════════════
function openSettings() {
  $("settings-modal").classList.add("show");
  loadSettingsData();
  loadOUIStatus();
}
function closeSettings() {
  $("settings-modal").classList.remove("show");
}

async function loadSettingsData() {
  const hw = await safeFetch("/api/hardware/wifi");
  if (hw) {
    $("wifi-iface-select").innerHTML = hw
      .map(
        (a) =>
          '<option value="' + a.interface + '">' +
          a.interface + " (" + a.driver + ")" +
          (a.wifi6e ? " 6GHz" : "") + "</option>",
      )
      .join("");
  }
  const ble = await safeFetch("/api/hardware/ble");
  if (ble) {
    $("ble-iface-select").innerHTML = ble
      .map(
        (b) =>
          '<option value="' + b.name + '">' +
          b.name + " (" + b.address + ")</option>",
      )
      .join("");
  }
}

async function startMonitor() {
  const iface = $("wifi-iface-select").value;
  await safeFetch("/api/system/monitor/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ interface: iface }),
  });
}

async function stopMonitor() {
  await safeFetch("/api/system/monitor/stop", { method: "POST" });
}

async function startBLE() {
  const iface = $("ble-iface-select").value;
  await safeFetch("/api/system/ble/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ interface: iface }),
  });
}

async function stopBLE() {
  await safeFetch("/api/system/ble/stop", { method: "POST" });
}

async function toggleCM() {
  await safeFetch("/api/countermeasures/toggle", { method: "POST" });
}

async function loadOUIStatus() {
  try {
    const data = await safeFetch("/api/system/oui/status");
    if (data && data.found) {
      $("oui-info").innerHTML =
        data.loaded + " vendors loaded — <b>" + data.modified + "</b> (" + data.size_kb + " KB)";
      $("oui-load-btn").style.display = "inline-block";
    } else {
      $("oui-info").textContent = "No oui.txt — download below";
      $("oui-load-btn").style.display = "none";
    }
  } catch {
    $("oui-info").textContent = "Error checking OUI status";
  }
}

async function reloadOUI() {
  $("oui-status").textContent = "Loading...";
  const r = await safeFetch("/api/system/oui/reload", { method: "POST" });
  $("oui-status").textContent = (r && (r.message || r.error)) || "Done";
  loadOUIStatus();
}

async function downloadOUI() {
  $("oui-status").textContent = "Downloading...";
  const r = await safeFetch("/api/system/oui/download", { method: "POST" });
  $("oui-status").textContent = (r && (r.message || r.error)) || "Done";
  loadOUIStatus();
}

// ═══════════════════════════════════════════════════════════
//  ACTIONS
// ═══════════════════════════════════════════════════════════
async function clearOldData() {
  const res = await safeFetch("/api/cleanup", { method: "POST" });
  if (res && res.status === "ok") {
    console.log("[Aegis-6] Old data cleared");
  }
}

async function auth(bssid) {
  await safeFetch("/api/authorize", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ bssid }),
  });
}

async function saveNote() {
  const text = $("note-input").value.trim();
  if (!text) return;
  const operator = $("operator-name") ? $("operator-name").value : getOperatorName();
  await safeFetch("/api/notes", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ note: text, operator }),
  });
  $("note-input").value = "";
}

async function deleteNote(id) {
  const showDeleted = $("show-deleted") && $("show-deleted").checked;
  const url = showDeleted ? "/api/notes/" + id + "?purge=true" : "/api/notes/" + id;
  const res = await safeFetch(url, { method: "DELETE" });
  if (!res) return;

  // Immediate local update
  if (showDeleted) {
    // Purge — remove entirely
    notesCache = notesCache.filter((n) => n.id !== id);
  } else {
    // Soft delete — mark deleted locally
    const note = notesCache.find((n) => n.id === id);
    if (note) note.deleted = true;
  }
  renderNotes();
}

function toggleDeletedNotes() {
  const showDeleted = $("show-deleted") && $("show-deleted").checked;
  if (showDeleted) {
    safeFetch("/api/notes?all=true").then((data) => {
      notesCache = data || [];
      renderNotes();
    });
  }
  // Otherwise SSE will push the non-deleted set automatically
}

// ═══════════════════════════════════════════════════════════
//  NOTES RENDERER
// ═══════════════════════════════════════════════════════════
function renderNotes() {
  const el = $("notes-list");
  const empty = $("notes-empty");
  if (!el) return;

  const showDeleted = $("show-deleted") && $("show-deleted").checked;
  const visible = showDeleted ? notesCache : notesCache.filter((n) => !n.deleted);

  if (!visible.length) {
    el.innerHTML = "";
    if (empty) empty.style.display = "";
    return;
  }
  if (empty) empty.style.display = "none";

  el.innerHTML = visible
    .map(
      (n) =>
        '<div class="note-card' + (n.deleted ? " note-deleted" : "") + '">' +
        '<div class="note-meta">' +
        '<span class="note-time">' + new Date(n.timestamp).toLocaleString() + "</span>" +
        (n.operator ? '<span class="note-operator">&middot; ' + esc(n.operator) + "</span>" : "") +
        (n.mission ? '<span class="note-mission">&middot; ' + esc(n.mission) + "</span>" : "") +
        "</div>" +
        '<div class="note-text">' + esc(n.note) + "</div>" +
        '<button class="btn-icon note-delete" onclick="deleteNote(\'' +
        n.id + '\')" title="' +
        (n.deleted ? "Purge permanently" : "Delete (hide from reports)") + '">' +
        (n.deleted ? "&#x1F5D1;" : "&#x2715;") +
        "</button></div>",
    )
    .join("");
}

// ═══════════════════════════════════════════════════════════
//  AGENT FINDINGS RENDERER
// ═══════════════════════════════════════════════════════════
function renderAgentFindings(findings) {
  // Placeholder — render into agent panel when frontend is built
  console.log("[Aegis-6] Agent findings:", findings.length);
}

// ═══════════════════════════════════════════════════════════
//  OPERATOR NAME
// ═══════════════════════════════════════════════════════════
function getOperatorName() {
  return localStorage.getItem("aegis6_operator") || "";
}
function setOperatorName(name) {
  localStorage.setItem("aegis6_operator", name);
  // Also push to server
  safeFetch("/api/auth/set_operator", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name }),
  });
}

// ═══════════════════════════════════════════════════════════
//  DISCOVERY SCAN
// ═══════════════════════════════════════════════════════════
async function triggerDiscoveryScan() {
  const band = $("discovery-band") ? $("discovery-band").value : "all";
  const status = $("discovery-status");
  if (status) status.textContent = "Scanning...";

  const r = await safeFetch("/api/scan/discovery", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ band, dwell_ms: 200 }),
  });
  if (status) {
    status.textContent =
      r && r.status === "queued"
        ? "Discovery scan queued — check alerts for new devices."
        : "Failed to queue scan.";
  }
}

// ═══════════════════════════════════════════════════════════
//  THEME
// ═══════════════════════════════════════════════════════════
function toggleTheme() {
  const html = document.documentElement;
  const next = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
  html.setAttribute("data-theme", next);
  const icon = $("theme-icon");
  if (icon) {
    const use = icon.querySelector("use");
    if (use) use.setAttribute("href", next === "dark" ? "#i-sun" : "#i-moon");
  }
}

// ═══════════════════════════════════════════════════════════
//  MOBILE SIDEBAR
// ═══════════════════════════════════════════════════════════
function toggleMobileSidebar() {
  const sidebar = document.querySelector(".sidebar");
  const overlay = $("mobile-overlay");
  if (sidebar) sidebar.classList.toggle("mobile-open");
  if (overlay) overlay.classList.toggle("show");
}

function toggleSection(name) {
  const section = $("sidebar-" + name);
  if (section) section.classList.toggle("collapsed");
}

document.addEventListener("click", (e) => {
  if (!e.target.closest(".dropdown")) {
    document.querySelectorAll(".dropdown-menu").forEach((m) => m.classList.remove("show"));
  }
});

// ═══════════════════════════════════════════════════════════
//  RADAR
// ═══════════════════════════════════════════════════════════
async function checkRadarAvailable() {
  try {
    const r = await safeFetch("/api/btrpa/gui_url");
    const btn = $("radar-tab-btn");
    if (!btn) return;
    if (r && r.available && r.url) {
      radarAvailable = true;
      radarUrl = r.url;
      btn.style.display = "";
      btn.textContent = "BLE Radar";
      const frame = $("radar-frame");
      if (frame && !frame.src) frame.src = radarUrl;
    } else {
      btn.style.display = "";
      btn.textContent = "BLE Radar (off)";
      radarAvailable = false;
    }
  } catch {
    const btn = $("radar-tab-btn");
    if (btn) {
      btn.style.display = "";
      btn.textContent = "BLE Radar (off)";
    }
  }
}

// ═══════════════════════════════════════════════════════════
//  MAP PERIODIC UPDATE
// ═══════════════════════════════════════════════════════════
setInterval(() => {
  if ($("tab-map") && $("tab-map").classList.contains("active")) updateMapTrack();
}, 5000);

// ═══════════════════════════════════════════════════════════
//  ADDITIONAL FUNCTIONS
// ═══════════════════════════════════════════════════════════

// ── PCAP Recording ───────────────────────────────────────
async function togglePcap() {
  const btn = $("pcap-btn");
  if (!btn) return;

  if (recording) {
    await safeFetch("/api/pcap/stop", { method: "POST" });
    recording = false;
    btn.classList.remove("recording");
    btn.innerHTML = '<svg class="icon icon-sm"><use href="#i-rec"/></svg> REC';
  } else {
    const res = await safeFetch("/api/pcap/start", { method: "POST" });
    if (res && res.status === "recording") {
      recording = true;
      btn.classList.add("recording");
      btn.innerHTML = '<svg class="icon icon-sm"><use href="#i-stop"/></svg> STOP';
    }
  }
}

// ── Generate Report ──────────────────────────────────────
async function generateReport() {
  const res = await safeFetch("/api/reports/generate", { method: "POST" });
  if (res && res.status === "ok") {
    window.open("/api/reports/latest", "_blank");
  } else {
    alert((res && res.error) || "Report generation failed");
  }
}

// ── Download PCAP ────────────────────────────────────────
function downloadPcap() {
  window.location.href = "/api/export/pcap";
}

// ── Toggle Auth Filter ───────────────────────────────────
let authFilterActive = false;

function toggleAuthFilter() {
  authFilterActive = !authFilterActive;
  // Re-render WiFi table filtering authorized devices
  // The SSE devices event handler will respect this flag
}

// ── Setup Wizard ─────────────────────────────────────────
function openWizard() {
  $("wizard-modal").classList.add("show");
  wizardStep = 1;
  updateWizardStep();
  detectHardware();
}

function closeWizard() {
  $("wizard-modal").classList.remove("show");
}

function updateWizardStep() {
  document.querySelectorAll(".wizard-step").forEach((s) => s.classList.remove("active"));
  const step = document.querySelector('.wizard-step[data-step="' + wizardStep + '"]');
  if (step) step.classList.add("active");

  document.querySelectorAll(".wizard-progress .step").forEach((s, i) => {
    s.classList.remove("done", "current");
    if (i + 1 < wizardStep) s.classList.add("done");
    if (i + 1 === wizardStep) s.classList.add("current");
  });
}

function wizardNext() {
  if (wizardStep >= 3) return;
  wizardStep++;
  updateWizardStep();
  if (wizardStep === 2) loadWizardAntennas();
  if (wizardStep === 3) loadWizardSummary();
}

function wizardPrev() {
  if (wizardStep > 1) wizardStep--;
  updateWizardStep();
}

async function loadWizardAntennas() {
  const el = $("wizard-ant-list");
  if (!el) return;
  el.innerHTML = '<div class="text-muted text-sm">Loading antenna profiles...</div>';
  const profiles = await safeFetch("/api/antenna/profiles");
  if (!profiles || !profiles.length) {
    el.innerHTML = '<div class="text-muted text-sm">No antenna profiles found. Default will be used.</div>';
    return;
  }
  const active = await safeFetch("/api/antenna/active");
  const activeName = active ? active.name : "";
  let html = "";
  profiles.forEach((p) => {
    const sel = p.name === activeName ? " selected" : "";
    html +=
      '<div class="wizard-hw-item' + sel + '" onclick="selectAntenna(\'' +
      escapeHtml(p.name) + '\')" style="cursor:pointer"><span>' +
      escapeHtml(p.name) + " — " + escapeHtml(p.description || "") +
      '</span><span class="tag ' + (sel ? "tag-success" : "tag-muted") + '">' +
      (sel ? "Active" : "Select") + "</span></div>";
  });
  el.innerHTML = html;
}

async function selectAntenna(name) {
  await safeFetch("/api/antenna/set", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ profile: name }) });
  await loadWizardAntennas();
}

function loadWizardSummary() {
  const el = $("wizard-summary");
  if (!el) return;
  let html = '<div class="text-sm">';
  if (wizardHW) {
    const wifiCount = wizardHW.wifi ? wizardHW.wifi.length : 0;
    const bleCount = wizardHW.ble ? wizardHW.ble.length : 0;
    const hasGps = wizardHW.gps ? "Yes" : "No";
    html += "<p>WiFi adapters: <b>" + wifiCount + "</b></p>";
    html += "<p>BLE adapters: <b>" + bleCount + "</b></p>";
    html += "<p>GPS: <b>" + hasGps + "</b></p>";
  }
  html += "<p>Click <b>Configure</b> to auto-configure interfaces and start monitoring.</p></div>";
  el.innerHTML = html;
}

async function wizardAutoSetup() {
  const btn = $("wizard-go-btn");
  const result = $("wizard-result");
  if (btn) btn.disabled = true;
  if (result) result.innerHTML = '<div class="text-muted text-sm">Configuring...</div>';
  const data = await safeFetch("/api/hardware/auto_setup", { method: "POST" });
  if (data && data.success !== false) {
    if (result) result.innerHTML = '<div class="tag tag-success">Setup complete! Monitoring will begin shortly.</div>';
    setTimeout(closeWizard, 2000);
  } else {
    const msg = data && data.error ? data.error : "Auto-setup failed";
    if (result) result.innerHTML = '<div class="tag tag-warn">' + escapeHtml(msg) + "</div>";
  }
  if (btn) btn.disabled = false;
}

async function detectHardware() {
  const el = $("wizard-hw-list");
  if (!el) return;
  el.innerHTML = '<div class="text-muted text-sm">Detecting...</div>';
  const data = await safeFetch("/api/setup/detect");
  if (!data) {
    el.innerHTML = '<div class="text-muted text-sm">Detection failed</div>';
    return;
  }
  wizardHW = data;
  let html = "";
  if (data.wifi && data.wifi.length) {
    data.wifi.forEach((a) => {
      html +=
        '<div class="wizard-hw-item"><span>' +
        escapeHtml(a.interface) + " — " + escapeHtml(a.driver) +
        (a.wifi6e ? " (WiFi 6E)" : "") +
        "</span><span class='tag tag-success'>Found</span></div>";
    });
  } else {
    html += '<div class="wizard-hw-item"><span>No WiFi adapters</span><span class="tag tag-warn">Missing</span></div>';
  }
  if (data.ble && data.ble.length) {
    data.ble.forEach((b) => {
      html +=
        '<div class="wizard-hw-item"><span>' +
        escapeHtml(b.name) + " — " + escapeHtml(b.address) +
        "</span><span class='tag tag-success'>Found</span></div>";
    });
  } else {
    html += '<div class="wizard-hw-item"><span>No BLE adapters</span><span class="tag tag-warn">Missing</span></div>';
  }
  if (data.gps) {
    html += '<div class="wizard-hw-item"><span>GPS: ' + escapeHtml(data.gps.device || "detected") +
      "</span><span class='tag tag-success'>Found</span></div>";
  }
  el.innerHTML = html;
}

// ── Hardware Tab ─────────────────────────────────────────
async function loadHardware() {
  const adapters = $("hw-adapters");
  const antenna = $("hw-antenna");
  const gps = $("hw-gps");

  // WiFi adapters
  const wifi = await safeFetch("/api/hardware/wifi");
  if (wifi && wifi.length) {
    adapters.innerHTML = wifi
      .map(
        (a) =>
          '<div class="hw-card"><b>' + escapeHtml(a.interface) +
          "</b> — " + escapeHtml(a.driver) +
          (a.wifi6e ? ' <span class="wifi6">WiFi 6E</span>' : "") +
          '<br><span class="text-muted text-xs">PHY: ' + escapeHtml(a.phy || "—") +
          " | MAC: " + escapeHtml(a.mac || "—") + "</span></div>",
      )
      .join("");
  } else {
    adapters.innerHTML = '<div class="text-muted text-sm">No WiFi adapters detected</div>';
  }

  // Antenna profiles
  const antProfiles = await safeFetch("/api/antenna/profiles");
  if (antProfiles && antProfiles.length) {
    const activeData = await safeFetch("/api/antenna/active");
    const activeName = activeData ? activeData.name : "";
    antenna.innerHTML = antProfiles
      .map(
        (p) =>
          '<div class="ant-profile' + (p.name === activeName ? " active" : "") +
          '" onclick="setAntenna(\'' + escapeHtml(p.name) + "')\">" +
          '<div><span class="ant-name">' + escapeHtml(p.name) +
          '</span><br><span class="ant-meta">' + (p.gain_dbi || "") +
          " dBi — " + escapeHtml(p.type || p.description || "") + "</span></div>" +
          (p.name === activeName ? '<span class="tag tag-success">Active</span>' : "") +
          "</div>",
      )
      .join("");
  } else {
    antenna.innerHTML = '<div class="text-muted text-sm">No antenna profiles</div>';
  }

  // GPS
  const gpsData = await safeFetch("/api/hardware/gps");
  if (gpsData) {
    gps.innerHTML =
      "<b>Device:</b> " + escapeHtml(gpsData.device || "—") +
      "<br><b>Mode:</b> " + (gpsData.mode || "—") +
      "<br><b>Satellites:</b> " + (gpsData.satellites || "—");
  }
}

async function setAntenna(name) {
  await safeFetch("/api/antenna/set", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ profile: name }),
  });
  loadHardware();
}

// ── Radar helpers ────────────────────────────────────────
function radarFullscreen() {
  const frame = $("radar-frame");
  if (frame && frame.requestFullscreen) frame.requestFullscreen();
}

function radarStartTargeted() {
  const target = $("radar-target");
  if (!target || !target.value.trim()) return;
  const mac = target.value.trim();
  safeFetch("/api/btrpa/target", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mac }),
  });
}

// ═══════════════════════════════════════════════════════════
//  INIT
// ═══════════════════════════════════════════════════════════
connectSSE();
initChart();
checkRadarAvailable();

// Init operator name from localStorage
document.addEventListener("DOMContentLoaded", () => {
  const nameInput = $("operator-name");
  if (nameInput) nameInput.value = getOperatorName();
});

safeFetch("/api/hardware/status").then(() => {}).catch(() => {});
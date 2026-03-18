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
let meshVizAvailable = false,
  meshVizPaused = false,
  meshVizSim = null,
  meshVizTimer = null;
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

    // Filter out authorized if auth filter is active
    const filtered = authFilterActive ? devices.filter(d => !d.authorized) : devices;

    if (!filtered.length) {
      tbody.innerHTML = "";
      empty.classList.add("show");
      return;
    }
    empty.classList.remove("show");

    tbody.innerHTML = filtered
      .map(
        (d) => {
          const age = d.age_sec != null ? (d.age_sec < 60 ? Math.round(d.age_sec) + "s" : Math.round(d.age_sec / 60) + "m") : "--";
          return "<tr>" +
          '<td class="mono" style="cursor:pointer" onclick="showDeviceDetail(\'' + escapeHtml(d.bssid) + '\')">' + escapeHtml(d.bssid) + "</td>" +
          "<td>" + escapeHtml(d.ssid || "") + "</td>" +
          "<td>" + escapeHtml(d.vendor || "") + "</td>" +
          "<td>" + d.signal_dbm + "</td>" +
          "<td>" + (d.dist_ft ? d.dist_ft.toFixed(1) : "--") + "</td>" +
          "<td>" + d.channel + "</td>" +
          "<td>" + escapeHtml(d.security || "") + "</td>" +
          "<td>" + age + "</td>" +
          "<td>" + statusTag(d.anomaly_type || "STABLE", d.he_capable, "WIFI") + "</td>" +
          "<td>" +
          (d.authorized
            ? '<span class="tag tag-success">AUTH</span>'
            : '<button class="btn btn-sm btn-ghost" onclick="auth(\'' +
              d.bssid + "')\">AUTH</button>") +
          "</td></tr>";
        },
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
        const isRpa = d.is_rpa ? '<span class="tag tag-warn" style="font-size:.6rem">RPA</span> ' : "";
        return (
          "<tr>" +
          '<td class="mono">' + escapeHtml(d.mac) + "</td>" +
          "<td>" + escapeHtml(d.name || "--") + "</td>" +
          "<td>" + escapeHtml(d.vendor || "") + "</td>" +
          "<td>" + d.rssi + "</td>" +
          "<td>" + dist + "</td>" +
          "<td>" + isRpa + rpa + statusTag("BLE", false, "BLE") + "</td></tr>"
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
          '<div class="alert-item ' + alertClass(a.anomaly_type) + '" style="cursor:pointer" onclick="showAlertDetail(this)">' +
          '<div class="time">' + escapeHtml(a.timestamp) + "</div>" +
          "<b>" + escapeHtml(a.anomaly_type) + '</b> <span class="tag tag-' + (a.severity || "medium").toLowerCase() + '" style="font-size:.6rem">' + escapeHtml(a.severity || "") + "</span><br>" +
          '<small class="mono">' + escapeHtml(a.bssid) + "</small>" +
          '<div class="alert-details" style="display:none;margin-top:6px;padding:6px 8px;background:var(--bg3);border-radius:var(--radius-sm);font-size:.75rem;color:var(--muted);word-break:break-word">' +
          escapeHtml(a.details || "No additional details") +
          "</div></div>",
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
  if (name === "meshviz" && meshVizAvailable) fetchMeshVizData();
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

  const padL = 55, padR = 55, padT = 32, padB = 30;
  const gw = w - padL - padR, gh = h - padT - padB;
  const maxR = Math.max(...chartData.rssi, -30);
  const minR = Math.min(...chartData.rssi, -100);
  const maxJ = Math.max(...chartData.jitter, 20);
  const n = chartData.rssi.length;

  // Grid lines + left axis labels (RSSI)
  chartCtx.strokeStyle = "#1e293b";
  chartCtx.lineWidth = 1;
  chartCtx.fillStyle = "#94a3b8";
  chartCtx.font = "11px monospace";
  chartCtx.textAlign = "right";
  for (let i = 0; i <= 4; i++) {
    const y = padT + (gh * i) / 4;
    const val = Math.round(maxR - (maxR - minR) * (i / 4));
    chartCtx.beginPath();
    chartCtx.moveTo(padL, y);
    chartCtx.lineTo(w - padR, y);
    chartCtx.stroke();
    chartCtx.fillText(val + "", padL - 6, y + 4);
  }

  // Right axis labels (Jitter)
  chartCtx.textAlign = "left";
  for (let i = 0; i <= 4; i++) {
    const y = padT + (gh * i) / 4;
    const val = Math.round(maxJ * (1 - i / 4));
    chartCtx.fillText(val + "", w - padR + 6, y + 4);
  }

  // X axis time labels (every ~10 samples)
  chartCtx.textAlign = "center";
  chartCtx.font = "10px monospace";
  const step = Math.max(1, Math.floor(n / 6));
  for (let i = 0; i < n; i += step) {
    const x = padL + (gw * i) / (n - 1 || 1);
    const label = chartData.labels[i] || "";
    chartCtx.fillText(label.slice(-8), x, h - 6);
  }

  // RSSI line (thicker, with glow)
  chartCtx.shadowColor = "#6366f1";
  chartCtx.shadowBlur = 4;
  chartCtx.strokeStyle = "#818cf8";
  chartCtx.lineWidth = 2.5;
  chartCtx.beginPath();
  chartData.rssi.forEach((v, i) => {
    const x = padL + (gw * i) / (n - 1 || 1);
    const y = padT + gh * (1 - (v - minR) / (maxR - minR || 1));
    i === 0 ? chartCtx.moveTo(x, y) : chartCtx.lineTo(x, y);
  });
  chartCtx.stroke();
  chartCtx.shadowBlur = 0;

  // Jitter line
  chartCtx.strokeStyle = "#f87171";
  chartCtx.lineWidth = 2;
  chartCtx.setLineDash([4, 3]);
  chartCtx.beginPath();
  chartData.jitter.forEach((v, i) => {
    const x = padL + (gw * i) / (n - 1 || 1);
    const y = padT + gh * (1 - v / (maxJ || 1));
    i === 0 ? chartCtx.moveTo(x, y) : chartCtx.lineTo(x, y);
  });
  chartCtx.stroke();
  chartCtx.setLineDash([]);

  // Legend
  chartCtx.font = "12px sans-serif";
  chartCtx.fillStyle = "#818cf8";
  chartCtx.textAlign = "left";
  chartCtx.fillText("RSSI (dBm)", padL + 4, padT - 10);
  chartCtx.fillStyle = "#f87171";
  chartCtx.fillText("Jitter (ms)", padL + 110, padT - 10);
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
  const btn = event && event.target;
  if (btn) { btn.textContent = "Stopping..."; btn.disabled = true; }
  const res = await safeFetch("/api/system/monitor/stop", { method: "POST" });
  if (btn) {
    btn.textContent = res && res.status === "ok" ? "Stopped" : "Stop WiFi";
    btn.disabled = false;
    if (res && res.status === "ok") setTimeout(() => { btn.textContent = "Stop WiFi"; }, 2000);
  }
}

async function startBLE() {
  const iface = $("ble-iface-select").value;
  const btn = event && event.target;
  if (btn) { btn.textContent = "Starting..."; btn.disabled = true; }
  const res = await safeFetch("/api/system/ble/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ interface: iface }),
  });
  if (btn) {
    btn.textContent = res && res.status === "ok" ? "Started!" : "Start BLE";
    btn.disabled = false;
    if (res && res.status === "ok") setTimeout(() => { btn.textContent = "Start BLE"; }, 2000);
  }
}

async function stopBLE() {
  const btn = event && event.target;
  if (btn) { btn.textContent = "Stopping..."; btn.disabled = true; }
  const res = await safeFetch("/api/system/ble/stop", { method: "POST" });
  if (btn) {
    btn.textContent = res && res.status === "ok" ? "Stopped" : "Stop BLE";
    btn.disabled = false;
    if (res && res.status === "ok") setTimeout(() => { btn.textContent = "Stop BLE"; }, 2000);
  }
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
  const btn = event && event.target;
  const origText = btn ? btn.textContent : "";
  if (btn) { btn.textContent = "Clearing..."; btn.disabled = true; }
  const res = await safeFetch("/api/cleanup", { method: "POST" });
  if (res && res.status) {
    if (btn) { btn.textContent = "Cleared!"; btn.classList.add("btn-success"); }
    setTimeout(() => { if (btn) { btn.textContent = origText; btn.disabled = false; btn.classList.remove("btn-success"); } }, 2000);
  } else {
    if (btn) { btn.textContent = "Failed"; btn.disabled = false; }
    setTimeout(() => { if (btn) btn.textContent = origText; }, 2000);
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
//  MESH VISUALIZATION
// ═══════════════════════════════════════════════════════════
const MV_EDGE_COLORS = {oui_cluster:"#6366f1",sustained_flow:"#f59e0b",fingerprint_cluster:"#10b981",timing_chain:"#ef4444"};
const MV_SEV_COLORS = {CRITICAL:"#dc2626",HIGH:"#ef4444",MEDIUM:"#f59e0b",LOW:"#3b82f6",INFO:"#6b7280"};
const MV_SCORE_COLORS = {hidden_ssid:"#8b5cf6",wifi6_he:"#06b6d4",oui_cluster:"#6366f1",known_mesh_oui:"#4f46e5","3plus_topology":"#818cf8",vendor_ie:"#a855f7",broadcast_relay:"#f97316",dual_role:"#ef4444",sustained_flow:"#f59e0b",ie_fp_cluster:"#10b981",suspicion_bonus:"#dc2626",cross_detection:"#ec4899"};

async function checkMeshVizAvailable() {
  try {
    const r = await safeFetch("/api/mesh/viz/status");
    const btn = $("meshviz-tab-btn");
    if (!btn) return;
    btn.style.display = "";

    // Hide all states first
    const notInst = $("meshviz-not-installed");
    const disabled = $("meshviz-disabled");
    const content = $("meshviz-content");
    if (notInst) notInst.style.display = "none";
    if (disabled) disabled.style.display = "none";
    if (content) content.style.display = "none";

    if (r && r.installed && r.available) {
      // Installed + enabled
      meshVizAvailable = true;
      btn.textContent = "Mesh Viz";
      if (content) content.style.display = "block";
      if (!meshVizTimer) {
        meshVizTimer = setInterval(() => {
          const panel = $("tab-meshviz");
          if (panel && panel.classList.contains("active") && !meshVizPaused) fetchMeshVizData();
        }, 5000);
      }
    } else if (r && r.installed && !r.available) {
      // Installed but disabled — show enable button
      meshVizAvailable = false;
      btn.textContent = "Mesh Viz (off)";
      if (disabled) disabled.style.display = "flex";
    } else {
      // Not installed — show error
      meshVizAvailable = false;
      btn.textContent = "Mesh Viz (n/a)";
      if (notInst) notInst.style.display = "flex";
      const reason = $("meshviz-install-reason");
      if (r && r.reason && reason) reason.textContent = r.reason;
    }
  } catch {
    const btn = $("meshviz-tab-btn");
    if (btn) { btn.style.display = ""; btn.textContent = "Mesh Viz (n/a)"; }
  }
}

async function enableMeshViz(enabled) {
  await safeFetch("/api/mesh/viz/enable", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled }),
  });
  if (!enabled && meshVizTimer) {
    clearInterval(meshVizTimer);
    meshVizTimer = null;
  }
  await checkMeshVizAvailable();
  if (enabled) fetchMeshVizData();
}

function showMeshSubTab(id, btn) {
  document.querySelectorAll(".meshviz-subpanel").forEach(p => p.style.display = "none");
  document.querySelectorAll(".meshviz-sub").forEach(b => b.classList.remove("active"));
  const panel = $("meshviz-sub-" + id);
  if (panel) panel.style.display = "block";
  if (btn) btn.classList.add("active");
}

function toggleMeshVizPause() {
  meshVizPaused = !meshVizPaused;
  const btn = $("meshviz-pause-btn");
  btn.textContent = meshVizPaused ? "Resume" : "Pause";
  const dot = $("meshviz-dot");
  if (dot) dot.className = "dot " + (meshVizPaused ? "dot-off" : "dot-on");
  $("meshviz-poll-label").textContent = meshVizPaused ? "Paused" : "Live";
}

async function fetchMeshVizData() {
  if (!meshVizAvailable || meshVizPaused) return;
  try {
    const [topo, tl, sc] = await Promise.all([
      safeFetch("/api/mesh/viz/topology"),
      safeFetch("/api/mesh/viz/timeline"),
      safeFetch("/api/mesh/viz/scores"),
    ]);
    if (topo) renderMeshTopo(topo);
    if (tl) renderMeshTimeline(tl);
    if (sc) renderMeshScores(sc);
  } catch(e) { /* silent */ }
}

// ── Topology D3 ─────────────────────────────────────────────
function renderMeshTopo(data) {
  const svg = d3.select("#meshviz-topo-svg");
  if (!svg.node()) return;
  const w = svg.node().clientWidth, h = svg.node().clientHeight || 480;
  svg.selectAll("*").remove();
  if (!data.nodes || !data.nodes.length) {
    svg.append("text").attr("x",w/2).attr("y",h/2).attr("text-anchor","middle")
      .attr("fill","#6b7280").attr("font-size",13).text("No mesh devices detected");
    return;
  }
  const g = svg.append("g");
  svg.call(d3.zoom().scaleExtent([.2,5]).on("zoom",e=>g.attr("transform",e.transform)));

  const nodeMap = {};
  data.nodes.forEach(n => { nodeMap[n.id] = {...n, x:w/2+Math.random()*80-40, y:h/2+Math.random()*80-40}; });
  const links = (data.edges||[]).filter(e => nodeMap[e.source] && nodeMap[e.target])
    .map(e => ({source:nodeMap[e.source],target:nodeMap[e.target],type:e.type,label:e.label}));
  const nodes = Object.values(nodeMap);

  if (meshVizSim) meshVizSim.stop();
  meshVizSim = d3.forceSimulation(nodes)
    .force("link",d3.forceLink(links).id(d=>d.id).distance(120))
    .force("charge",d3.forceManyBody().strength(-300))
    .force("center",d3.forceCenter(w/2,h/2))
    .force("collision",d3.forceCollide(30));

  const link = g.selectAll(".link").data(links).join("line")
    .attr("stroke",d=>MV_EDGE_COLORS[d.type]||"#4b5563")
    .attr("stroke-width",2).attr("stroke-opacity",.6)
    .attr("stroke-dasharray",d=>d.type==="timing_chain"?"5,5":"none");

  const linkLabel = g.selectAll(".ll").data(links).join("text")
    .attr("fill","#9ca3af").attr("font-size",9).attr("text-anchor","middle")
    .text(d=>d.label||"");

  const node = g.selectAll(".node").data(nodes).join("g").style("cursor","pointer")
    .call(d3.drag()
      .on("start",(e,d)=>{if(!e.active)meshVizSim.alphaTarget(.3).restart();d.fx=d.x;d.fy=d.y;})
      .on("drag",(e,d)=>{d.fx=e.x;d.fy=e.y;})
      .on("end",(e,d)=>{if(!e.active)meshVizSim.alphaTarget(0);d.fx=null;d.fy=null;})
    );

  node.append("circle")
    .attr("r",d=>(d.indicators||[]).includes("dual_role")?16:(d.indicators||[]).length>1?14:10)
    .attr("fill",d=>{
      if(d.authorized)return"#065f46";
      if(d.suspicion&&d.suspicion.score>60)return"#dc2626";
      if(d.suspicion&&d.suspicion.score>30)return"#f59e0b";
      if(d.known_mesh)return"#7c3aed";
      return"#3b82f6";
    })
    .attr("stroke",d=>{
      if((d.indicators||[]).includes("dual_role"))return"#ef4444";
      if((d.indicators||[]).includes("broadcast_relay"))return"#f97316";
      return"#1e3a5f";
    }).attr("stroke-width",2);

  node.append("text").attr("dy",-18).attr("text-anchor","middle")
    .attr("fill","#d1d5db").attr("font-size",10)
    .text(d=>d.id.length>8?d.id.substring(9):d.id);

  node.each(function(d) {
    const el = d3.select(this);
    if((d.indicators||[]).includes("dual_role"))
      el.append("text").attr("dy",4).attr("text-anchor","middle").attr("fill","white").attr("font-size",10).text("D");
    if(d.he_capable)
      el.append("circle").attr("cx",12).attr("cy",-8).attr("r",4).attr("fill","#06b6d4");
  });

  node.on("click",(e,d)=>showMeshNodeDetail(d));

  meshVizSim.on("tick",()=>{
    link.attr("x1",d=>d.source.x).attr("y1",d=>d.source.y).attr("x2",d=>d.target.x).attr("y2",d=>d.target.y);
    linkLabel.attr("x",d=>(d.source.x+d.target.x)/2).attr("y",d=>(d.source.y+d.target.y)/2);
    node.attr("transform",d=>`translate(${d.x},${d.y})`);
  });
}

function showMeshNodeDetail(d) {
  const el = $("meshviz-node-detail");
  if (!el) return;
  let h = `<button onclick="document.getElementById('meshviz-node-detail').style.display='none'" style="position:absolute;top:4px;right:8px;background:none;border:none;color:var(--muted);cursor:pointer;font-size:1rem">&times;</button>`;
  h += `<div style="font-family:monospace;color:var(--accent);font-size:.68rem">${d.id}</div>`;
  if(d.ssid) h += `<div style="margin-top:3px;color:var(--muted)">SSID: <span style="color:var(--text)">${d.ssid}</span></div>`;
  if(d.vendor_name) h += `<div style="color:var(--muted)">Vendor: <span style="color:var(--text)">${d.vendor_name}</span></div>`;
  h += `<div style="color:var(--muted)">Signal: <span style="color:var(--text)">${d.signal_dbm||"-100"} dBm</span></div>`;
  if(d.age_sec!=null) h += `<div style="color:var(--muted)">Age: <span style="color:var(--text)">${Math.round(d.age_sec)}s</span></div>`;
  if(d.indicators&&d.indicators.length) {
    h += `<div style="margin-top:4px">${d.indicators.map(i=>`<span style="display:inline-block;padding:1px 5px;background:var(--bg3);border-radius:4px;font-size:.63rem;color:#a5b4fc;margin:1px">${i.replace(/_/g," ")}</span>`).join("")}</div>`;
  }
  if(d.suspicion) {
    h += `<div style="margin-top:6px;padding-top:4px;border-top:1px solid var(--border)"><span style="color:#ef4444;font-size:.68rem;font-weight:600">Suspicion: ${d.suspicion.score}</span>`;
    if(d.suspicion.reasons) h += `<div style="color:var(--muted);font-size:.62rem">${d.suspicion.reasons.join(", ")}</div>`;
    h += `</div>`;
  }
  if(d.detection_hits&&Object.keys(d.detection_hits).length) {
    h += `<div style="margin-top:4px;padding-top:4px;border-top:1px solid var(--border)"><span style="color:#f59e0b;font-size:.68rem;font-weight:600">Recent detections:</span>`;
    Object.keys(d.detection_hits).forEach(dt=>{h+=`<div style="color:var(--muted);font-size:.62rem">${dt}</div>`;});
    h += `</div>`;
  }
  let tags = "";
  if(d.he_capable) tags += `<span style="padding:1px 5px;background:#164e63;color:#67e8f9;border-radius:4px;font-size:.62rem">WiFi 6</span> `;
  if(d.is_hidden) tags += `<span style="padding:1px 5px;background:#581c87;color:#c084fc;border-radius:4px;font-size:.62rem">Hidden</span> `;
  if(d.authorized) tags += `<span style="padding:1px 5px;background:#14532d;color:#86efac;border-radius:4px;font-size:.62rem">Auth</span> `;
  if(tags) h += `<div style="margin-top:4px">${tags}</div>`;
  el.innerHTML = h;
  el.style.display = "block";
}

// ── Timeline ────────────────────────────────────────────────
function renderMeshTimeline(data) {
  const events = data.events || [];
  // Rate canvas
  const canvas = $("meshviz-rate-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  canvas.width = canvas.parentElement.clientWidth;
  canvas.height = 130;
  ctx.clearRect(0,0,canvas.width,canvas.height);

  if (!events.length) {
    $("meshviz-events-empty").style.display = "flex";
    $("meshviz-events-list").innerHTML = "";
    $("meshviz-ev-count").textContent = "";
    ctx.fillStyle = "#6b7280"; ctx.font = "12px sans-serif"; ctx.textAlign = "center";
    ctx.fillText("No events", canvas.width/2, 65);
    return;
  }
  $("meshviz-events-empty").style.display = "none";

  const buckets = {};
  events.forEach(e => { const m = Math.floor(e.timestamp/60)*60; buckets[m]=(buckets[m]||0)+1; });
  const keys = Object.keys(buckets).sort((a,b)=>a-b);
  const vals = keys.map(k=>buckets[k]);
  const maxV = Math.max(...vals,1);
  const barW = Math.max(2,(canvas.width-40)/keys.length-1);
  const scaleY = (canvas.height-26)/maxV;
  keys.forEach((k,i)=>{
    const x=30+i*(barW+1), h=vals[i]*scaleY;
    ctx.fillStyle="#6366f1";
    ctx.fillRect(x,canvas.height-18-h,barW,h);
  });
  ctx.fillStyle="#6b7280";ctx.font="9px monospace";ctx.textAlign="right";
  ctx.fillText(maxV,26,12);ctx.fillText("0",26,canvas.height-18);

  // Severity canvas
  const sc=$("meshviz-sev-canvas");
  if(sc){
    const sctx=sc.getContext("2d");
    sc.width=sc.parentElement.clientWidth;sc.height=90;
    sctx.clearRect(0,0,sc.width,sc.height);
    const sevC={};events.forEach(e=>{sevC[e.severity]=(sevC[e.severity]||0)+1;});
    const sKeys=Object.keys(sevC),sMax=Math.max(...Object.values(sevC),1);
    const sw=Math.min(60,(sc.width-40)/sKeys.length-10);
    sKeys.forEach((s,i)=>{
      const x=40+i*(sw+10),h=(sevC[s]/sMax)*(sc.height-28);
      sctx.fillStyle=MV_SEV_COLORS[s]||"#6b7280";
      sctx.fillRect(x,sc.height-18-h,sw,h);
      sctx.fillStyle="#9ca3af";sctx.font="9px sans-serif";sctx.textAlign="center";
      sctx.fillText(s,x+sw/2,sc.height-4);
      sctx.fillText(sevC[s],x+sw/2,sc.height-22-h);
    });
  }

  // Event list
  $("meshviz-ev-count").textContent = `(${events.length})`;
  const list = $("meshviz-events-list");
  const recent = events.slice(-50).reverse();
  list.innerHTML = recent.map(e => {
    const t = new Date(e.timestamp*1000).toLocaleTimeString();
    return `<div style="display:flex;align-items:center;gap:6px;padding:3px 0;border-bottom:1px solid var(--border)">
      <span style="width:65px;color:var(--muted);flex-shrink:0">${t}</span>
      <span style="width:52px;text-align:center;border-radius:4px;padding:1px 3px;font-weight:600;flex-shrink:0;font-size:.63rem;background:${MV_SEV_COLORS[e.severity]||"#6b7280"}22;color:${MV_SEV_COLORS[e.severity]||"#6b7280"}">${e.severity}</span>
      <span style="width:90px;color:var(--accent);font-family:monospace;flex-shrink:0;overflow:hidden;text-overflow:ellipsis">${e.type}</span>
      <span style="width:120px;font-family:monospace;color:var(--muted);flex-shrink:0">${e.bssid}</span>
      <span style="color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${e.details||""}</span>
    </div>`;
  }).join("");
}

// ── Scoring ─────────────────────────────────────────────────
function renderMeshScores(data) {
  const devs = data.devices || [];
  const el = $("meshviz-scores-list"), empty = $("meshviz-scores-empty");
  if (!el) return;
  if (!devs.length) { el.innerHTML=""; if(empty)empty.style.display="flex"; return; }
  if(empty) empty.style.display="none";

  el.innerHTML = devs.map(d => {
    const pct = Math.min(100,(d.total_score/(d.threshold*2))*100);
    const trig = d.triggered;
    const entries = Object.entries(d.breakdown||{}).sort((a,b)=>b[1]-a[1]);
    const stacked = entries.map(([r,p])=>`<div style="width:${(p/d.total_score)*100}%;height:100%;background:${MV_SCORE_COLORS[r]||"#6b7280"}" title="${r}: +${p}"></div>`).join("");
    const rows = entries.map(([r,p])=>`<div style="display:flex;justify-content:space-between;align-items:center;background:var(--bg3);padding:3px 8px;border-radius:4px;margin:2px 0;font-size:.68rem"><div><span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${MV_SCORE_COLORS[r]||"#6b7280"};margin-right:5px"></span>${r.replace(/_/g," ")}</div><span style="font-family:monospace">+${p}</span></div>`).join("");
    let suspHtml = "";
    if(d.suspicion) suspHtml = `<div style="margin-top:4px;color:#ef4444;font-size:.68rem">Suspicion (${d.suspicion.score}): ${(d.suspicion.reasons||[]).join(", ")}</div>`;

    return `<div style="background:var(--bg2);border:1px solid ${trig?"#991b1b":"var(--border)"};border-radius:var(--radius-sm);padding:10px 14px;margin-bottom:6px;cursor:pointer" onclick="this.classList.toggle('expanded');this.querySelector('.mv-bd').style.display=this.classList.contains('expanded')?'block':'none'">
      <div style="display:flex;align-items:center;justify-content:space-between">
        <div style="display:flex;align-items:center;gap:6px">
          <span class="dot ${trig?"dot-danger":"dot-warn"}" style="width:8px;height:8px"></span>
          <span style="font-family:monospace;font-size:.78rem">${d.mac}</span>
          ${d.vendor?`<span style="font-size:.68rem;color:var(--muted)">${d.vendor}</span>`:""}
          ${d.known_mesh?`<span style="padding:1px 5px;background:#581c87;color:#c084fc;border-radius:4px;font-size:.62rem">Known Mesh</span>`:""}
        </div>
        <div style="display:flex;align-items:center;gap:4px">
          <span style="font-size:1rem;font-weight:700;color:${trig?"#ef4444":"#f59e0b"}">${d.total_score}</span>
          <span style="font-size:.68rem;color:var(--muted)">/ ${d.threshold}</span>
        </div>
      </div>
      <div style="height:5px;background:var(--bg3);border-radius:3px;margin-top:6px;overflow:hidden"><div style="height:100%;border-radius:3px;width:${pct}%;background:${trig?"#dc2626":"#f59e0b"}"></div></div>
      <div class="mv-bd" style="display:none;margin-top:8px">
        <div style="font-size:.68rem;color:var(--muted);font-weight:500;margin-bottom:3px">Score Breakdown</div>
        ${rows}
        <div style="display:flex;height:10px;border-radius:5px;overflow:hidden;margin-top:4px">${stacked}</div>
        ${suspHtml}
      </div>
    </div>`;
  }).join("");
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
    btn.innerHTML = '<svg class="icon icon-sm"><use href="#i-rec"/></svg> REC PCAP';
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

async function toggleAuthFilter() {
  const res = await safeFetch("/api/auth_filter/toggle", { method: "POST" });
  if (res) {
    authFilterActive = !!res.ignore_authorized;
    const btn = $("auth-filter-btn");
    if (btn) {
      btn.textContent = authFilterActive ? "Show Auth" : "Hide Auth";
      btn.classList.toggle("active", authFilterActive);
    }
  }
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
//  ALERT & DEVICE DETAIL VIEWS
// ═══════════════════════════════════════════════════════════
function showAlertDetail(el) {
  const detail = el.querySelector(".alert-details");
  if (detail) detail.style.display = detail.style.display === "none" ? "block" : "none";
}

async function showDeviceDetail(bssid) {
  // Fetch signals + alerts for this device
  const [signals, alerts, ruleHits] = await Promise.all([
    safeFetch("/api/signals"),
    safeFetch("/api/alerts"),
    safeFetch("/api/rules/hits"),
  ]);

  const devSignals = (signals || []).filter(s => s.bssid === bssid).slice(0, 20);
  const devAlerts = (alerts || []).filter(a => a.bssid === bssid).slice(0, 20);
  const devHits = (ruleHits || []).filter(h => h.bssid === bssid).slice(0, 20);

  let html = '<div style="position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,.6);z-index:1000;display:flex;align-items:center;justify-content:center" onclick="if(event.target===this)this.remove()">';
  html += '<div style="background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);padding:20px;max-width:700px;width:90%;max-height:80vh;overflow-y:auto">';
  html += '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">';
  html += '<h3 style="margin:0;font-family:monospace;color:var(--accent)">' + escapeHtml(bssid) + '</h3>';
  html += '<button onclick="this.closest(\'div[style*=fixed]\').remove()" style="background:none;border:none;color:var(--muted);font-size:1.2rem;cursor:pointer">&times;</button></div>';

  // Alerts section
  html += '<div style="margin-bottom:12px"><h4 style="color:var(--muted);font-size:.8rem;margin:0 0 6px">ALERTS (' + devAlerts.length + ')</h4>';
  if (devAlerts.length) {
    devAlerts.forEach(a => {
      html += '<div style="padding:4px 8px;border-left:3px solid ' + (MV_SEV_COLORS[a.severity] || "#6b7280") + ';margin-bottom:4px;background:var(--bg3);border-radius:0 4px 4px 0">';
      html += '<span style="color:var(--muted);font-size:.7rem">' + escapeHtml(a.timestamp) + '</span> ';
      html += '<b style="color:var(--text)">' + escapeHtml(a.anomaly_type) + '</b>';
      if (a.details) html += '<div style="color:var(--muted);font-size:.72rem;margin-top:2px">' + escapeHtml(a.details) + '</div>';
      html += '</div>';
    });
  } else html += '<div style="color:var(--muted);font-size:.75rem">No alerts for this device</div>';
  html += '</div>';

  // Rule hits section
  html += '<div style="margin-bottom:12px"><h4 style="color:var(--muted);font-size:.8rem;margin:0 0 6px">RULE HITS (' + devHits.length + ')</h4>';
  if (devHits.length) {
    devHits.forEach(h => {
      html += '<div style="padding:4px 8px;background:var(--bg3);border-radius:4px;margin-bottom:3px">';
      html += '<span style="color:var(--accent);font-size:.72rem">' + escapeHtml(h.rule_name) + '</span> ';
      html += '<span class="tag tag-' + (h.severity || "medium").toLowerCase() + '" style="font-size:.58rem">' + escapeHtml(h.severity) + '</span>';
      html += '<div style="color:var(--muted);font-size:.68rem">' + escapeHtml(h.details || "") + '</div></div>';
    });
  } else html += '<div style="color:var(--muted);font-size:.75rem">No rule hits</div>';
  html += '</div>';

  // Recent signals
  html += '<div><h4 style="color:var(--muted);font-size:.8rem;margin:0 0 6px">RECENT SIGNALS (' + devSignals.length + ')</h4>';
  if (devSignals.length) {
    html += '<div style="max-height:200px;overflow-y:auto">';
    devSignals.forEach(s => {
      html += '<div style="display:flex;gap:8px;padding:2px 0;border-bottom:1px solid var(--border);font-size:.7rem">';
      html += '<span style="color:var(--muted);width:80px;flex-shrink:0">' + escapeHtml((s.timestamp || "").split(" ").pop()) + '</span>';
      html += '<span style="width:50px">' + (s.signal_dbm || "--") + ' dBm</span>';
      html += '<span style="width:40px">ch' + (s.channel || "--") + '</span>';
      html += '<span style="color:var(--muted)">' + escapeHtml(s.anomaly_type || "STABLE") + '</span></div>';
    });
    html += '</div>';
  } else html += '<div style="color:var(--muted);font-size:.75rem">No recent signals</div>';
  html += '</div></div></div>';

  const overlay = document.createElement("div");
  overlay.innerHTML = html;
  document.body.appendChild(overlay.firstElementChild);
}

// ═══════════════════════════════════════════════════════════
//  OUI SEARCH
// ═══════════════════════════════════════════════════════════
async function searchOUI() {
  const input = $("oui-search-input");
  if (!input) return;
  const query = input.value.trim().toUpperCase();
  if (!query || query.length < 3) return;
  const resultEl = $("oui-search-results");
  if (!resultEl) return;

  // Search in current WiFi devices
  const devices = await safeFetch("/api/devices");
  const alerts = await safeFetch("/api/alerts");
  const matched = (devices || []).filter(d =>
    (d.bssid || "").toUpperCase().startsWith(query) ||
    (d.vendor || "").toUpperCase().includes(query)
  );
  const matchedAlerts = (alerts || []).filter(a =>
    (a.bssid || "").toUpperCase().startsWith(query)
  );

  let html = '<div style="font-size:.75rem;color:var(--muted);margin-bottom:4px">' + matched.length + ' devices, ' + matchedAlerts.length + ' alerts matching "' + escapeHtml(query) + '"</div>';
  if (matched.length) {
    matched.forEach(d => {
      html += '<div style="padding:4px 8px;background:var(--bg3);border-radius:4px;margin:2px 0;cursor:pointer" onclick="showDeviceDetail(\'' + escapeHtml(d.bssid) + '\')">';
      html += '<span class="mono" style="color:var(--accent)">' + escapeHtml(d.bssid) + '</span> ';
      html += '<span style="color:var(--muted)">' + escapeHtml(d.vendor || "") + '</span> ';
      html += escapeHtml(d.ssid || "") + '</div>';
    });
  }
  resultEl.innerHTML = html;
}

// ═══════════════════════════════════════════════════════════
//  CUSTOM DEVICE NAMES
// ═══════════════════════════════════════════════════════════
let customDeviceNames = JSON.parse(localStorage.getItem("aegis6_device_names") || "{}");

function setDeviceName(mac, name) {
  if (name) {
    customDeviceNames[mac] = name;
  } else {
    delete customDeviceNames[mac];
  }
  localStorage.setItem("aegis6_device_names", JSON.stringify(customDeviceNames));
}

function getDeviceName(mac) {
  return customDeviceNames[mac] || "";
}

// ═══════════════════════════════════════════════════════════
//  INIT
// ═══════════════════════════════════════════════════════════
connectSSE();
initChart();
checkRadarAvailable();
checkMeshVizAvailable();

// Init operator name from localStorage
document.addEventListener("DOMContentLoaded", () => {
  const nameInput = $("operator-name");
  if (nameInput) nameInput.value = getOperatorName();
});

safeFetch("/api/hardware/status").then(() => {}).catch(() => {});
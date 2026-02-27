/* ═══════════════════════════════════════════════════════════
   Aegis-6 Dashboard — app.js
   Real-time updates via Server-Sent Events (SSE)
   ═══════════════════════════════════════════════════════════ */

// ── State ──
let recording = false;
let currentRuleFilter = "ALL";
let rulesCache = [];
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
let evtSource = null;

function connectSSE() {
  if (evtSource) {
    evtSource.close();
  }
  evtSource = new EventSource("/api/stream");

  evtSource.onopen = () => {
    setDot("ws-dot", true);
    console.log("[Aegis-6] SSE connected");
  };

  evtSource.onerror = (e) => {
    setDot("ws-dot", false);
    console.warn("[Aegis-6] SSE error — reconnecting...");
    if (evtSource.readyState === EventSource.CLOSED) {
      setTimeout(connectSSE, 3000);
    }
  };

  evtSource.addEventListener("status", (e) => {
    handleStatus(JSON.parse(e.data));
  });

  evtSource.addEventListener("devices", (e) => {
    handleDevices(JSON.parse(e.data));
  });

  evtSource.addEventListener("ble_devices", (e) => {
    handleBLE(JSON.parse(e.data));
  });

  evtSource.addEventListener("alerts", (e) => {
    handleAlerts(JSON.parse(e.data));
  });

  evtSource.addEventListener("signals", (e) => {
    handleSignals(JSON.parse(e.data));
  });

  evtSource.addEventListener("probes", (e) => {
    handleProbes(JSON.parse(e.data));
  });

  evtSource.addEventListener("services", (e) => {
    handleServices(JSON.parse(e.data));
  });
}

connectSSE();

// ═══════════════════════════════════════════════════════════
//  HELPERS
// ═══════════════════════════════════════════════════════════
function $(id) {
  return document.getElementById(id);
}

function setDot(id, on) {
  const el = $(id);
  if (el) el.className = "dot " + (on ? "dot-green" : "dot-red");
}

function escapeHtml(s) {
  if (!s) return "";
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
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
    type.includes("EVIL") ||
    type.includes("KARMA") ||
    type.includes("DEAUTH")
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
  if (
    type.includes("EVIL") ||
    type.includes("KARMA") ||
    type.includes("DEAUTH")
  )
    return "";
  return "warn";
}

// ═══════════════════════════════════════════════════════════
//  SSE EVENT HANDLERS
// ═══════════════════════════════════════════════════════════

// ── System Status ──
function handleStatus(stats) {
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
}

// ── WiFi Devices ──
function handleDevices(devices) {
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
        '<td class="mono">' +
        escapeHtml(d.bssid) +
        "</td>" +
        "<td>" +
        escapeHtml(d.ssid || "") +
        "</td>" +
        "<td>" +
        escapeHtml(d.vendor) +
        "</td>" +
        "<td>" +
        d.signal_dbm +
        "</td>" +
        "<td>" +
        (d.dist_ft ? d.dist_ft.toFixed(1) : "--") +
        "</td>" +
        "<td>" +
        d.channel +
        "</td>" +
        "<td>" +
        escapeHtml(d.security || "") +
        "</td>" +
        "<td>" +
        statusTag(d.anomaly_type || "STABLE", d.he_capable, "WIFI") +
        "</td>" +
        "<td>" +
        (d.authorized
          ? '<span class="tag tag-success">AUTH</span>'
          : '<button class="btn btn-sm btn-ghost" onclick="auth(\'' +
            d.bssid +
            "')\">AUTH</button>") +
        "</td></tr>",
    )
    .join("");
}

// ── BLE Devices ──
function handleBLE(devs) {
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
          escapeHtml(d.resolved_identity) +
          '">IRK</span> '
        : "";
      return (
        "<tr>" +
        '<td class="mono">' +
        escapeHtml(d.mac) +
        "</td>" +
        "<td>" +
        escapeHtml(d.name || "--") +
        "</td>" +
        "<td>" +
        escapeHtml(d.vendor || "") +
        "</td>" +
        "<td>" +
        d.rssi +
        "</td>" +
        "<td>" +
        dist +
        "</td>" +
        "<td>" +
        rpa +
        statusTag("BLE", false, "BLE") +
        "</td></tr>"
      );
    })
    .join("");
}

// ── Alerts ──
function handleAlerts(alerts) {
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
        '<div class="alert-item ' +
        alertClass(a.anomaly_type) +
        '">' +
        '<div class="time">' +
        escapeHtml(a.timestamp) +
        "</div>" +
        "<b>" +
        escapeHtml(a.anomaly_type) +
        "</b><br>" +
        '<small class="mono">' +
        escapeHtml(a.bssid) +
        "</small>" +
        (a.details
          ? '<br><span class="text-muted">' + escapeHtml(a.details) + "</span>"
          : "") +
        "</div>",
    )
    .join("");
}

// ── Signals (chart) ──
function handleSignals(data) {
  if (!data) return;
  chartData.labels = data.slice(0, 50).map((s) => {
    const t = s.timestamp || "";
    return t.split(" ").pop() || "";
  });
  chartData.rssi = data.slice(0, 50).map((s) => s.signal_dbm || -100);
  chartData.jitter = data.slice(0, 50).map((s) => s.jitter_ms || 0);
  if ($("tab-chart").classList.contains("active")) drawChart();
}

// ── Probes ──
function handleProbes(probes) {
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
        '<span class="mono">' +
        escapeHtml(p.client) +
        "</span><br>" +
        '<span class="text-muted">' +
        p.ssids.map(escapeHtml).join(", ") +
        "</span></div>",
    )
    .join("");
}

// ── Services ──
function handleServices(svcData) {
  renderServiceStatus(svcData);
}

// ── Rules (on-demand via REST) ──
function handleRules(data) {
  if (!data) return;
  rulesCache = data.rules || [];
  $("rules-total").textContent = data.total_rules;
  $("rules-active").textContent = data.enabled_rules;
  const total = Object.values(data.trigger_counts || {}).reduce(
    (a, b) => a + b,
    0,
  );
  $("rules-triggers").textContent = total;
  renderRules();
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
          '<span class="svc-dot ' +
          st +
          '"></span>' +
          '<span class="svc-name">' +
          escapeHtml(name) +
          "</span>" +
          '<span class="svc-badge ' +
          st +
          '">' +
          st +
          "</span></div>"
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
      degraded.length +
      " subsystem" +
      (degraded.length > 1 ? "s" : "") +
      " limited";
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
  document
    .querySelectorAll(".tab-panel")
    .forEach((p) => p.classList.remove("active"));
  document
    .querySelectorAll(".tab-btn")
    .forEach((b) => b.classList.remove("active"));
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
  chartCtx = $("chart").getContext("2d");
}

function drawChart() {
  if (!chartCtx || !chartData.labels.length) return;
  const c = $("chart");
  const w = (c.width = c.parentElement.offsetWidth - 16);
  const h = (c.height = c.parentElement.offsetHeight - 16);
  chartCtx.clearRect(0, 0, w, h);

  const pad = 40,
    gw = w - pad * 2,
    gh = h - pad * 2;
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
  if (trackPoints.length)
    mapInst.setView(trackPoints[trackPoints.length - 1], 17);
}
function mapClearTrack() {
  trackPoints = [];
  if (trackLine) trackLine.setLatLngs([]);
}
function mapToggleAlerts() {
  showAlertMarkers = !showAlertMarkers;
  if (alertLayerGroup) {
    showAlertMarkers
      ? alertLayerGroup.addTo(mapInst)
      : alertLayerGroup.remove();
  }
}

// ═══════════════════════════════════════════════════════════
//  RULES MODAL
// ═══════════════════════════════════════════════════════════
async function openRulesModal() {
  $("rules-modal").classList.add("show");
  const data = await safeFetch("/api/rules");
  if (data) handleRules(data);
}
function closeRulesModal() {
  $("rules-modal").classList.remove("show");
}

function filterRules(cat, evt) {
  currentRuleFilter = cat;
  document
    .querySelectorAll(".cat-btn")
    .forEach((b) => b.classList.remove("active"));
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
    el.innerHTML =
      '<div class="empty-state-sm">No rules in this category</div>';
    return;
  }

  el.innerHTML = filtered
    .map(
      (r) =>
        '<div class="rule-item' +
        (r.enabled ? "" : " disabled") +
        '">' +
        '<div class="rule-info">' +
        '<div class="rule-name">' +
        escapeHtml(r.name) +
        "</div>" +
        '<div class="rule-meta">' +
        '<span class="sev-badge sev-' +
        r.severity +
        '">' +
        r.severity +
        "</span>" +
        "<span>" +
        r.category +
        "</span>" +
        "<span>" +
        r.score_points +
        "pts</span>" +
        "<span>CD:" +
        r.cooldown_sec +
        "s</span>" +
        '<span style="color:var(--accent)">×' +
        r.triggers +
        "</span>" +
        "</div></div>" +
        '<div><button class="btn btn-sm ' +
        (r.enabled ? "btn-accent" : "btn-ghost") +
        '" onclick="toggleRule(\'' +
        r.id +
        "')\">" +
        (r.enabled ? "ON" : "OFF") +
        "</button></div></div>",
    )
    .join("");
}

async function toggleRule(ruleId) {
  const res = await safeFetch("/api/rules/" + ruleId + "/toggle", {
    method: "POST",
  });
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
        '<div class="chain-item"><div><b>' +
        escapeHtml(c.type) +
        '</b> <span class="tag tag-chain">' +
        c.score.toFixed(2) +
        "</span></div>" +
        '<div class="devices">' +
        escapeHtml(c.devices) +
        "</div>" +
        '<div class="text-muted" style="margin-top:4px">Events: ' +
        c.count +
        " | First: " +
        escapeHtml(c.first) +
        "</div></div>",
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
          '<option value="' +
          a.interface +
          '">' +
          a.interface +
          " (" +
          a.driver +
          ")" +
          (a.wifi6e ? " 6GHz" : "") +
          "</option>",
      )
      .join("");
  }
  const ble = await safeFetch("/api/hardware/ble");
  if (ble) {
    $("ble-iface-select").innerHTML = ble
      .map(
        (b) =>
          '<option value="' +
          b.name +
          '">' +
          b.name +
          " (" +
          b.address +
          ")</option>",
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
        data.loaded +
        " vendors loaded — " +
        "<b>" +
        data.modified +
        "</b> (" +
        data.size_kb +
        " KB)";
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
//  WIZARD
// ═══════════════════════════════════════════════════════════
async function openWizard() {
  $("wizard-modal").classList.add("show");
  wizardStep = 1;
  updateWizardProgress();
  document
    .querySelectorAll(".wizard-step")
    .forEach((s) => s.classList.remove("active"));
  $("wiz-step-1").classList.add("active");
  try {
    wizardHW = await safeFetch("/api/hardware/status");
    renderWizardHW();
  } catch (e) {
    $("wiz-hw-list").innerHTML =
      '<div class="text-muted">Detection failed</div>';
  }
}
function closeWizard() {
  $("wizard-modal").classList.remove("show");
}

function wizardNext(step) {
  wizardStep = step;
  updateWizardProgress();
  document
    .querySelectorAll(".wizard-step")
    .forEach((s) => s.classList.remove("active"));
  $("wiz-step-" + step).classList.add("active");
  if (step === 2) renderWizardAntenna();
  if (step === 3) renderWizardSummary();
}

function updateWizardProgress() {
  for (let i = 1; i <= 3; i++) {
    const el = $("wiz-p" + i);
    el.className =
      "step" +
      (i < wizardStep ? " done" : "") +
      (i === wizardStep ? " current" : "");
  }
}

function renderWizardHW() {
  if (!wizardHW) return;
  let html = "";
  (wizardHW.wifi_adapters || []).forEach((a) => {
    const ok = a.supports_monitor;
    html +=
      '<div class="wizard-hw-item"><span>📡 ' +
      a.interface +
      ' <span class="text-muted">(' +
      a.driver +
      ")" +
      (a.wifi6e ? " 6GHz" : "") +
      "</span></span>" +
      '<span class="tag ' +
      (ok ? "tag-success" : "tag-warn") +
      '">' +
      (ok ? "✓ Monitor" : "⚠ No Monitor") +
      "</span></div>";
  });
  (wizardHW.ble_interfaces || []).forEach((b) => {
    html +=
      '<div class="wizard-hw-item"><span>📡 ' +
      b.name +
      ' <span class="text-muted">(' +
      b.address +
      ")</span></span>" +
      '<span class="tag ' +
      (b.status === "up" ? "tag-success" : "tag-warn") +
      '">' +
      (b.status === "up" ? "✓ UP" : "⚠ DOWN") +
      "</span></div>";
  });
  $("wiz-hw-list").innerHTML =
    html || '<div class="text-muted">No hardware detected</div>';
}

async function renderWizardAntenna() {
  try {
    const profiles = await safeFetch("/api/antenna/profiles");
    if (!profiles) return;
    $("wiz-ant-list").innerHTML = profiles
      .map(
        (p) =>
          '<div class="ant-profile' +
          (p.active ? " active" : "") +
          '" onclick="wizSetAnt(\'' +
          p.id +
          "')\">" +
          "<div><div class='ant-name'>" +
          escapeHtml(p.name) +
          "</div>" +
          "<div class='ant-meta'>" +
          p.type +
          " | " +
          p.gain_dbi +
          " dBi</div></div>" +
          "<div>" +
          (p.active ? '<span class="tag tag-success">SELECTED</span>' : "") +
          "</div></div>",
      )
      .join("");
  } catch {}
}

async function wizSetAnt(id) {
  await safeFetch("/api/antenna/set", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ profile: id }),
  });
  renderWizardAntenna();
}

function renderWizardSummary() {
  if (!wizardHW) return;
  const rec = wizardHW.recommendations || {};
  let html = "<b>Auto-configuration will:</b><br>";
  html +=
    "• Enable monitor mode on <b>" +
    (rec.primary_wifi || "best adapter") +
    "</b><br>";
  if (rec.secondary_wifi)
    html += "• Enable 6GHz on <b>" + rec.secondary_wifi + "</b><br>";
  if (rec.ble) html += "• Activate BLE on <b>" + rec.ble + "</b><br>";
  html += "• Start channel hopping and packet capture<br>";
  html += "• Begin GPS tracking (if available)";
  $("wiz-summary").innerHTML = html;
  $("wiz-result").innerHTML = "";
}

async function wizardAutoSetup() {
  const btn = $("wiz-go-btn");
  btn.disabled = true;
  btn.textContent = "Configuring...";
  try {
    const res = await safeFetch("/api/hardware/auto_setup", { method: "POST" });
    let html = '<div style="margin-top:8px">';
    (res.steps || []).forEach((s) => {
      const ok = s.status === "ok";
      html +=
        '<div class="text-sm" style="margin-bottom:4px">' +
        (ok
          ? '<span style="color:var(--success)">✓</span>'
          : '<span style="color:var(--danger)">✗</span>') +
        " " +
        escapeHtml(s.message) +
        "</div>";
    });
    if (res.success) {
      html +=
        '<div class="mt-16" style="color:var(--success);font-weight:600">✓ Setup complete!</div>';
      html +=
        '<div class="mt-8" style="text-align:right"><button class="btn" onclick="closeWizard()">Close</button></div>';
    } else {
      html +=
        '<div class="mt-16" style="color:var(--warn)">⚠ Partial setup — check hardware</div>';
      btn.disabled = false;
      btn.textContent = "⚡ Retry";
    }
    html += "</div>";
    $("wiz-result").innerHTML = html;
  } catch (e) {
    $("wiz-result").innerHTML =
      '<div style="color:var(--danger)">Error: ' + e.message + "</div>";
    btn.disabled = false;
    btn.textContent = "⚡ Retry";
  }
}

// ═══════════════════════════════════════════════════════════
//  CONTROLS
// ═══════════════════════════════════════════════════════════
async function saveNote() {
  const n = $("note-input").value;
  if (!n) return;
  await fetch("/api/mission_log", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ note: n }),
  });
  $("note-input").value = "";
}

async function togglePcap() {
  recording = !recording;
  const btn = $("pcap-btn");
  if (recording) {
    await fetch("/api/pcap/start", { method: "POST" });
    btn.className = "btn btn-sm btn-rec recording";
    btn.innerHTML = "⏹ STOP";
  } else {
    await fetch("/api/pcap/stop", { method: "POST" });
    btn.className = "btn btn-sm btn-rec";
    btn.innerHTML = "⏺ REC";
  }
}

async function toggleAuthFilter() {
  const r = await safeFetch("/api/auth_filter/toggle", { method: "POST" });
  if (r) alert("Auth filter: " + (r.ignore_authorized ? "ON" : "OFF"));
}

async function auth(bssid) {
  await fetch("/api/authorize", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ bssid: bssid }),
  });
}

async function downloadPcap() {
  window.location.href = "/api/export/pcap";
}

async function generateReport() {
  try {
    const r = await fetch("/api/reports/generate", { method: "POST" });
    const data = await r.json();
    if (data.path) {
      alert("Report saved: " + data.path);
    } else {
      alert("Report error: " + (data.error || "unknown"));
    }
  } catch (e) {
    alert("Report failed: " + e.message);
  }
}

// ── Hardware tab ──
async function loadHardware() {
  try {
    const hw = await safeFetch("/api/hardware/status");
    if (!hw) return;

    let aHtml = "";
    (hw.wifi_adapters || []).forEach((a) => {
      aHtml +=
        '<div class="hw-card">' +
        '<div style="display:flex;justify-content:space-between;align-items:center">' +
        "<b>" +
        escapeHtml(a.interface) +
        "</b>" +
        '<span class="tag ' +
        (a.supports_monitor ? "tag-success" : "tag-warn") +
        '">' +
        (a.supports_monitor ? "Monitor OK" : "No Monitor") +
        "</span></div>" +
        '<div class="text-muted text-xs mt-4">Driver: ' +
        escapeHtml(a.driver) +
        (a.wifi6e ? " | 6GHz capable" : "") +
        "</div></div>";
    });
    $("hw-adapters").innerHTML =
      aHtml || '<div class="text-muted">No adapters detected</div>';

    const profiles = hw.antenna_profiles || [];
    let antHtml = "";
    profiles.forEach((p) => {
      antHtml +=
        '<div class="ant-profile' +
        (p.active ? " active" : "") +
        '" onclick="setAntenna(\'' +
        p.id +
        "')\">" +
        "<div><div class='ant-name'>" +
        escapeHtml(p.name) +
        "</div>" +
        "<div class='ant-meta'>" +
        p.type +
        " | " +
        p.gain_dbi +
        " dBi | Jitter: " +
        p.jitter_threshold +
        "</div></div>" +
        "<div>" +
        (p.active
          ? '<span class="tag tag-success">ACTIVE</span>'
          : '<span class="tag tag-info">Select</span>') +
        "</div></div>";
    });
    $("hw-antenna").innerHTML =
      antHtml || '<div class="text-muted">No profiles</div>';

    const active = profiles.find((p) => p.active);
    if (active)
      $("ant-status").textContent =
        active.name + " (" + active.gain_dbi + "dBi)";

    const gps = hw.gps || {};
    $("hw-gps").innerHTML =
      '<div class="text-sm"><b>Backend:</b> ' +
      (gps.backend || "none") +
      (gps.device ? " | <b>Device:</b> " + gps.device : "") +
      (gps.baud_rate ? " | <b>Baud:</b> " + gps.baud_rate : "") +
      "</div>";
  } catch (e) {
    console.error("Hardware load error:", e);
  }
}

async function setAntenna(profileId) {
  await safeFetch("/api/antenna/set", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ profile: profileId }),
  });
  loadHardware();
}

async function triggerDiscoveryScan() {
  const band = document.getElementById("discovery-band").value;
  const status = document.getElementById("discovery-status");
  status.textContent = "Scanning...";

  try {
    const r = await safeFetch("/api/scan/discovery", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ band, dwell_ms: 200 }),
    });
    status.textContent =
      r.status === "queued"
        ? "Discovery scan queued — check alerts for new devices."
        : "Failed to queue scan.";
  } catch (e) {
    status.textContent = "Error: " + e.message;
  }

  setTimeout(async () => {
    try {
      const s = await safeFetch("/api/scan/discovery/status");
      if (s && s.seconds_ago !== null) {
        status.textContent = `Last scan: ${Math.round(s.seconds_ago)}s ago`;
      }
    } catch {}
  }, 10000);
}

// ═══════════════════════════════════════════════════════════
//  SIDEBAR SECTIONS
// ═══════════════════════════════════════════════════════════
function toggleSection(name) {
  const section = $("sidebar-" + name);
  if (section) section.classList.toggle("collapsed");
}

// ═══════════════════════════════════════════════════════════
//  DROPDOWN
// ═══════════════════════════════════════════════════════════
function toggleDropdown(id) {
  const menu = $(id);
  menu.classList.toggle("show");
}

// ═══════════════════════════════════════════════════════════
//  THEME
// ═══════════════════════════════════════════════════════════
function toggleTheme() {
  const html = document.documentElement;
  const current = html.getAttribute("data-theme") || "dark";
  const next = current === "dark" ? "light" : "dark";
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

document.addEventListener("click", (e) => {
  if (!e.target.closest(".dropdown")) {
    document
      .querySelectorAll(".dropdown-menu")
      .forEach((m) => m.classList.remove("show"));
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
  if ($("tab-map").classList.contains("active")) updateMapTrack();
}, 5000);

// ═══════════════════════════════════════════════════════════
//  INIT
// ═══════════════════════════════════════════════════════════
initChart();
checkRadarAvailable();

safeFetch("/api/hardware/status")
  .then((hw) => {
    // No blocking GPS modal in the new design
  })
  .catch(() => {});
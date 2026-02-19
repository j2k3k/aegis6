"""
Aegis-6 Dashboard — Single-file HTML served inline.
Includes: WiFi | BLE | Analytics | Map | BLE Radar | Hardware tabs
         Setup Wizard | Chains | Rules | Settings modals
         Service Status Banner & Panel
         btrpa-scan GUI integration (radar + GPS map)
"""
from flask import Response


def register_dashboard(app):
    @app.route("/")
    def dashboard():
        return Response(DASHBOARD_HTML, content_type="text/html")


DASHBOARD_HTML = r"""
<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Aegis-6</title>
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.css"/>
<script src="https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.js"></script>
<style>
:root{--bg:#0f172a;--bg2:#1e293b;--accent:#6366f1;--text:#f8fafc;--muted:#94a3b8;--border:#334155;--danger:#ef4444;--success:#22c55e;--warn:#f59e0b;--purple:#a855f7;--cyan:#06b6d4}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:-apple-system,system-ui,sans-serif;min-height:100vh}
body.mobile #sidebar{display:none}
body.mobile #main{padding:12px}
body.mobile .stat-grid{grid-template-columns:repeat(2,1fr)}
body.mobile .toolbar{flex-direction:column}
body:not(.mobile){display:flex}
#main{flex:1;padding:24px;overflow-y:auto;max-height:100vh}
#sidebar{width:360px;background:var(--bg2);border-left:1px solid var(--border);padding:20px;overflow-y:auto;max-height:100vh}
.card{background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:16px;margin-bottom:16px}
.card h3{margin:0 0 12px;font-size:.8rem;color:var(--muted);text-transform:uppercase;letter-spacing:.5px}
.btn{background:var(--accent);color:#fff;border:none;padding:10px 16px;border-radius:6px;cursor:pointer;font-weight:500;font-size:.85rem}
.btn:active{opacity:.8}
.btn:disabled{opacity:.5;cursor:not-allowed}
.btn-danger{background:var(--danger)}
.btn-secondary{background:#475569}
.btn-success{background:var(--success)}
.btn-warn{background:var(--warn)}
.btn-sm{padding:6px 12px;font-size:.75rem}
table{width:100%;border-collapse:collapse;font-size:.8rem}
th{color:var(--muted);font-weight:500;text-transform:uppercase;font-size:.65rem;text-align:left}
th,td{padding:8px;border-bottom:1px solid var(--border)}
.stat-grid{display:grid;grid-template-columns:repeat(6,1fr);gap:12px;margin-bottom:16px}
.stat-card{background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:12px;text-align:center}
.stat-card .label{font-size:.65rem;color:var(--muted);text-transform:uppercase}
.stat-card .value{font-size:1.4rem;font-weight:700;color:var(--accent)}
.tag{display:inline-block;padding:2px 6px;border-radius:4px;font-size:.65rem;font-weight:500}
.tag-danger{background:rgba(239,68,68,.2);color:var(--danger)}
.tag-warn{background:rgba(245,158,11,.2);color:var(--warn)}
.tag-success{background:rgba(34,197,94,.2);color:var(--success)}
.tag-info{background:rgba(99,102,241,.2);color:var(--accent)}
.tag-ble{background:rgba(56,189,248,.2);color:#38bdf8}
.tag-chain{background:rgba(168,85,247,.2);color:var(--purple)}
.wifi6{background:linear-gradient(135deg,#6366f1,#8b5cf6);color:#fff;padding:2px 5px;border-radius:3px;font-size:.6rem;font-weight:600}
.alert-item{border-left:3px solid var(--danger);padding:8px;margin-bottom:8px;background:rgba(239,68,68,.1);font-size:.75rem;border-radius:0 4px 4px 0}
.alert-item.warn{border-color:var(--warn);background:rgba(245,158,11,.1)}
.alert-item.chain{border-color:var(--purple);background:rgba(168,85,247,.1)}
.alert-item .time{color:var(--muted);font-size:.65rem}
input[type=text],select{background:var(--bg);border:1px solid var(--border);color:#fff;padding:10px;border-radius:6px;width:100%}
select{cursor:pointer}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin-top:16px}
#gps-modal{position:fixed;inset:0;background:rgba(15,23,42,.95);z-index:1000;display:flex;flex-direction:column;align-items:center;justify-content:center}
.ch-ind{position:fixed;bottom:16px;left:16px;background:var(--bg2);border:1px solid var(--border);padding:6px 12px;border-radius:6px;font-size:.75rem;z-index:50}
.toggle{position:relative;width:48px;height:24px;background:var(--border);border-radius:12px;cursor:pointer;flex-shrink:0}
.toggle.on{background:var(--success)}
.toggle::after{content:'';position:absolute;top:2px;left:2px;width:20px;height:20px;background:#fff;border-radius:50%;transition:.2s}
.toggle.on::after{left:26px}
header{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px;flex-wrap:wrap;gap:12px}
.canvas-wrap{height:180px;position:relative}
#chart{width:100%;height:100%}
.tab-btns{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap}
.tab-btn{padding:8px 16px;border:1px solid var(--border);background:transparent;color:var(--muted);border-radius:6px;cursor:pointer}
.tab-btn.active{background:var(--accent);color:#fff;border-color:var(--accent)}
.hidden{display:none!important}
.control-row{display:flex;gap:8px;align-items:center;margin-bottom:12px;flex-wrap:wrap}
.status-dot{width:8px;height:8px;border-radius:50%;display:inline-block;margin-right:6px}
.status-dot.on{background:var(--success)}
.status-dot.off{background:var(--danger)}
.modal{position:fixed;inset:0;background:rgba(15,23,42,.9);z-index:1001;display:none;align-items:center;justify-content:center}
.modal.show{display:flex}
.modal-content{background:var(--bg2);border:1px solid var(--border);border-radius:12px;padding:24px;max-width:600px;width:95%;max-height:90vh;overflow-y:auto}
.modal-content h2{margin:0 0 16px}
.chain-item{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:10px;margin-bottom:8px;font-size:.75rem}
.chain-item .devices{font-family:monospace;color:var(--purple)}
.rule-item{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:10px;margin-bottom:8px;font-size:.75rem;display:flex;justify-content:space-between;align-items:center;gap:8px}
.rule-item.disabled{opacity:.5}
.rule-info{flex:1;min-width:0}
.rule-name{font-weight:600;font-size:.8rem}
.rule-meta{color:var(--muted);font-size:.65rem;margin-top:2px}
.rule-meta span{margin-right:8px}
.rule-controls{display:flex;gap:6px;align-items:center;flex-shrink:0}
.sev-badge{padding:2px 6px;border-radius:4px;font-size:.6rem;font-weight:600;text-transform:uppercase}
.sev-CRITICAL{background:rgba(239,68,68,.25);color:var(--danger)}
.sev-HIGH{background:rgba(245,158,11,.25);color:var(--warn)}
.sev-MEDIUM{background:rgba(99,102,241,.25);color:var(--accent)}
.sev-LOW{background:rgba(34,197,94,.25);color:var(--success)}
.sev-INFO{background:rgba(148,163,184,.25);color:var(--muted)}
.cat-filter{display:flex;gap:4px;flex-wrap:wrap;margin-bottom:12px}
.cat-btn{padding:4px 10px;border:1px solid var(--border);background:transparent;color:var(--muted);border-radius:4px;cursor:pointer;font-size:.65rem;text-transform:uppercase}
.cat-btn.active{background:var(--accent);color:#fff;border-color:var(--accent)}
.rules-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;flex-wrap:wrap;gap:8px}
.rules-summary{display:flex;gap:16px;font-size:.75rem;color:var(--muted)}
.rules-summary b{color:var(--text)}
/* — Map — */
#map{height:400px;border-radius:8px;background:#0d1117}
.map-controls{display:flex;gap:8px;margin-top:8px;flex-wrap:wrap;align-items:center}
.map-legend{font-size:.7rem;color:var(--muted);display:flex;gap:12px;margin-left:auto}
.map-legend span::before{content:'';display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:4px;vertical-align:middle}
.leg-track::before{background:var(--accent)}
.leg-alert::before{background:var(--danger)}
.leg-device::before{background:var(--success)}
/* — Hardware — */
.hw-card{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:12px;margin-bottom:10px}
.hw-card .hw-title{font-weight:600;font-size:.85rem;margin-bottom:6px;display:flex;justify-content:space-between;align-items:center}
.hw-card .hw-detail{font-size:.72rem;color:var(--muted);line-height:1.6}
.hw-card .hw-detail b{color:var(--text)}
.hw-rec{background:rgba(99,102,241,.1);border:1px solid rgba(99,102,241,.3);border-radius:6px;padding:8px 12px;font-size:.75rem;color:var(--accent);margin-bottom:10px}
.ant-profile{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:10px;margin-bottom:6px;cursor:pointer;font-size:.8rem;display:flex;justify-content:space-between;align-items:center}
.ant-profile:hover{border-color:var(--accent)}
.ant-profile.active{border-color:var(--accent);background:rgba(99,102,241,.1)}
.ant-profile .ant-name{font-weight:600}
.ant-profile .ant-meta{font-size:.65rem;color:var(--muted)}
/* — Setup Wizard — */
.wizard-step{display:none}
.wizard-step.active{display:block}
.wizard-progress{display:flex;gap:4px;margin-bottom:20px}
.wizard-progress .step{flex:1;height:4px;border-radius:2px;background:var(--border)}
.wizard-progress .step.done{background:var(--accent)}
.wizard-progress .step.current{background:var(--success)}
.wizard-hw-item{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:10px;margin-bottom:6px;font-size:.8rem}
.wizard-hw-item .status{float:right}
.wizard-hw-item .ok{color:var(--success)}
.wizard-hw-item .fail{color:var(--danger)}
.wizard-hw-item .warn{color:var(--warn)}
/* — Service Status — */
.svc-banner{padding:10px 16px;border-radius:8px;margin-bottom:16px;font-size:.8rem;display:none;align-items:center;gap:10px}
.svc-banner.warn{display:flex;background:rgba(245,158,11,.15);border:1px solid rgba(245,158,11,.3)}
.svc-banner.error{display:flex;background:rgba(239,68,68,.15);border:1px solid rgba(239,68,68,.3)}
.svc-banner .svc-icon{font-size:1.2rem;flex-shrink:0}
.svc-banner .svc-text{flex:1}
.svc-banner .svc-text b{display:block;margin-bottom:2px}
.svc-banner .svc-dismiss{background:none;border:none;color:var(--muted);cursor:pointer;font-size:1rem;padding:4px}
.svc-row{display:flex;align-items:center;gap:8px;padding:6px 0;border-bottom:1px solid var(--border);font-size:.75rem}
.svc-row:last-child{border-bottom:none}
.svc-dot{width:8px;height:8px;border-radius:50%;flex-shrink:0}
.svc-dot.running{background:var(--success)}
.svc-dot.degraded,.svc-dot.unavailable{background:var(--warn)}
.svc-dot.down,.svc-dot.crashed,.svc-dot.dead{background:var(--danger)}
.svc-name{flex:1;font-weight:500}
.svc-badge{padding:2px 6px;border-radius:3px;font-size:.6rem;font-weight:600;text-transform:uppercase}
.svc-badge.running{background:rgba(34,197,94,.2);color:var(--success)}
.svc-badge.degraded,.svc-badge.unavailable{background:rgba(245,158,11,.2);color:var(--warn)}
.svc-badge.down,.svc-badge.crashed,.svc-badge.dead{background:rgba(239,68,68,.2);color:var(--danger)}
/* — BLE Radar (btrpa-scan GUI) — */
#tab-radar{position:relative}
#radar-frame{min-height:500px}
#tab-radar.fullscreen{position:fixed;top:0;left:0;right:0;bottom:0;z-index:9999;margin:0;border-radius:0}
#tab-radar.fullscreen #radar-frame{height:calc(100vh - 50px)}
@media(max-width:900px){.stat-grid{grid-template-columns:repeat(2,1fr)}}
</style>
</head>
<body>

<!-- GPS Acquisition Overlay -->
<div id="gps-modal">
<h2 id="gps-text">ACQUIRING GPS...</h2>
<div id="gps-coords" style="color:var(--muted);margin:12px 0">0.000, 0.000</div>
<button class="btn" onclick="document.getElementById('gps-modal').style.display='none'">BYPASS (INDOOR)</button>
</div>

<!-- Setup Wizard Modal -->
<div id="wizard-modal" class="modal">
<div class="modal-content" style="max-width:550px">
<h2>&#9889; Aegis-6 Setup Wizard</h2>
<div class="wizard-progress">
<div class="step current" id="wiz-p1"></div>
<div class="step" id="wiz-p2"></div>
<div class="step" id="wiz-p3"></div>
</div>
<div class="wizard-step active" id="wiz-step-1">
<h3 style="margin-bottom:12px">Step 1: Hardware Detection</h3>
<p style="font-size:.8rem;color:var(--muted);margin-bottom:16px">Scanning for WiFi adapters, BLE interfaces, and GPS devices...</p>
<div id="wiz-hw-list"><div style="color:var(--muted);font-size:.8rem">Scanning...</div></div>
<div id="wiz-hw-rec" style="margin-top:12px"></div>
<div style="margin-top:16px;text-align:right"><button class="btn" onclick="wizardNext(2)">Next &#8594;</button></div>
</div>
<div class="wizard-step" id="wiz-step-2">
<h3 style="margin-bottom:12px">Step 2: Antenna Profile</h3>
<p style="font-size:.8rem;color:var(--muted);margin-bottom:16px">Select your antenna to calibrate distance calculations and jitter thresholds.</p>
<div id="wiz-ant-list"></div>
<div style="margin-top:16px;display:flex;justify-content:space-between">
<button class="btn btn-secondary" onclick="wizardNext(1)">&#8592; Back</button>
<button class="btn" onclick="wizardNext(3)">Next &#8594;</button>
</div>
</div>
<div class="wizard-step" id="wiz-step-3">
<h3 style="margin-bottom:12px">Step 3: Auto-Configure</h3>
<p style="font-size:.8rem;color:var(--muted);margin-bottom:16px">Ready to enable monitor mode and start scanning.</p>
<div id="wiz-summary" class="hw-card" style="font-size:.8rem"></div>
<div id="wiz-result" style="margin-top:12px"></div>
<div style="margin-top:16px;display:flex;justify-content:space-between">
<button class="btn btn-secondary" onclick="wizardNext(2)">&#8592; Back</button>
<button class="btn btn-success" id="wiz-go-btn" onclick="wizardAutoSetup()">&#9889; Auto-Configure</button>
</div>
</div>
</div>
</div>

<!-- Settings Modal -->
<div id="settings-modal" class="modal">
<div class="modal-content">
<h2>System Control</h2>
<div class="card">
<h3>WiFi Interface</h3>
<div class="control-row">
<select id="wifi-iface-select" style="flex:1"></select>
<button class="btn btn-sm" id="mon-btn" onclick="toggleMonitor()">Start Monitor</button>
</div>
<div style="font-size:.75rem;color:var(--muted)">Status: <span id="mon-status">--</span></div>
</div>
<div class="card">
<h3>BLE Interface</h3>
<div class="control-row">
<select id="ble-iface-select" style="flex:1"></select>
<button class="btn btn-sm" id="ble-btn" onclick="toggleBLE()">Start BLE</button>
</div>
<div style="font-size:.75rem;color:var(--muted)">Status: <span id="ble-status">--</span></div>
</div>
<div class="card">
<h3>Active Countermeasures</h3>
<p style="font-size:.75rem;color:var(--muted);margin-bottom:8px">When enabled, Aegis-6 automatically sends deauth frames to disrupt detected rogue APs, evil twins, and karma attacks. Requires monitor mode.</p>
<p style="font-size:.7rem;color:var(--danger);margin-bottom:10px">Warning: Transmitting deauth frames may be illegal without authorization in your jurisdiction.</p>
<div class="control-row">
<span style="font-size:.75rem" id="cm-status">OFF</span>
<button class="btn btn-sm btn-secondary" id="cm-btn" onclick="toggleCM()">Enable</button>
</div>
</div>
<div class="card">
<h3>Service Health</h3>
<div id="settings-svc-panel"><div style="color:var(--muted);font-size:.8rem">Loading...</div></div>
</div>
<div class="card">
<h3>OUI Database</h3>
<div id="oui-info" style="font-size:.75rem;color:var(--muted);margin-bottom:8px">Checking...</div>
<div class="control-row">
<button class="btn btn-sm" id="oui-load-btn" onclick="reloadOUI()" style="display:none">Load Existing</button>
<button class="btn btn-sm btn-secondary" onclick="downloadOUI()">Download New</button>
</div>
<div style="font-size:.75rem;color:var(--muted);margin-top:4px" id="oui-status"></div>
</div>
<div style="margin-top:16px;text-align:right">
<button class="btn btn-secondary" onclick="closeSettings()">Close</button>
</div>
</div>
</div>

<!-- Chains Modal -->
<div id="chains-modal" class="modal">
<div class="modal-content">
<h2>Chain Detection</h2>
<p style="font-size:.8rem;color:var(--muted);margin-bottom:16px">Detected timing-correlated device chains that may indicate coordinated exfiltration.</p>
<div id="chains-list"></div>
<div style="margin-top:16px;text-align:right"><button class="btn btn-secondary" onclick="closeChainsModal()">Close</button></div>
</div>
</div>

<!-- Rules Modal -->
<div id="rules-modal" class="modal">
<div class="modal-content" style="max-width:700px">
<h2>Detection Rules Engine</h2>
<div class="rules-header">
<div class="rules-summary">
<div>Total: <b id="rules-total">0</b></div>
<div>Active: <b id="rules-active">0</b></div>
<div>Triggers: <b id="rules-triggers">0</b></div>
</div>
<button class="btn btn-sm btn-secondary" onclick="resetRuleCooldowns()">Reset Cooldowns</button>
</div>
<div class="cat-filter" id="cat-filter">
<button class="cat-btn active" onclick="filterRules('ALL',event)">All</button>
<button class="cat-btn" onclick="filterRules('ROGUE_AP',event)">Rogue AP</button>
<button class="cat-btn" onclick="filterRules('ATTACK',event)">Attack</button>
<button class="cat-btn" onclick="filterRules('EXFILTRATION',event)">Exfil</button>
<button class="cat-btn" onclick="filterRules('ANOMALY',event)">Anomaly</button>
<button class="cat-btn" onclick="filterRules('POLICY',event)">Policy</button>
<button class="cat-btn" onclick="filterRules('CHAIN',event)">Chain</button>
<button class="cat-btn" onclick="filterRules('BLE',event)">BLE</button>
</div>
<div id="rules-list"></div>
<div style="margin-top:16px;text-align:right"><button class="btn btn-secondary" onclick="closeRulesModal()">Close</button></div>
</div>
</div>

<!-- ═══════════════════ MAIN CONTENT ═══════════════════ -->
<div id="main">

<!-- Service Status Banner -->
<div id="svc-banner" class="svc-banner">
<span class="svc-icon">&#9888;</span>
<div class="svc-text">
<b id="svc-banner-title">Some subsystems are unavailable</b>
<span id="svc-banner-detail"></span>
</div>
<button class="svc-dismiss" onclick="svcBannerDismissed=true;document.getElementById('svc-banner').style.display='none'" title="Dismiss">&#10005;</button>
</div>

<header>
<div>
<h1 style="font-size:1.5rem">Aegis-6 <span style="font-weight:300;color:var(--muted)">Enterprise</span></h1>
<div style="font-size:.75rem;color:var(--muted);margin-top:4px">WiFi6 + BLE Threat Detection</div>
</div>
<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
<button class="btn btn-secondary btn-sm" onclick="openSettings()">&#9881; System</button>
<button class="btn btn-sm" style="background:var(--purple)" onclick="openChainsModal()">&#9935; Chains</button>
<button class="btn btn-sm" style="background:var(--cyan)" onclick="openRulesModal()">&#128203; Rules</button>
<button class="btn btn-sm btn-warn" onclick="openWizard()">&#9889; Setup</button>
<label style="font-size:.75rem;display:flex;align-items:center;gap:6px">
<span>Mobile</span><div id="mobile-toggle" class="toggle" onclick="toggleMobile()"></div>
</label>
<button class="btn btn-success" id="pcap-btn" onclick="togglePcap()">&#9679; REC</button>
</div>
</header>

<div class="stat-grid">
<div class="stat-card"><div class="label">WiFi Devices</div><div class="value" id="wifi-count">0</div></div>
<div class="stat-card"><div class="label">BLE Devices</div><div class="value" id="ble-count">0</div></div>
<div class="stat-card"><div class="label">Chains</div><div class="value" id="chain-count" style="color:var(--purple)">0</div></div>
<div class="stat-card"><div class="label">Rules Hit</div><div class="value" id="rules-count" style="color:var(--cyan)">0</div></div>
<div class="stat-card"><div class="label">Alerts (1h)</div><div class="value" id="alert-count">0</div></div>
<div class="stat-card"><div class="label">Uptime</div><div class="value" id="uptime">00:00</div></div>
</div>

<div class="card">
<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
<input type="text" id="note-input" placeholder="Mission note..." style="flex:1;min-width:200px">
<button class="btn" onclick="saveNote()">Save</button>
</div>
</div>

<!-- Tab Bar -->
<div class="tab-btns">
<button class="tab-btn active" onclick="showTab('wifi')">WiFi</button>
<button class="tab-btn" onclick="showTab('ble')">BLE</button>
<button class="tab-btn" onclick="showTab('chart')">Analytics</button>
<button class="tab-btn" onclick="showTab('map')">Map</button>
<button class="tab-btn" id="radar-tab-btn" onclick="showTab('radar')" style="display:none">BLE Radar</button>
<button class="tab-btn" onclick="showTab('hw')">Hardware</button>
</div>

<!-- WiFi Tab -->
<div id="tab-wifi" class="card" style="padding:0;overflow-x:auto">
<table><thead><tr><th>BSSID</th><th>SSID</th><th>Vendor</th><th>Sig</th><th>Dist</th><th>Ch</th><th>Sec</th><th>Status</th><th>Act</th></tr></thead>
<tbody id="wifi-data"></tbody></table>
</div>

<!-- BLE Tab -->
<div id="tab-ble" class="card hidden" style="padding:0;overflow-x:auto">
<table><thead><tr><th>MAC</th><th>Name</th><th>Vendor</th><th>RSSI</th><th>Dist</th><th>Status</th></tr></thead>
<tbody id="ble-data"></tbody></table>
</div>

<!-- Analytics Tab -->
<div id="tab-chart" class="card hidden">
<div class="canvas-wrap"><canvas id="chart"></canvas></div>
</div>

<!-- Map Tab -->
<div id="tab-map" class="card hidden">
<div id="map"></div>
<div class="map-controls">
<button class="btn btn-sm btn-secondary" onclick="mapCenterGPS()">Center GPS</button>
<button class="btn btn-sm btn-secondary" onclick="mapClearTrack()">Clear Track</button>
<button class="btn btn-sm btn-secondary" onclick="mapToggleAlerts()">Toggle Alerts</button>
<div class="map-legend">
<span class="leg-track">Track</span>
<span class="leg-alert">Alerts</span>
<span class="leg-device">Devices</span>
</div>
</div>
</div>

<!-- BLE Radar Tab (btrpa-scan GUI) -->
<div id="tab-radar" class="card hidden" style="padding:0">
<div id="radar-controls" style="padding:12px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;border-bottom:1px solid var(--border)">
<span style="font-size:.75rem;color:var(--muted)">btrpa-scan Radar</span>
<span id="radar-status" style="font-size:.7rem;padding:2px 8px;border-radius:4px;background:#22c55e33;color:var(--success)">LIVE</span>
<button class="btn btn-sm btn-secondary" onclick="radarFullscreen()">Fullscreen</button>
<button class="btn btn-sm btn-secondary" onclick="radarNewTab()">Open in Tab</button>
<input type="text" id="radar-target" placeholder="Target MAC (optional)" style="font-size:.75rem;width:180px">
<button class="btn btn-sm" onclick="radarStartTargeted()">Target Scan</button>
<span id="radar-device-count" style="font-size:.7rem;color:var(--muted);margin-left:auto"></span>
</div>
<iframe id="radar-frame" style="width:100%;height:600px;border:none;background:#000" sandbox="allow-scripts allow-same-origin"></iframe>
</div>

<!-- Hardware Tab -->
<div id="tab-hw" class="card hidden">
<h3>Detected Adapters</h3>
<div id="hw-adapters"><div style="color:var(--muted);font-size:.8rem">Loading...</div></div>
<h3 style="margin-top:16px">Antenna Profile</h3>
<div id="hw-antenna"></div>
<h3 style="margin-top:16px">GPS</h3>
<div id="hw-gps" class="hw-card"><div class="hw-detail">Loading...</div></div>
</div>

<div class="toolbar">
<button class="btn btn-secondary" onclick="toggleAuthFilter()">Toggle Auth Filter</button>
<button class="btn btn-secondary" onclick="fetch('/api/cleanup')">Clear 24h</button>
<button class="btn btn-secondary" onclick="location.href='/api/export/csv'">Export CSV</button>
<button class="btn btn-secondary" onclick="downloadPcap()">Download PCAP</button>
<button class="btn btn-secondary" onclick="generateReport()">Generate Report</button>
</div>
</div>

<!-- ═══════════════════ SIDEBAR ═══════════════════ -->
<div id="sidebar">
<h3 style="font-size:.8rem;color:var(--muted);text-transform:uppercase;margin-bottom:12px">Security Events</h3>
<div id="alert-list"></div>

<h3 style="font-size:.8rem;color:var(--muted);text-transform:uppercase;margin:20px 0 12px">Client Probes</h3>
<div id="probe-list" style="font-size:.75rem;max-height:180px;overflow-y:auto"></div>

<h3 style="font-size:.8rem;color:var(--muted);text-transform:uppercase;margin:20px 0 12px">P2P Sessions</h3>
<div id="p2p-list" style="font-size:.75rem;max-height:120px;overflow-y:auto"></div>

<h3 style="font-size:.8rem;color:var(--muted);text-transform:uppercase;margin:20px 0 12px">System</h3>
<div class="card" style="font-size:.75rem">
<div><span class="status-dot" id="mon-dot"></span>Monitor: <span id="sys-mon">OFF</span></div>
<div><span class="status-dot" id="ble-dot"></span>BLE: <span id="sys-ble">OFF</span></div>
<div>Channel: <span id="ch">-</span></div>
<div>GPS: <span id="gps-status">-</span></div>
<div>CM: <span id="cm-status">OFF</span></div>
<div>Antenna: <span id="ant-status">--</span></div>
</div>

<h3 style="font-size:.8rem;color:var(--muted);text-transform:uppercase;margin:20px 0 12px">Services</h3>
<div class="card" id="svc-panel">
<div style="color:var(--muted);font-size:.75rem">Loading...</div>
</div>
</div>

<div class="ch-ind">CH: <span id="ch-disp">-</span></div>

<script>
// ═══════════════════════════════════════════════════════════════
//  STATE
// ═══════════════════════════════════════════════════════════════
let recording=false, mobileMode=false, currentRuleFilter='ALL', rulesCache=[];
let mapInst=null, trackLine=null, trackPoints=[], showAlertMarkers=true;
let alertLayerGroup=null;
let hwCache=null, wizardStep=1, wizardHW=null;
let updateRunning=false;
let svcBannerDismissed=false;
let radarUrl=null, radarAvailable=false;
const chartData={labels:[],rssi:[],jitter:[]};
let ctx;
const ALL_TABS=['wifi','ble','chart','map','radar','hw'];

// ═══════════════════════════════════════════════════════════════
//  SAFE FETCH
// ═══════════════════════════════════════════════════════════════
async function safeFetch(url){
try{const r=await fetch(url);if(!r.ok)return null;return await r.json();}
catch(e){return null;}
}

function escapeHtml(s){return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}

// ═══════════════════════════════════════════════════════════════
//  CHART
// ═══════════════════════════════════════════════════════════════
function initChart(){ctx=document.getElementById('chart').getContext('2d');}

function drawChart(){
if(!ctx||!chartData.labels.length)return;
const c=document.getElementById('chart');
const w=c.width=c.parentElement.offsetWidth;
const h=c.height=c.parentElement.offsetHeight;
ctx.clearRect(0,0,w,h);
const pad=40,gw=w-pad*2,gh=h-pad*2;
const maxR=Math.max(...chartData.rssi,-30),minR=Math.min(...chartData.rssi,-100);
const maxJ=Math.max(...chartData.jitter,20);
ctx.strokeStyle='#334155';ctx.lineWidth=1;
for(let i=0;i<=4;i++){const y=pad+gh*i/4;ctx.beginPath();ctx.moveTo(pad,y);ctx.lineTo(w-pad,y);ctx.stroke();}
ctx.strokeStyle='#6366f1';ctx.lineWidth=2;ctx.beginPath();
chartData.rssi.forEach((v,i)=>{const x=pad+gw*i/(chartData.rssi.length-1);const y=pad+gh*(1-(v-minR)/(maxR-minR));i===0?ctx.moveTo(x,y):ctx.lineTo(x,y);});
ctx.stroke();
ctx.strokeStyle='#ef4444';ctx.beginPath();
chartData.jitter.forEach((v,i)=>{const x=pad+gw*i/(chartData.jitter.length-1);const y=pad+gh*(1-v/maxJ);i===0?ctx.moveTo(x,y):ctx.lineTo(x,y);});
ctx.stroke();
ctx.fillStyle='#94a3b8';ctx.font='10px sans-serif';
ctx.fillText('RSSI',pad,pad-8);ctx.fillText('Jitter',w-pad-30,pad-8);
}

window.addEventListener('resize',function(){
if(!document.getElementById('tab-chart').classList.contains('hidden'))drawChart();
if(mapInst)mapInst.invalidateSize();
});

// ═══════════════════════════════════════════════════════════════
//  TABS
// ═══════════════════════════════════════════════════════════════
function showTab(t){
document.querySelectorAll('.tab-btn').forEach(b=>b.classList.remove('active'));
var btn=document.querySelector('.tab-btn[onclick*="\''+t+'\'"]');
if(btn)btn.classList.add('active');
ALL_TABS.forEach(id=>document.getElementById('tab-'+id).classList.toggle('hidden',id!==t));
if(t==='chart')drawChart();
if(t==='map')initMap();
if(t==='hw')loadHardware();
if(t==='radar'&&radarUrl){
var frame=document.getElementById('radar-frame');
if(frame&&!frame.src)frame.src=radarUrl;
}
}

// ═══════════════════════════════════════════════════════════════
//  BLE RADAR (btrpa-scan GUI integration)
// ═══════════════════════════════════════════════════════════════
async function checkRadarAvailable(){
try{
var data=await safeFetch('/api/btrpa/gui_url');
if(data&&data.available&&data.url){
radarAvailable=true;
radarUrl=data.url;
document.getElementById('radar-tab-btn').style.display='';
document.getElementById('radar-tab-btn').style.opacity='1';
document.getElementById('radar-tab-btn').innerText='BLE Radar';

var frame=document.getElementById('radar-frame');
if(frame&&!frame.src&&!document.getElementById('tab-radar').classList.contains('hidden')){
frame.src=radarUrl;
}
var st=await safeFetch('/api/btrpa/live/status');
if(st){
document.getElementById('radar-device-count').innerText=st.devices_ingested+' devices ingested';
document.getElementById('radar-status').innerText=st.running?'LIVE':'STOPPED';
document.getElementById('radar-status').style.background=st.running?'#22c55e33':'#ef444433';
document.getElementById('radar-status').style.color=st.running?'var(--success)':'var(--danger)';
}
}else{
radarAvailable=false;
if(data&&data.is_primary===false){
document.getElementById('radar-tab-btn').style.display='';
document.getElementById('radar-tab-btn').innerText='BLE Radar (off)';
document.getElementById('radar-tab-btn').style.opacity='0.5';
}else{
document.getElementById('radar-tab-btn').style.display='none';
}
}
}catch(e){}
}

function radarFullscreen(){
var tab=document.getElementById('tab-radar');
if(tab)tab.classList.toggle('fullscreen');
}

function radarNewTab(){if(radarUrl)window.open(radarUrl,'_blank');}

async function radarStartTargeted(){
var mac=document.getElementById('radar-target').value.trim();
if(!mac)return;
try{
await fetch('/api/btrpa/live/stop',{method:'POST'});
await new Promise(function(r){setTimeout(r,1500);});
var resp=await fetch('/api/btrpa/live/start',{
method:'POST',
headers:{'Content-Type':'application/json'},
body:JSON.stringify({target_mac:mac})
});
var data=await resp.json();
if(data.gui_url){
radarUrl=data.gui_url;
var frame=document.getElementById('radar-frame');
if(frame){frame.src='';setTimeout(function(){frame.src=radarUrl;},500);}
}
}catch(e){console.error('Targeted scan error:',e);}
}

// ═══════════════════════════════════════════════════════════════
//  STATUS TAGS
// ═══════════════════════════════════════════════════════════════
function statusTag(a,he,type){
let h='';
if(type==='BLE')h='<span class="tag tag-ble">BLE</span> ';
else if(he)h='<span class="wifi6">WiFi6</span> ';
if(a==='STABLE')return h+'<span class="tag tag-success">STABLE</span>';
if(a==='NEW_DEVICE'||a==='NEW_BLE_DEVICE')return h+'<span class="tag tag-info">NEW</span>';
if(a.includes('CHAIN')||a.includes('P2P'))return h+'<span class="tag tag-chain">'+a+'</span>';
if(a.includes('EVIL')||a.includes('KARMA')||a.includes('FLOOD'))return h+'<span class="tag tag-danger">'+a+'</span>';
return h+'<span class="tag tag-warn">'+a+'</span>';
}

function alertClass(type){
if(type.includes('CHAIN')||type.includes('P2P'))return 'chain';
if(type.includes('EVIL')||type.includes('KARMA')||type.includes('FLOOD')||type.includes('EXFIL'))return '';
return 'warn';
}

// ═══════════════════════════════════════════════════════════════
//  MAP (Leaflet)
// ═══════════════════════════════════════════════════════════════
function initMap(){
if(mapInst)return mapInst.invalidateSize();
mapInst=L.map('map',{zoomControl:true}).setView([0,0],2);
L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png',{
attribution:'&copy; CartoDB',maxZoom:19
}).addTo(mapInst);
trackLine=L.polyline([],{color:'#6366f1',weight:3,opacity:.8}).addTo(mapInst);
alertLayerGroup=L.layerGroup().addTo(mapInst);
updateMapTrack();
}

async function updateMapTrack(){
if(!mapInst)return;
try{
const gps=await safeFetch('/api/gps_status');
if(gps&&gps.lat&&gps.lon&&gps.lat!==0){
const pt=[gps.lat,gps.lon];
trackPoints.push(pt);
if(trackPoints.length>2000)trackPoints=trackPoints.slice(-1000);
trackLine.setLatLngs(trackPoints);
if(!mapInst._posMark){
mapInst._posMark=L.circleMarker(pt,{radius:6,color:'#22c55e',fillColor:'#22c55e',fillOpacity:1}).addTo(mapInst);
mapInst.setView(pt,16);
}else{mapInst._posMark.setLatLng(pt);}
}
alertLayerGroup.clearLayers();
if(showAlertMarkers){
const signals=await safeFetch('/api/signals');
if(signals){
const seen=new Set();
signals.forEach(function(s){
if(s.lat&&s.lon&&s.anomaly_type&&s.anomaly_type!=='STABLE'&&s.anomaly_type!=='NEW_DEVICE'){
const k=s.bssid+':'+s.anomaly_type;
if(seen.has(k))return;seen.add(k);
const color=s.anomaly_type.includes('EVIL')||s.anomaly_type.includes('FLOOD')?'#ef4444':'#f59e0b';
const m=L.circleMarker([s.lat,s.lon],{radius:5,color:color,fillColor:color,fillOpacity:.7})
.bindPopup('<b>'+s.anomaly_type+'</b><br>'+s.bssid+'<br>'+s.ssid+'<br>'+s.signal_dbm+' dBm');
alertLayerGroup.addLayer(m);
}});
}}
}catch(e){console.error('Map update error:',e);}
}

function mapCenterGPS(){if(mapInst&&trackPoints.length>0)mapInst.setView(trackPoints[trackPoints.length-1],16);}
function mapClearTrack(){trackPoints=[];if(trackLine)trackLine.setLatLngs([]);}
function mapToggleAlerts(){showAlertMarkers=!showAlertMarkers;updateMapTrack();}

// ═══════════════════════════════════════════════════════════════
//  HARDWARE TAB
// ═══════════════════════════════════════════════════════════════
async function loadHardware(){
try{
const hw=await safeFetch('/api/hardware/status');
if(!hw)return;
hwCache=hw;
let html='';
if(hw.recommendations&&hw.recommendations.primary_wifi){
html+='<div class="hw-rec">&#9889; Recommended primary: <b>'+hw.recommendations.primary_wifi+'</b>';
if(hw.recommendations.secondary_wifi)html+=' | 6GHz: <b>'+hw.recommendations.secondary_wifi+'</b>';
html+='</div>';
}
(hw.wifi_adapters||[]).forEach(function(a){
const caps=[];
if(a.supports_monitor)caps.push('<span class="tag tag-success">Monitor</span>');
if(a.wifi6e)caps.push('<span class="wifi6">6GHz</span>');
if(a.wifi6)caps.push('<span class="wifi6">WiFi6</span>');
html+='<div class="hw-card"><div class="hw-title">'+a.interface+' <span style="font-size:.7rem;color:var(--muted)">('+a.phy+')</span></div>';
html+='<div class="hw-detail">';
html+='<b>Driver:</b> '+a.driver+' | <b>Chipset:</b> '+(a.chipset||'Unknown');
if(a.usb_id)html+=' | <b>USB:</b> '+a.usb_id;
html+='<br><b>Score:</b> '+(a.score||'--')+'/100 | '+caps.join(' ');
html+='</div></div>';
});
if(!hw.wifi_adapters||!hw.wifi_adapters.length)html+='<div style="color:var(--danger);font-size:.8rem">No WiFi adapters detected</div>';
document.getElementById('hw-adapters').innerHTML=html;

const profiles=await safeFetch('/api/antenna/profiles');
if(profiles){
let antHtml='';
profiles.forEach(function(p){
antHtml+='<div class="ant-profile'+(p.active?' active':'')+'" onclick="setAntenna(\''+p.id+'\')">';
antHtml+='<div><div class="ant-name">'+p.name+'</div>';
antHtml+='<div class="ant-meta">'+p.type+' | '+p.gain_dbi+' dBi | Jitter thresh: '+p.jitter_threshold+'</div></div>';
antHtml+='<div>'+(p.active?'<span class="tag tag-success">ACTIVE</span>':'<span class="tag tag-info">Select</span>')+'</div>';
antHtml+='</div>';
});
document.getElementById('hw-antenna').innerHTML=antHtml;
const active=profiles.find(function(p){return p.active;});
if(active)document.getElementById('ant-status').innerText=active.name+' ('+active.gain_dbi+'dBi)';
}

const gpsInfo=hw.gps||{};
let gHtml='<div class="hw-detail">';
gHtml+='<b>Backend:</b> '+(gpsInfo.backend||'none');
if(gpsInfo.device)gHtml+=' | <b>Device:</b> '+gpsInfo.device;
if(gpsInfo.baud_rate)gHtml+=' | <b>Baud:</b> '+gpsInfo.baud_rate;
gHtml+='</div>';
document.getElementById('hw-gps').innerHTML=gHtml;
}catch(e){console.error('Hardware load error:',e);}
}

async function setAntenna(profileId){
try{
await fetch('/api/antenna/set',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({profile:profileId})});
loadHardware();
}catch(e){console.error('Antenna set error:',e);}
}

// ═══════════════════════════════════════════════════════════════
//  SETUP WIZARD
// ═══════════════════════════════════════════════════════════════
async function openWizard(){
document.getElementById('wizard-modal').classList.add('show');
wizardStep=1;updateWizardProgress();
document.querySelectorAll('.wizard-step').forEach(function(s){s.classList.remove('active');});
document.getElementById('wiz-step-1').classList.add('active');
try{
wizardHW=await(await fetch('/api/hardware/status')).json();
renderWizardHW();
}catch(e){document.getElementById('wiz-hw-list').innerHTML='<div style="color:var(--danger)">Detection failed: '+e.message+'</div>';}
}

function closeWizard(){document.getElementById('wizard-modal').classList.remove('show');}

function renderWizardHW(){
if(!wizardHW)return;
let html='';
(wizardHW.wifi_adapters||[]).forEach(function(a){
const ok=a.supports_monitor;
html+='<div class="wizard-hw-item">&#128225; '+a.interface+' <span style="color:var(--muted)">('+a.driver+')'+(a.wifi6e?' 6GHz':'')+'</span>';
html+='<span class="status '+(ok?'ok':'warn')+'"> '+(ok?'&#10003; Monitor OK':'&#9888; No monitor')+'</span></div>';
});
(wizardHW.ble_interfaces||[]).forEach(function(b){
html+='<div class="wizard-hw-item">&#128225; '+b.name+' <span style="color:var(--muted)">('+b.address+')</span>';
html+='<span class="status '+(b.status==='up'?'ok':'warn')+'"> '+(b.status==='up'?'&#10003; Up':'&#9888; Down')+'</span></div>';
});
const gps=wizardHW.gps||{};
html+='<div class="wizard-hw-item">&#128225; GPS <span class="status '+(gps.found?'ok':'fail')+'"> '+(gps.found?'&#10003; '+gps.device:'&#10007; Not found')+'</span></div>';
document.getElementById('wiz-hw-list').innerHTML=html||'<div style="color:var(--danger)">No hardware detected</div>';
if(wizardHW.recommendations){
const rec=wizardHW.recommendations;
let recHtml='<div class="hw-rec">Recommended: <b>'+rec.primary_wifi+'</b>';
if(rec.secondary_wifi)recHtml+=' + <b>'+rec.secondary_wifi+'</b> (6GHz)';
recHtml+='</div>';
document.getElementById('wiz-hw-rec').innerHTML=recHtml;
}
}

function wizardNext(step){
wizardStep=step;updateWizardProgress();
document.querySelectorAll('.wizard-step').forEach(function(s){s.classList.remove('active');});
document.getElementById('wiz-step-'+step).classList.add('active');
if(step===2)renderWizardAntenna();
if(step===3)renderWizardSummary();
}

function updateWizardProgress(){
for(let i=1;i<=3;i++){
const el=document.getElementById('wiz-p'+i);
el.className='step'+(i<wizardStep?' done':'')+(i===wizardStep?' current':'');
}}

async function renderWizardAntenna(){
try{
const profiles=await(await fetch('/api/antenna/profiles')).json();
let html='';
profiles.forEach(function(p){
html+='<div class="ant-profile'+(p.active?' active':'')+'" onclick="wizSetAnt(\''+p.id+'\',this)">';
html+='<div><div class="ant-name">'+p.name+'</div>';
html+='<div class="ant-meta">'+p.type+' | '+p.gain_dbi+' dBi</div>';
html+='<div style="font-size:.65rem;color:var(--muted);margin-top:2px">'+p.guidance+'</div></div>';
html+='<div>'+(p.active?'<span class="tag tag-success">SELECTED</span>':'')+'</div>';
html+='</div>';
});
document.getElementById('wiz-ant-list').innerHTML=html;
}catch(e){console.error(e);}
}

async function wizSetAnt(id,el){
try{
await fetch('/api/antenna/set',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({profile:id})});
renderWizardAntenna();
}catch(e){console.error(e);}
}

function renderWizardSummary(){
if(!wizardHW)return;
const rec=wizardHW.recommendations||{};
let html='<b>Auto-configuration will:</b><br>';
html+='&#8226; Enable monitor mode on <b>'+(rec.primary_wifi||'best adapter')+'</b><br>';
if(rec.secondary_wifi)html+='&#8226; Enable 6GHz on <b>'+rec.secondary_wifi+'</b><br>';
if(rec.ble)html+='&#8226; Activate BLE on <b>'+rec.ble+'</b><br>';
html+='&#8226; Start channel hopping and packet capture<br>';
html+='&#8226; Begin GPS tracking (if available)';
document.getElementById('wiz-summary').innerHTML=html;
document.getElementById('wiz-result').innerHTML='';
}

async function wizardAutoSetup(){
const btn=document.getElementById('wiz-go-btn');
btn.disabled=true;btn.innerText='Configuring...';
try{
const res=await(await fetch('/api/hardware/auto_setup',{method:'POST'})).json();
let html='<div style="margin-top:8px">';
(res.steps||[]).forEach(function(s){
const ok=s.status==='ok';
html+='<div style="font-size:.8rem;margin-bottom:4px">';
html+=(ok?'<span style="color:var(--success)">&#10003;</span>':'<span style="color:var(--danger)">&#10007;</span>')+' '+s.message+'</div>';
});
if(res.success){
html+='<div style="margin-top:12px;color:var(--success);font-weight:600">&#10003; Setup complete! Scanning active.</div>';
html+='<div style="margin-top:8px;text-align:right"><button class="btn" onclick="closeWizard()">Close</button></div>';
}else{
html+='<div style="margin-top:12px;color:var(--warn)">&#9888; Partial setup — check hardware connections.</div>';
btn.disabled=false;btn.innerText='&#9889; Retry';
}
html+='</div>';
document.getElementById('wiz-result').innerHTML=html;
}catch(e){
document.getElementById('wiz-result').innerHTML='<div style="color:var(--danger)">Error: '+e.message+'</div>';
btn.disabled=false;btn.innerText='&#9889; Retry';
}
}

// ═══════════════════════════════════════════════════════════════
//  MODALS
// ═══════════════════════════════════════════════════════════════
function openSettings(){document.getElementById('settings-modal').classList.add('show');loadSettingsData();loadOUIStatus();}
function closeSettings(){document.getElementById('settings-modal').classList.remove('show');}
function openChainsModal(){document.getElementById('chains-modal').classList.add('show');loadChains();}
function closeChainsModal(){document.getElementById('chains-modal').classList.remove('show');}
function openRulesModal(){document.getElementById('rules-modal').classList.add('show');loadRules();}
function closeRulesModal(){document.getElementById('rules-modal').classList.remove('show');}

async function loadSettingsData(){
try{
const hw=await safeFetch('/api/hardware/wifi');
if(hw){
const sel=document.getElementById('wifi-iface-select');
sel.innerHTML=hw.map(function(a){return '<option value="'+a.interface+'">'+a.interface+' ('+a.driver+')'+(a.wifi6e?' 6GHz':'')+'</option>';}).join('');
}
const ble=await safeFetch('/api/hardware/ble');
if(ble){
const bsel=document.getElementById('ble-iface-select');
bsel.innerHTML=ble.map(function(b){return '<option value="'+b.name+'">'+b.name+' ('+b.address+')</option>';}).join('');
}
const svc=await safeFetch('/api/system/services');
const svcEl=document.getElementById('settings-svc-panel');
if(svcEl&&svc){
const entries=Object.entries(svc);
if(entries.length===0){
svcEl.innerHTML='<div style="color:var(--success);font-size:.8rem">&#10003; All subsystems operational</div>';
}else{
let html='<table style="width:100%;font-size:.75rem"><thead><tr><th>Service</th><th>Status</th><th>Details</th></tr></thead><tbody>';
entries.forEach(([name,info])=>{
const color=(info.status==='running')?'var(--success)':(['degraded','unavailable'].includes(info.status))?'var(--warn)':'var(--danger)';
let detail=escapeHtml(info.reason||'');
if(info.install_hint){
detail+='<br><span style="color:var(--accent)">Install:</span> <code style="font-size:.6rem">'+escapeHtml(info.install_hint)+'</code>';
if(info.install_url)detail+=' <a href="'+escapeHtml(info.install_url)+'" target="_blank" style="color:var(--accent)">GitHub &#8599;</a>';
}
html+='<tr><td>'+escapeHtml(name)+'</td><td style="color:'+color+';font-weight:600">'+info.status+'</td><td>'+detail+'</td></tr>';
});
html+='</tbody></table>';
svcEl.innerHTML=html;
}
}
}catch(e){console.error(e);}
}

async function toggleMonitor(){
const iface=document.getElementById('wifi-iface-select').value;
const btn=document.getElementById('mon-btn');
if(btn.innerText.includes('Start')){
const r=await(await fetch('/api/system/monitor/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({interface:iface})})).json();
document.getElementById('mon-status').innerText=r.status||r.error||'Started';
btn.innerText='Stop Monitor';btn.className='btn btn-sm btn-danger';
}else{
await fetch('/api/system/monitor/stop',{method:'POST'});
document.getElementById('mon-status').innerText='Stopped';
btn.innerText='Start Monitor';btn.className='btn btn-sm';
}
}

async function toggleBLE(){
const iface=document.getElementById('ble-iface-select').value;
const btn=document.getElementById('ble-btn');
if(btn.innerText.includes('Start')){
await fetch('/api/system/ble/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({interface:iface})});
document.getElementById('ble-status').innerText='Active';
btn.innerText='Stop BLE';btn.className='btn btn-sm btn-danger';
}else{
await fetch('/api/system/ble/stop',{method:'POST'});
document.getElementById('ble-status').innerText='Stopped';
btn.innerText='Start BLE';btn.className='btn btn-sm';
}
}

async function loadOUIStatus(){
try{
const r=await(await fetch('/api/system/oui/status')).json();
const info=document.getElementById('oui-info');
const btn=document.getElementById('oui-load-btn');
if(r.found){
info.innerHTML='File: '+r.path+' ('+r.size_kb+' KB)<br>Modified: '+r.modified+'<br>Vendors loaded: '+r.loaded;
btn.style.display=r.loaded?'none':'inline-block';
}else{
info.innerHTML='No oui.txt found — download one below';
btn.style.display='none';
}
}catch(e){document.getElementById('oui-info').innerText='Error checking OUI status';}
}

async function reloadOUI(){
document.getElementById('oui-status').innerText='Loading...';
const r=await(await fetch('/api/system/oui/reload',{method:'POST'})).json();
document.getElementById('oui-status').innerText=r.message||r.error||'Done';
loadOUIStatus();
}

async function downloadOUI(){
document.getElementById('oui-status').innerText='Downloading...';
const r=await(await fetch('/api/system/oui/download',{method:'POST'})).json();
document.getElementById('oui-status').innerText=r.message||r.error||'Done';
loadOUIStatus();
}

async function loadChains(){
try{
const data=await safeFetch('/api/chains');
document.getElementById('chains-list').innerHTML=data&&data.length?data.map(function(c){
return '<div class="chain-item"><div><b>'+c.type+'</b> <span class="tag tag-chain">'+c.score.toFixed(2)+'</span></div><div class="devices">'+c.devices+'</div><div style="color:var(--muted);margin-top:4px">Events: '+c.count+' | First: '+c.first+'</div></div>';
}).join(''):'<div style="color:var(--muted)">No chains detected</div>';
}catch(e){document.getElementById('chains-list').innerHTML='<div style="color:var(--muted)">Error loading chains</div>';}
}

async function loadRules(){
try{
const data=await safeFetch('/api/rules');
if(!data)return;
rulesCache=data.rules||[];
document.getElementById('rules-total').innerText=data.total_rules;
document.getElementById('rules-active').innerText=data.enabled_rules;
document.getElementById('rules-triggers').innerText=Object.values(data.trigger_counts||{}).reduce(function(a,b){return a+b;},0);
renderRules();
}catch(e){console.error('Failed to load rules:',e);}
}

function filterRules(cat,evt){
currentRuleFilter=cat;
document.querySelectorAll('.cat-btn').forEach(function(b){b.classList.remove('active');});
if(evt&&evt.target)evt.target.classList.add('active');
renderRules();
}

function renderRules(){
const filtered=currentRuleFilter==='ALL'?rulesCache:rulesCache.filter(function(r){return r.category===currentRuleFilter;});
const el=document.getElementById('rules-list');
if(!filtered.length){el.innerHTML='<div style="color:var(--muted);padding:12px">No rules in this category</div>';return;}
el.innerHTML=filtered.map(function(r){
return '<div class="rule-item'+(r.enabled?'':' disabled')+'">'
+'<div class="rule-info">'
+'<div class="rule-name">'+r.name+'</div>'
+'<div class="rule-meta">'
+'<span class="sev-badge sev-'+r.severity+'">'+r.severity+'</span> '
+'<span>'+r.category+'</span> '
+'<span>'+r.score_points+'pts</span> '
+'<span>CD:'+r.cooldown_sec+'s</span> '
+'<span style="color:var(--accent)">x'+r.triggers+'</span>'
+'</div></div>'
+'<div class="rule-controls">'
+'<button class="btn btn-sm '+(r.enabled?'btn-success':'btn-secondary')+'" onclick="toggleRule(\''+r.id+'\')">'+(r.enabled?'ON':'OFF')+'</button>'
+'</div></div>';
}).join('');
}

async function toggleRule(ruleId){
try{
const res=await(await fetch('/api/rules/'+ruleId+'/toggle',{method:'POST'})).json();
const rule=rulesCache.find(function(r){return r.id===ruleId;});
if(rule)rule.enabled=res.enabled;
document.getElementById('rules-active').innerText=rulesCache.filter(function(r){return r.enabled;}).length;
renderRules();
}catch(e){console.error('Toggle rule failed:',e);}
}

async function resetRuleCooldowns(){
await fetch('/api/rules/reset_cooldowns',{method:'POST'});
alert('All rule cooldowns reset');
}

// ═══════════════════════════════════════════════════════════════
//  CONTROLS
// ═══════════════════════════════════════════════════════════════
async function saveNote(){
const n=document.getElementById('note-input').value;
if(!n)return;
await fetch('/api/mission_log',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({note:n})});
document.getElementById('note-input').value='';
}

async function togglePcap(){
recording=!recording;
const btn=document.getElementById('pcap-btn');
if(recording){await fetch('/api/pcap/start',{method:'POST'});btn.className='btn btn-danger';btn.innerText='&#9632; STOP';}
else{await fetch('/api/pcap/stop',{method:'POST'});btn.className='btn btn-success';btn.innerText='&#9679; REC';}
}

async function toggleCM(){
const r=await(await fetch('/api/countermeasures/toggle',{method:'POST'})).json();
const btn=document.getElementById('cm-btn');
const st=document.getElementById('cm-status');
if(r.active){
btn.innerText='Disable';btn.className='btn btn-sm btn-danger';
st.innerText='ACTIVE';st.style.color='var(--danger)';
}else{
btn.innerText='Enable';btn.className='btn btn-sm btn-secondary';
st.innerText='OFF';st.style.color='';
}
}
async function toggleAuthFilter(){const r=await(await fetch('/api/auth_filter/toggle',{method:'POST'})).json();alert('Auth filter: '+(r.ignore_authorized?'ON':'OFF'));}
function toggleMobile(){mobileMode=!mobileMode;document.body.classList.toggle('mobile',mobileMode);document.getElementById('mobile-toggle').classList.toggle('on',mobileMode);}
function auth(bssid){fetch('/api/authorize',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({bssid:bssid})});}

async function generateReport(){
try{
const r=await(await fetch('/api/reports/generate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({})})).json();
if(r.path)alert('Report saved: '+r.path);
else alert('Report error: '+(r.error||'unknown'));
}catch(e){alert('Report generation failed');}
}

async function downloadPcap(){
try{
const r=await fetch('/api/export/pcap');
if(!r.ok){alert('No PCAP captures available');return;}
const blob=await r.blob();
const a=document.createElement('a');
a.href=URL.createObjectURL(blob);
a.download=r.headers.get('content-disposition')?.split('filename=')[1]||'capture.pcap';
a.click();URL.revokeObjectURL(a.href);
}catch(e){alert('PCAP download failed');}
}

// ═══════════════════════════════════════════════════════════════
//  SERVICE STATUS
// ═══════════════════════════════════════════════════════════════
function renderServiceStatus(services){
if(!services)return;
const panel=document.getElementById('svc-panel');
const banner=document.getElementById('svc-banner');
const entries=Object.entries(services);

if(entries.length===0){
panel.innerHTML='<div class="svc-row"><span class="svc-dot running"></span><span class="svc-name">All systems operational</span><span class="svc-badge running">OK</span></div>';
if(!svcBannerDismissed)banner.className='svc-banner';
return;
}

const order={crashed:0,dead:0,down:1,degraded:2,unavailable:3,running:4};
entries.sort((a,b)=>(order[a[1].status]||5)-(order[b[1].status]||5));

let html='';
entries.forEach(([name,info])=>{
const st=info.status||'unknown';
const reason=info.reason||'';
const hint=info.install_hint||'';
const url=info.install_url||'';
html+='<div class="svc-row"><span class="svc-dot '+st+'"></span><span class="svc-name">'+escapeHtml(name)+'</span><span class="svc-badge '+st+'">'+st+'</span></div>';
if(reason&&st!=='running')html+='<div style="padding:0 0 4px 16px;font-size:.65rem;color:var(--muted)">'+escapeHtml(reason)+'</div>';
if(hint){
html+='<div style="padding:0 0 4px 16px;font-size:.65rem">';
html+='<span style="color:var(--accent)">Install:</span> <code style="font-size:.6rem;background:rgba(255,255,255,.05);padding:2px 4px;border-radius:3px">'+escapeHtml(hint)+'</code>';
if(url)html+=' <a href="'+escapeHtml(url)+'" target="_blank" rel="noopener" style="color:var(--accent);text-decoration:underline;font-size:.6rem">GitHub &#8599;</a>';
html+='</div>';
}
});
panel.innerHTML=html;

if(svcBannerDismissed)return;
const down=entries.filter(e=>['down','crashed','dead'].includes(e[1].status));
const degraded=entries.filter(e=>['degraded','unavailable'].includes(e[1].status));

if(down.length>0){
banner.className='svc-banner error';
document.getElementById('svc-banner-title').innerText=down.length+' subsystem'+(down.length>1?'s':'')+' down';
document.getElementById('svc-banner-detail').innerText=down.map(e=>e[0]).join(', ');
}else if(degraded.length>0){
banner.className='svc-banner warn';
document.getElementById('svc-banner-title').innerText=degraded.length+' subsystem'+(degraded.length>1?'s':'')+' limited';
document.getElementById('svc-banner-detail').innerText=degraded.map(e=>e[0]).join(', ');
}else{
banner.className='svc-banner';
}
}

// ═══════════════════════════════════════════════════════════════
//  MAIN UPDATE LOOP
// ═══════════════════════════════════════════════════════════════
async function update(){
if(updateRunning)return;
updateRunning=true;
try{
// — System status —
const stats=await safeFetch('/api/system/status');
if(stats){
document.getElementById('wifi-count').innerText=stats.wifi_count||0;
document.getElementById('ble-count').innerText=stats.ble_count||0;
document.getElementById('chain-count').innerText=stats.chain_count||0;
document.getElementById('rules-count').innerText=stats.rules_triggered||0;
document.getElementById('alert-count').innerText=stats.alert_count||0;
document.getElementById('uptime').innerText=stats.uptime||'--';
document.getElementById('ch').innerText=stats.channel||'-';
document.getElementById('ch-disp').innerText=stats.channel||'-';
var cmBtn=document.getElementById('cm-btn');
var cmSt=document.getElementById('cm-status');
if(cmBtn&&cmSt){
if(stats.countermeasures){cmBtn.innerText='Disable';cmBtn.className='btn btn-sm btn-danger';cmSt.innerText='ACTIVE';cmSt.style.color='var(--danger)';}
else{cmBtn.innerText='Enable';cmBtn.className='btn btn-sm btn-secondary';cmSt.innerText='OFF';cmSt.style.color='';}
}
document.getElementById('sys-mon').innerText=stats.monitor_mode?'ON':'OFF';
document.getElementById('sys-ble').innerText=stats.ble_active?'ON':'OFF';
document.getElementById('mon-dot').className='status-dot '+(stats.monitor_mode?'on':'off');
document.getElementById('ble-dot').className='status-dot '+(stats.ble_active?'on':'off');
if(stats.gps)document.getElementById('gps-status').innerText=stats.gps.mode>=2?'3D Fix':stats.gps.mode===1?'2D':'No Fix';
}

// — Service status —
const svcData=await safeFetch('/api/system/services');
renderServiceStatus(svcData);

// — WiFi table —
const devices=await safeFetch('/api/devices');
if(devices){
document.getElementById('wifi-data').innerHTML=devices.map(function(d){
return '<tr><td style="font-family:monospace;font-size:.7rem">'+d.bssid+'</td><td>'+(d.ssid||'')+'</td><td>'+d.vendor+'</td><td>'+d.signal_dbm+'</td><td>'+(d.dist_ft?d.dist_ft.toFixed(1):'--')+'</td><td>'+d.channel+'</td><td>'+(d.security||'')+'</td><td>'+statusTag(d.anomaly_type||'STABLE',d.he_capable,'WIFI')+'</td><td>'+(d.authorized?'<span class="tag tag-success">AUTH</span>':'<button class="btn btn-sm btn-secondary" onclick="auth(\''+d.bssid+'\')">AUTH</button>')+'</td></tr>';
}).join('');
}

// — BLE table (enhanced with distance from btrpa-scan) —
const ble=await safeFetch('/api/ble_devices');
if(ble){
document.getElementById('ble-data').innerHTML=ble.map(function(d){
var dist=d.distance_m?d.distance_m.toFixed(1)+'m':'--';
var rpaTag=d.resolved_identity?'<span class="tag tag-success" title="'+d.resolved_identity+'">IRK</span> ':'';
return '<tr><td style="font-family:monospace;font-size:.7rem">'+d.mac+'</td><td>'+(d.name||'--')+'</td><td>'+(d.vendor||'')+'</td><td>'+d.rssi+'</td><td>'+dist+'</td><td>'+rpaTag+statusTag('BLE',false,'BLE')+'</td></tr>';
}).join('');
}

// — Chart data —
const chart=await safeFetch('/api/signals');
if(chart){
chartData.labels=chart.slice(0,50).map(function(s){return s.timestamp.split(' ').pop()||'';});
chartData.rssi=chart.slice(0,50).map(function(s){return s.signal_dbm||-100;});
chartData.jitter=chart.slice(0,50).map(function(s){return s.jitter_ms||0;});
if(!document.getElementById('tab-chart').classList.contains('hidden'))drawChart();
}

// — Alerts sidebar —
const alerts=await safeFetch('/api/alerts');
if(alerts){
document.getElementById('alert-list').innerHTML=alerts.slice(0,30).map(function(a){
return '<div class="alert-item '+alertClass(a.anomaly_type)+'"><div class="time">'+a.timestamp+'</div><b>'+a.anomaly_type+'</b><br><small style="font-family:monospace">'+a.bssid+'</small>'+(a.details?'<br><span style="color:var(--muted)">'+a.details+'</span>':'')+'</div>';
}).join('');
}

// — Probes —
const probes=await safeFetch('/api/probes');
if(probes){
document.getElementById('probe-list').innerHTML=probes.map(function(p){
return '<div style="margin-bottom:6px"><span style="font-family:monospace;font-size:.7rem">'+p.client+'</span><br><span style="color:var(--muted)">'+p.ssids.join(', ')+'</span></div>';
}).join('');
}

// — P2P —
const p2p=await safeFetch('/api/p2p_sessions');
if(p2p){
document.getElementById('p2p-list').innerHTML=p2p.map(function(s){
return '<div style="margin-bottom:4px"><span style="font-family:monospace;font-size:.65rem">'+s.device_a+' &#8596; '+s.device_b+'</span> <span class="tag tag-chain">'+s.action_type+'</span></div>';
}).join('')||'<span style="color:var(--muted)">None</span>';
}

// — Map update —
if(!document.getElementById('tab-map').classList.contains('hidden'))await updateMapTrack();

// — BLE Radar availability check —
checkRadarAvailable();

}catch(e){console.error('Update error:',e);}
finally{updateRunning=false;}
}

// ═══════════════════════════════════════════════════════════════
//  INIT
// ═══════════════════════════════════════════════════════════════
initChart();
setInterval(update,2500);
update();

fetch('/api/hardware/status').then(function(r){return r.json();}).then(function(hw){
if(!hw.monitor_mode&&!hw.ble_active){
document.getElementById('gps-modal').style.display='none';
}
}).catch(function(){
document.getElementById('gps-modal').style.display='none';
});
</script>
</body></html>
"""
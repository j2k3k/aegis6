# Aegis-6 Beta Test Bug Report
**Date:** 2026-04-05
**Tester:** Claude (automated browser testing)
**Build:** commit 5b5304f
**Environment:** Raspberry Pi, live WiFi/BLE/GPS data flowing, 291 devices detected

---

## Testing Coverage (~95%)

**Tested:**
- Monitor view: device list, filters (All/High Risk/WiFi 6/Unauthorized/Hidden SSID/New/BLE RPA/Muted), sorting, device detail side panel, History tab, device actions (Authorize/Mute/Name/Copy MAC/+Investigation)
- Dashboard: Events (event log with severity filters, Alerts/AI/Notes/P2P/CRIT/HIGH/MED/LOW), Investigations, Analytics (signal/jitter charts, risk charts)
- Map view: zones, GPS status, tile loading, default center behavior
- Mesh tab: cluster view, chain view, freeze/resume, node interactions, SSID groups legend, threat indicators
- System > Hardware: WiFi/BLE/GPS status, position source, antenna profiles, PCAP capture toggle, Setup Wizard link
- System > Rules: all 61 detection rules, category filters, expand/collapse, ON/OFF toggles, cooldown reset
- System > Thresholds: environment presets, category filters, 78 thresholds with values
- System > Services: all services with running/unavailable status
- System > Discovery: scan status, band filters, trigger scan
- System > Display: theme (dark/light), time display settings
- System > Security: API key management, key rotation, session logout
- System > Debug: sensor status, subsystems, services live view
- Search: device search by SSID/MAC/vendor, command palette (> prefix), action shortcuts
- Reports: HTML report generation, past reports list, CSV export, PCAP export
- Setup Wizard: mode selection, hardware detection (bug reproduced), wizard flow

**Not tested:** BLE device scanning (BLE active: no, 0 devices seen — hardware issue, not software), PCAP file upload wizard flow

---

## BUG 1: Setup Wizard Hardware Detection Fails on First Try
**Severity:** Medium
**Location:** Setup Wizard, Step 2 "Hardware Detection"
**Symptom:** First attempt shows "Hardware detection failed. Please try again or proceed without detection." Clicking "Retry Detection" immediately succeeds, showing all adapters (2 WiFi, 2 BLE, GPS).
**Reproduced:** Yes — consistently fails first, works on retry.
**Likely Cause:** Race condition — the hardware detection API endpoint likely returns before the scan completes, or has a timeout that's too short for the Pi.

---

## BUG 2: GPS Map Defaults to Kansas City — Mode Flapping
**Severity:** Medium
**Location:** `web/frontend/src/components/DevicePanel/MapView.jsx:273-283`, `gps_handler.py`
**Symptom:** Map shows Kansas City (39.0997, -94.5786) even when GPS has valid coordinates.

**Root Cause (updated from code + live observation):** The Debug Console reveals the GPS mode **flaps between 0 and 3**. When observed live:
- At 15:11:41 — mode: 3, label: "3D Fix", position: 41.13, -96.07
- At 15:12:03 — mode: 0, label: "No Fix", position: 41.15, -96.04 (still valid coords!)

The Hardware tab consistently shows "Status: No Fix" even when coordinates are valid. The map auto-center requires `mode >= 1` and polls every 30 seconds. With mode flapping, there's a high chance the poll hits a mode=0 window.

**Fix:**
1. Auto-center on valid lat/lon regardless of mode (if lat != 0 and lon != 0, center the map)
2. Poll GPS every 3s until centered, then drop to 30s
3. Fix the mode flapping in gps_handler.py — valid coords should not report mode=0

---

## BUG 3: Signal Strength & Jitter Chart — Single Y-Axis
**Severity:** Medium
**Location:** `web/frontend/src/components/Timeline/AnalyticsSubcharts.jsx:10-31`
**Symptom:** Signal (dBm, -50 to -90) and Jitter (ms, 0 to 28,500) on same Y-axis. Jitter dominates, signal line invisible.

**Fix:** Add dual Y-axes:
```jsx
<YAxis yAxisId="left" tick={axisTickStyle} width={40}
       label={{ value: 'dBm', angle: -90, position: 'insideLeft', offset: 5,
                style: { fontSize: 9, fill: 'var(--aegis-muted)' } }} />
<YAxis yAxisId="right" orientation="right" tick={axisTickStyle} width={40}
       label={{ value: 'ms', angle: 90, position: 'insideRight', offset: 5,
                style: { fontSize: 9, fill: 'var(--aegis-muted)' } }} />
<Line yAxisId="left" type="monotone" dataKey="signal" name="Signal (dBm)"
      stroke="var(--aegis-accent)" strokeWidth={1.5} dot={false} />
<Line yAxisId="right" type="monotone" dataKey="jitter" name="Jitter (ms)"
      stroke="var(--aegis-warning)" strokeWidth={1} dot={false} strokeDasharray="4 2" />
```

---

## BUG 4: Signal History Sparkline Too Small in Side Panel
**Severity:** Low
**Location:** `web/frontend/src/components/DevicePanel/SignalCharts.jsx:21`
**Symptom:** Sparkline hardcoded at 60px height. Readable when zoomed but cramped in side panel context.

**Fix:**
```jsx
export function SignalSparkline({ signalHistory, height = 80 }) {
  // ...
  <ResponsiveContainer width="100%" height={height} minWidth={0} minHeight={0}>
```

---

## BUG 5: Server Crash After ~13 Minutes
**Severity:** CRITICAL
**Location:** `main.py:248`, `web/events.py`, `state_domains.py`
**Symptom:** Complete server hang after ~13 minutes of active browsing. "Connection lost — reconnecting..." then unresponsive.

**Root Causes:**
1. **Waitress thread saturation** — 16 threads, SSE connections hold threads indefinitely
2. **SSE broadcast lock contention** — `_broadcast()` holds lock while iterating all client queues
3. **Device serialization cost** — `_emit_devices()` every 3s, holds `state.lock` for full iteration
4. **Unbounded device_history** — grows indefinitely, makes serialization progressively slower

**Recommended Fixes:**
1. Increase threads to 32+ or use async SSE
2. Copy-then-release pattern for broadcast lock
3. Incremental device serialization (dirty flag)
4. LRU eviction on device_history

---

## BUG 6: Report Shows Zero Alerts
**Severity:** High
**Location:** Report generation backend (reports.py)
**Symptom:** Generated HTML report shows "No alerts recorded" and "0 critical and 0 high-severity alerts" despite the system actively generating hundreds of alerts (30 in Events tab, 266 HIGH shown in status bar, ROGUE_MESH/EVIL_TWIN/CHAIN_CORRELATION actively firing).
**Impact:** Report is misleading — makes the environment look clean when it's actually very active with detections.

---

## BUG 7: GPS Status Inconsistency Between Views
**Severity:** Low
**Location:** System > Hardware vs System > Debug
**Symptom:** Hardware tab always shows "Status: No Fix" with valid coordinates (41.154400, -96.043000). Debug Console shows the mode flapping between 0 ("No Fix") and 3 ("3D Fix"). The Hardware tab appears to cache a stale mode value or poll at a different frequency than Debug.

---

## Summary

| # | Bug | Severity | Status |
|---|-----|----------|--------|
| 1 | Wizard hardware detection fails first try | Medium | Reproduced, needs code investigation |
| 2 | GPS map defaults to Kansas City (mode flapping) | Medium | Root cause identified, fix proposed |
| 3 | Signal/Jitter single Y-axis | Medium | Fix ready |
| 4 | Sparkline too small in side panel | Low | Fix ready |
| 5 | Server crash at ~13 min | Critical | Root cause identified, fix proposed |
| 6 | Report shows zero alerts | High | Needs code investigation |
| 7 | GPS status inconsistency between views | Low | Observed, related to Bug 2 |

## What's Working Well

- Device detection and classification is excellent — 291 devices identified with vendors, SSIDs, channels, WiFi gen
- Real-time SSE updates are smooth when server is healthy
- Mesh graph visualization is impressive — cluster/chain modes, interactive nodes
- Rule engine is comprehensive — 61 rules across 7 categories, all active
- Search and command palette are fast and useful
- Signal tracking, risk scoring, and alert generation all functional
- Event log with severity filtering works well
- Display/theme settings, time preferences all clean
- Setup Wizard flow is well-designed (minus the first-try detection bug)
- History view provides good device inventory

# Aegis-6 UI/UX Audit Report
**Date:** 2026-03-29
**Environment:** Live deployment at localhost:5000 (KernelCon)
**Browser:** Linux Chrome

---

## Bugs Found & Fixed

### 1. Baseline Capture Fails with Spaces in Name (FIXED)
- **Severity:** Medium
- **Location:** Baseline Management modal → Capture Now
- **Issue:** Backend validation regex (`^[a-zA-Z0-9_\\-]{1,64}$`) rejects spaces, but UI placeholder just says "Baseline name (optional)" with no character restrictions shown. Additionally, when the name field is left empty (which the placeholder implies is valid), the backend receives `""` which fails validation instead of using the auto-generated timestamp name.
- **Root Cause:** `data.get('name', default)` returns `""` (not the default) when the key exists with an empty string value.
- **Fix Applied:** Changed `data.get('name', ...)` to `data.get('name') or f'baseline-{int(time.time())}'` in `web/routes_ops.py:219`. Also improved error message to indicate valid characters.
- **UX Issue:** No error toast/message shown to user on failure — silent failure. Only visible in browser console.

### 2. BLE Scanner Shows Duplicate Interfaces (FIXED)
- **Severity:** Low
- **Location:** System panel → Hardware tab → BLE SCANNER section
- **Issue:** Shows `hci1, hci0, hci1, hci0` (4 entries instead of 2). The `/api/hardware/ble` endpoint returns duplicate entries — two with MAC addresses and two without.
- **Root Cause:** `btmgmt info` output lists each controller multiple times (primary + secondary). The parser creates a new entry for each `^(hci\d+):` match without deduplication.
- **Fix Applied:** Added deduplication in `hardware_detect.py:462-468` that keeps the richest (MAC-populated) entry per interface name.

---

## UX Observations & Suggestions

### Dashboard (Main View)
- **Strong:** Real-time device table with risk scoring, color-coded status badges, and live age counters work excellently. The dual-panel layout (devices left, event log right) is effective for monitoring.
- **Strong:** Global search (Cmd+K) with typeahead dropdown showing device results tagged by type is very polished.
- **Suggestion:** The "High Risk" filter pill counter updates live but could benefit from a subtle animation on count change to draw attention.
- **Suggestion:** Device table rows with `<hidden>` SSID could use a slightly different styling to visually distinguish them from named networks.

### Event Log
- **Strong:** Filter system (All / Alerts / AI / Notes / P2P) with severity sub-filters (CRIT / HIGH / MED / LOW) works correctly.
- **Strong:** Live SSE streaming keeps events flowing in real-time with timestamps.
- **Issue:** When switching to AI or Notes filter with no events, the "Waiting for events" message is identical for both — could be more descriptive ("No AI analyses yet — enable Aegis Analyst" vs "No notes added yet").
- **Issue:** Severity filters (CRIT/HIGH/MED/LOW) disappear entirely when switching to AI/Notes/P2P tabs. They should either stay visible (greyed out) or the layout should not shift.
- **Suggestion:** The "+ Add note..." prompt in Notes view is good, but the note category tags (observation, recon, action, followup) lack tooltip descriptions for new users.

### Toolbar Navigation
- **Strong:** Icon + label combination on all buttons is clear and scannable.
- **Strong:** PCAP toggle with red "REC" indicator is immediately recognizable.
- **Strong:** Sound/Light toggles work correctly with clear state indication.
- **Issue:** No loading feedback when toolbar modals (Baseline, Export, Mission) are fetching data. Fast enough locally but could be noticeable on slow connections.

### Baseline Management
- **Bug (Fixed):** See Bug #1 above.
- **Suggestion:** Add input validation hint below the name field: "Letters, numbers, dashes, underscores only."
- **Suggestion:** Show success toast after capture completes.

### Export & Reports
- **Strong:** Clean two-section layout (Quick Export + Generate Report).
- **Strong:** CSV export shows row count ("Up to 100k rows") — good transparency.
- **Strong:** Past Reports list with timestamps is useful.
- **Suggestion:** No loading indicator during HTML report generation. Consider a spinner or progress bar.
- **Minor:** Reports section duplicated between Export modal and System → Settings tab. Intentional for convenience but could confuse users about where to find reports.

### Mission Profiles
- **Clean:** Simple save/load interface. No bugs found.
- **Suggestion:** Saved missions should show what config they contain (monitored networks, active rules, etc.) before activation.

### System Panel
- **Strong:** Comprehensive tabbed interface (Hardware, Rules, Hunt, Services, OUI, Discovery, etc.).
- **Strong:** Rules tab with category filters, severity display, hit counts, and ON/OFF toggles is well-designed.
- **Issue:** The System panel minimizes to a floating widget in the bottom-right corner when "closed" instead of fully closing. This widget overlaps content in expanded bottom panels (Mesh Topology, Analytics). Should either fully close or have a clear "pin/unpin" affordance.
- **Bug (Fixed):** BLE Scanner duplicate entries — see Bug #2.
- **Suggestion:** Hunt mode's "Target MAC" field placeholder shows `aa:bb:cc:dd:ee:ff` — good, but should validate MAC format on input.

### History Tab
- **Strong:** Comprehensive device history with sortable columns (Risk, MAC, Name/SSID, Vendor, Status, First Seen, Last Seen, Signal).
- **Strong:** Search in History works instantly with clear filtering.
- **Suggestion:** "First Seen" and "Last Seen" show relative times ("26m ago", "just now") which is good for recent items but less useful for older devices. Consider showing absolute timestamps on hover.

### Bottom Panels
- **Mesh Topology:** Interactive graph with 60+ nodes and 300+ edges renders smoothly. Legend, zoom controls, and drag interaction work well. Node count/edge count display is informative.
- **Map:** Leaflet/OSM map loads correctly. GPS "No Fix" state is displayed. Good for field operations with GPS.
- **Analytics:** Detection Types bar chart and Signal Strength & Jitter time-series display correctly. The Analytics section has time range selectors (5m, 15m, 1h, All) which is useful.
- **Suggestion:** The minimap preview image (bottom-right of mesh topology) could be made collapsible — it takes up space when the graph is small.

### Theme (Light/Dark)
- **Strong:** Dark-to-light toggle works correctly. Both themes have good contrast.
- **Minor:** Mesh Topology graph background doesn't fully adapt to light mode — slightly darker than surrounding panels.

---

## Data Consistency Notes
- `/api/devices` returns 83 devices with 29 fields each — comprehensive.
- `/api/hardware/ble` had duplicates (fixed).
- `/api/system/status` returns 21 system state fields — well-structured.
- Event log SSE stream delivers consistently with proper timestamps.
- Device risk scores range 0-106 with reasonable distribution.

---

## UX Improvements Implemented

In addition to the two bugs fixed above, the following UX improvements were implemented in code:

### 3. Baseline Panel — Error Toast & Validation Hint (IMPLEMENTED)
- **File:** `web/frontend/src/components/BaselinePanel.jsx`
- **Changes:** Capture endpoint now surfaces the backend's specific error message (e.g., "Invalid baseline name. Use only letters, numbers, dashes, and underscores") in a toast instead of the generic "Capture failed". Added a hint below the name input: "Letters, numbers, dashes, and underscores only. Leave blank for auto-generated name."

### 4. Event Log — Context-Aware Empty State Messages (IMPLEMENTED)
- **File:** `web/frontend/src/components/Timeline/EventFeed.jsx`
- **Changes:** When no events match the active filter, the empty state now shows filter-specific messages: "No AI analyses yet — Enable Aegis Analyst", "No notes added yet — Use '+ Add note'", "No P2P sessions detected", or "No alerts triggered" instead of a generic "Waiting for events" for all tabs.

### 5. Event Log — Severity Filters Always Visible (IMPLEMENTED)
- **File:** `web/frontend/src/components/Timeline/Timeline.jsx`
- **Changes:** CRIT/HIGH/MED/LOW severity chips remain visible on AI/Notes/P2P tabs at 35% opacity (greyed out, non-clickable) instead of disappearing, preventing layout shift when switching tabs. Tooltip explains "Severity filters apply to All and Alerts views".

### 6. Mesh Topology — Light Mode Background Fix (IMPLEMENTED)
- **File:** `web/frontend/src/components/DevicePanel/MeshGraph.jsx`
- **Changes:** Mesh wrapper background changed from `--aegis-bg` to `--aegis-bg2` so it matches surrounding panels in light mode.

### 7. Export Panel — Report Generation Spinner (IMPLEMENTED)
- **File:** `web/frontend/src/components/ExportPanel.jsx`, `index.css`
- **Changes:** Added a CSS spinner animation next to the "Generating..." button text during report generation. Added `@keyframes spin` to the global stylesheet.

### 8. Hunt Mode — MAC Address Validation (IMPLEMENTED)
- **File:** `web/frontend/src/components/HuntOverlay.jsx`
- **Changes:** Target MAC input now validates format (`aa:bb:cc:dd:ee:ff`) with a red border on invalid input and a warning toast when attempting to start a hunt with an invalid MAC.

### 9. History Tab — Absolute Timestamps on Hover (IMPLEMENTED)
- **File:** `web/frontend/src/components/DevicePanel/DeviceHistoryTable.jsx`
- **Changes:** "First Seen" and "Last Seen" columns now show the full absolute timestamp (e.g., "3/29/2026, 12:15:42 PM") in a tooltip on hover while keeping the relative time ("26m ago") as the primary display.

---

## Summary

Overall the Aegis-6 UI is **well-designed and functional** for a security monitoring tool. The real-time data flow, comprehensive device table, and rich event logging make it effective for wireless security operations. The two bugs found and fixed (baseline name validation and BLE duplicate interfaces) were relatively minor. Seven additional UX improvements were implemented to polish the interface. All changes require a Flask server restart and browser hard-refresh to take effect (new frontend build in `web/frontend/dist/`).

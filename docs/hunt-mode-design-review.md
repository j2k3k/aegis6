# Hunt Mode Design Review

## Design Critique

### Overall Impression
Hunt mode has strong functional bones — the radar visualization, bearing scan workflow, and Geiger-counter audio create an engaging physical-device-tracking experience. The biggest opportunities are in the **setup flow** (too much friction to start a hunt) and **information density** during active tracking (right panel is dense but could prioritize better).

### Usability

| Finding | Severity | Recommendation |
|---------|----------|----------------|
| Setup requires manually typing a MAC address — high friction entry point | 🔴 Critical | Add "Hunt" action to device list rows, mesh context menu (done), and alert cards. Pre-fill MAC, channel, vendor, SSID from the source context. |
| No recent targets / hunt history — must re-type MAC every time | 🟡 Moderate | Store last 5-10 hunt targets in localStorage. Show as quick-select chips above the MAC input. |
| Channel field says "1-233" but user rarely knows the channel | 🟡 Moderate | Auto-populate channel from device_history when MAC is entered. Show "auto-detect" as default. |
| "Start 360 Scan" bearing workflow requires understanding compass degrees | 🟡 Moderate | Add a visual compass widget showing current angle and progress through the 360° sweep. The text "rotate to 15°" is abstract without visual reference. |
| "View Device Detail" opens new tab but new tab shows Monitor (no query param handling) | 🔴 Critical | Add `?investigate=MAC` query param handler in App.jsx (done in this PR). |
| Signal Lost state shows stale -72.2 dBm reading — confusing | 🟡 Moderate | When state is "lost", dim or hide the RSSI readout, or show "—" to indicate no current signal. |
| Audio toggle ("Audio ON") doesn't indicate what audio sounds like | 🟢 Minor | Add a "Test" button or play a single click on toggle-on so user knows what to expect. |

### Visual Hierarchy

- **What draws the eye first**: The large -72.2 dBm number in the radar center — correct, this is the primary data point.
- **Reading flow**: Radar (RSSI + zone) → right panel (target → telemetry → bearing) → map below. Good natural flow.
- **Emphasis concerns**:
  - The "STABLE" trend indicator competes with zone labels (CLOSE, MEDIUM, etc.) — both use colored text at similar sizes.
  - The info panel sections (TARGET, TELEMETRY, SIGNAL STRENGTH, BEARING SCAN, AI ADVISOR) are all equally weighted visually. Target and Signal should be more prominent than Telemetry stats.

### Consistency

| Element | Issue | Recommendation |
|---------|-------|----------------|
| Bearing Scan button style | Outlined button, but "Get Brief" uses filled accent style — both are secondary actions | Pick one style for secondary actions within hunt cards |
| Zone ring labels | Static text labels (VERY FAR, FAR, MEDIUM, CLOSE) don't highlight which zone is active | Bold/brighten the active zone label, dim others |
| Telemetry grid | 6 metrics in 2x3 grid — "Rate: 0/s" and "Velocity: -0.376 dB/s" are technical details most users won't act on | Move Rate/Velocity to an expandable "Advanced" section |

### Accessibility

- **Color contrast**: Zone colors (especially CLOSE/blue on dark bg) pass WCAG AA. Signal Lost badge (red on dark) passes. Good.
- **Touch targets**: "Mark 15 degrees" and "Done" buttons during bearing scan are adequately sized (40px+ height).
- **Text readability**: 10px text in telemetry grid is at the minimum legible threshold. Consider 11px for the values.
- **Screen reader**: SVG radar has no aria labels. Add `role="img"` and `aria-label` describing current state.

### What Works Well

- Radar visualization is immediately intuitive — concentric rings with zone labels are scannable at a glance
- Zone pulse animation gives a sense of "liveness" — you know the system is working
- Bearing lock guidance (HOLD COURSE / SWEEP / REVERSE) is operationally clear
- Geiger-counter audio is a genuinely useful hands-free proximity indicator
- Color coding is consistent (green=close/good, orange=medium, red=far/lost)

---

## System Design Recommendations

### 1. Quick-Hunt Flow (Priority: High)

**Problem**: Starting a hunt requires navigating to Hunt mode, typing a MAC, optionally a channel, then clicking Start. In a real field scenario, the user sees a suspicious device in Monitor/Mesh/Events and wants to hunt it immediately.

**Design**:
- Add `quickHunt(mac, channel?, vendor?, ssid?)` to huntStore that pre-fills all fields and auto-starts
- Wire it from: Mesh context menu "Hunt this Device" (done), Monitor row right-click, Alert card action, Investigation device header
- When invoked, auto-populate channel from `device_history` if not provided
- Show a brief toast "Hunting AA:BB:CC... on Ch 6" rather than requiring the setup form

### 2. Hunt History (Priority: Medium)

**Problem**: No persistence of previous hunts. Repeated hunts of the same target require re-typing.

**Design**:
- Store in localStorage: `aegis-hunt-history` — array of `{mac, channel, vendor, ssid, lastHunted, peakRssi}`
- Cap at 10 entries, most recent first
- Show as clickable chips below the MAC input in HuntSetup
- Include a "Clear History" link

### 3. Auto-Channel Detection (Priority: Medium)

**Problem**: Users rarely know what channel a device is on. Channel 0 means "scan all" which is slow.

**Design**:
- On MAC input blur/change, call `GET /api/devices/{mac}` to fetch known channel
- Auto-fill channel field with the result
- Show "(auto-detected)" label when auto-filled
- Let user override manually

### 4. Lost State UX (Priority: Medium)

**Problem**: When signal is lost, the radar still shows the last RSSI reading and zone. This is misleading.

**Design**:
- When `state === 'lost'`: fade radar to 30% opacity, replace RSSI number with "—", show "Last seen: X sec ago"
- Pulse the "Signal Lost" badge
- Show suggestion text: "Move to last known position or try a different channel"

### 5. Bearing Scan Visual Compass (Priority: Low)

**Problem**: "Rotate to 15°" is abstract. User doesn't know which direction 15° is relative to their body.

**Design**:
- Add a small compass SVG to BearingScanCard showing: current sample angle, remaining angles, completed angles
- Each "Mark" fills in a wedge on the compass
- Progress indicator: "4/24 samples (60°)"

### 6. RSSI Sparkline Improvements (Priority: Low)

**Problem**: Sparkline has no scale reference. A flat line at -72 looks the same as a flat line at -90.

**Design**:
- Add thin horizontal reference lines at -40, -60, -80 dBm
- Label the Y axis with min/max values
- Highlight the most recent 5 seconds in brighter color

### 7. Hunt Mode Keyboard Shortcuts (Priority: Low)

For field use on laptops:

| Key | Action |
|-----|--------|
| `Space` | Mark bearing sample (during scan) |
| `Escape` | Stop hunt / exit hunt mode |
| `M` | Mute/unmute audio |
| `L` | Lock/unlock bearing |
| `B` | Start bearing scan |

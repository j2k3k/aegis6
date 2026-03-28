# Aegis-6 KERNELCON

**WiFi 6 + BLE Threat Detection Platform**

Real-time wireless threat detection with a web dashboard, 37-rule detection engine, device identity tracking, behavioral analysis, RF hunt mode, and optional BLE radar/map integration via [btrpa-scan](https://github.com/HackingDave/btrpa-scan).

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![License: PolyForm Noncommercial](https://img.shields.io/badge/license-PolyForm%20Noncommercial-purple)

---

## Features

**WiFi Monitoring**
- Passive packet capture across 2.4GHz, 5GHz, and 6GHz bands (WiFi 6/6E)
- UCB1 Multi-Armed Bandit adaptive channel scanning (replaces static PSC-first heuristic)
- WiFi 6 HE Capability fingerprinting (48-bit MAC caps + 88-bit PHY caps)
- TSF clock skew fingerprinting for evil twin detection at the hardware level
- IE ordering fingerprinting for cross-MAC device correlation
- Antenna gain calibration for accurate distance estimation
- PCAP capture with size/duration rotation

**Threat Detection (37 Rules)**
- Evil twin / rogue AP detection (SSID + security + clock skew mismatch)
- Deauthentication flood detection
- Karma/MANA attack detection (multi-SSID response)
- PMKID credential harvest detection
- Beacon content tamper detection (SHA-256 IE hash baseline)
- RSN IE deep comparison (cipher suite, AKM, MFP downgrade)
- Covert channel detection (beacon timing, Duration/NAV, SN gap patterns)
- MAC de-randomization pipeline (IE fingerprint + SN continuity + WPS UUID-E)
- WiFi 6 trigger frame analysis (client count estimation, anomalous types)
- Cross-channel relay detection (IPAT bimodal + RSSI consistency)
- Signal anomaly detection (spoofing / rapid movement)
- Burst and distributed data exfiltration detection
- Attack chain correlation across multiple devices
- AirSnitch attack vectors (GTK abuse, port stealing, gateway bounce, broadcast reflection, MAC spoofing)
- Rogue mesh network detection (ESP-MESH-LITE, vendor IE, coordinated heartbeat)

**Threat Tool Signatures**
- WiFi Pineapple detection (Hak5 OUI + PineAP/karma SSID pool behavior)
- Flipper Zero WiFi activity (ESP32 OUI + deauth/beacon flood indicators)
- Evil twin tooling detection (hostapd-mana karma, wifiphisher clone-after-deauth)
- Rogue USB WiFi implant detection (O.MG cable patterns: close-range, data-only, Espressif/Realtek)
- Dedicated deauth tool detection (ESP8266/ESP32 deauther, aireplay-ng)

**Device Identity Engine**
- Persistent device identities that survive MAC rotation
- Three matching axes: fingerprint similarity, clock skew (±0.5 ppm), IE order hash
- Bayesian confidence accumulation across observations
- Per-identity authorization, tagging, and alert history
- DuckDB persistence across restarts

**Behavioral Signature Engine**
- Casing detection (repeated visits at same time of day across sessions)
- Loitering detection (sustained probe presence without association)
- Probe cadence anomaly (sudden timing shift indicating tool swap or mode change)
- Erratic RSSI detection (rapid signal fluctuations suggesting movement or manipulation)
- Shadow network detection (device operating as both AP and client)

**Stateful Alert Lifecycle**
- Alerts evolve through states: CREATED → ENRICHED → ESCALATED → RESOLVED
- Bayesian confidence accumulation with corroborating evidence
- Automatic severity upgrades after repeated corroboration
- Auto-resolve for transient alerts (deauth floods: 5min, evil twins: 1hr)
- Per-identity alert history and operator resolution workflow

**RSSI Zone Estimation + Geofencing**
- RSSI-based proximity zones: IMMEDIATE (<10ft), NEAR (10-50ft), MEDIUM (50-150ft), FAR (150-500ft), DISTANT (>500ft)
- EMA-smoothed RSSI prevents zone flapping
- Configurable geofence policies (alert, suppress, watch) per zone
- Alert suppression for distant devices (reduces alert fatigue)

**Hunt Mode — RF Device Homing**
- Kalman-filtered RSSI gradient tracking ("warmer/colder" homing)
- Median pre-filter → 2-state Kalman → trend classifier → proximity zone pipeline
- Audio Geiger-counter clicks (rate proportional to signal strength via simpleaudio)
- Bearing scan with directional antenna (peak detection) or body shielding (omni)
- Compass rose polar RSSI plot and radar proximity display
- GPS heatmap trail recording
- Channel locking for maximum sample rate during active hunts
- Antenna guidance prompts (omni vs directional mode)

**BLE Scanning**
- Bluetooth Low Energy device discovery (via bleak or hcitool fallback)
- BLE RPA (Resolvable Private Address) resolution via IRK management
- MAC randomization detection
- RSSI anomaly detection for BLE relay/replay attacks
- Optional integration with [btrpa-scan](https://github.com/HackingDave/btrpa-scan)

**Dashboard (KERNELCON UI)**
- React 18 SPA with resizable panels, maximizable sections, and pop-out system tray
- Device Intelligence panel: unified WiFi + BLE table with risk scores
- Operations Timeline: interleaved alerts, notes, AI findings, P2P sessions
- Mesh topology graph (D3 force layout) and Leaflet GPS map (dark/light mode tiles)
- Hunt Mode tab with radar display, compass rose, and real-time RSSI sparkline
- Rules Engine with expandable rule detail (description, cooldown, score, triggers)
- Omni-search (Cmd+K) across devices, alerts, and notes
- 9-tab System Tray: Hardware, Rules, Hunt, Services, OUI, Discovery, btrpa, Settings, Setup
- Dark/light theme with theme-aware map tiles (CartoDB dark / OSM light)

**Alerting**
- 37-rule detection engine with per-rule cooldowns and severity levels
- Webhook notifications (ntfy, Slack, Discord, generic)
- Audio alerts
- Human-readable alert descriptions with operator guidance
- Risk scoring per device

**Resilient Startup**
- First-run setup wizard auto-detects hardware, downloads OUI database, configures interfaces
- Hardware services deferred until setup completes — no wasted retry loops on unconfigured adapters
- Boots and runs the dashboard even when hardware isn't available
- Each subsystem starts independently with graceful degradation
- Service status panel shows what's up, what's down, and why

---

## Quick Start

### Requirements

- Python 3.10+
- Linux recommended for full functionality (WiFi monitor mode, BLE, GPS)
- Windows supported in dashboard-only / analysis mode

### Install

```bash
git clone https://github.com/YOUR_USERNAME/aegis6.git
cd aegis6
python -m venv venv
source venv/bin/activate  # Linux/Mac
# venv\Scripts\activate   # Windows

pip install -r requirements.txt
```

### Run

```bash
# Linux (full functionality)
sudo venv/bin/python main.py

# Windows (dashboard + analysis only)
python main.py
```

Open `http://localhost:5000` in your browser.

### First-Run Setup

On first boot, Aegis-6 launches only the web dashboard — hardware services (WiFi, BLE, GPS) are deferred until you complete the setup wizard. The wizard opens automatically and walks through four steps: **Detect Hardware** (scans for WiFi adapters, BLE interfaces, GPS), **Review & Configure** (selects primary adapter, enables monitor mode, unblocks rfkill), **Download OUI Database** (downloads the IEEE MAC vendor database for device identification), and **Finish Setup** (persists config and starts all services). You can re-run setup anytime from System Tray → Setup tab. To reset, delete `aegis6.yaml` and restart.

---

## Testing

All tests live in `tests/` and can run without hardware, root, or a WiFi adapter.

```bash
# Core + new system tests (133 tests)
python -m pytest tests/test_aegis6.py tests/test_identity.py tests/test_behavioral.py \
  tests/test_alert_lifecycle.py tests/test_channel_scheduler.py tests/test_zone_engine.py -v

# Run all tests
python -m pytest tests/ -v
```

### Test Coverage (1,146 tests)

| Test File | Tests | Coverage |
|---|---|---|
| `test_aegis6.py` | 64 | Models, analysis, state, config, rules, correlation, BLE |
| `test_identity.py` | 18 | Identity engine: create, merge, prune, auth, persistence |
| `test_behavioral.py` | 10 | Behavioral signatures: loitering, cadence, RSSI, shadow |
| `test_alert_lifecycle.py` | 14 | Alert state machine: create, corroborate, escalate, resolve |
| `test_channel_scheduler.py` | 10 | MAB scheduler: exploration, exploitation, persistence |
| `test_zone_engine.py` | 17 | Zone estimation: distance, EMA, geofence, suppression |
| `test_phase_integration.py` | 51 | WiFi 6 fingerprinting, clock skew, MAC de-randomization |
| `test_config.py` | 39 | Config validation: types, ranges, channels, booleans |
| `test_notifications.py` | 31 | Notification dispatch, audio probing, webhook delivery |
| _+ 20 more test files_ | 892 | Database, SSE, memory, rules, quarantine, OUI, etc. |

### Simulation Mode

```bash
python tests/sim.py              # All 7 attack scenarios
python tests/sim.py --all --web  # With dashboard at :5000
python tests/sim.py --list       # List scenarios
```

---

## Configuration

Copy and edit `aegis6.yaml` in the project root. Any setting not specified uses defaults from `config.py`.

Key settings:

| Setting | Default | Description |
|---------|---------|-------------|
| `wifi_interface` | `wlan1mon` | Monitor mode interface |
| `ble_enabled` | `true` | Enable BLE scanning |
| `antenna_gain_dbi` | `5.0` | Antenna gain for distance calc |
| `web_port` | `5000` | Dashboard port |
| `alert_webhook` | _(none)_ | Webhook URL for remote alerts |
| `mab_enabled` | `true` | UCB1 adaptive channel scheduling |
| `zone_suppress_distant` | `true` | Suppress alerts for distant devices |
| `gps_serial_baud` | `0` (auto) | GPS baud rate (set `4800` for BU-353N) |
| `hunt_audio_enabled` | `true` | Audio clicks during hunt mode |

See `config.py` for the full reference with all defaults.

---

## Hardware

### Tested Adapters

- **ALFA AWUS036AXML** — WiFi 6E, tri-band (2.4/5/6GHz), MT7921AU chipset, recommended
- **ALFA APA-M25-6E** — 10dBi tri-band directional panel antenna (for Hunt Mode bearing)
- **Any hci0-compatible BLE adapter** — for Bluetooth scanning
- **GlobalSat BU-353N** — USB GPS receiver (4800 baud, auto-detected)

### GPS Setup

The GPS handler auto-detects USB serial receivers (BU-353N, u-blox, etc.) and their baud rate. If auto-detection fails, set explicitly in `aegis6.yaml`:

```yaml
gps_serial_port: "/dev/ttyUSB0"
gps_serial_baud: 4800
```

If using gpsd, install `pip install gps` and start gpsd normally — Aegis-6 will use it automatically.

**Permissions:** On Linux, ensure your user is in the `dialout` group: `sudo usermod -aG dialout $USER` (then log out and back in).

---

## Hunt Mode

Hunt Mode physically locates rogue devices using RSSI gradient tracking.

1. Open the **Hunt** tab in the System Tray
2. Enter the target's MAC address and channel
3. Select antenna type (omni or directional) and click **Start Hunt**
4. Walk toward the signal — audio clicks speed up as you approach
5. For bearing: click **Start Bearing Scan**, rotate 360° marking angles, click **Done**
6. The radar display shows proximity zones; the compass rose shows estimated bearing

With the **ALFA APA-M25-6E** directional antenna, bearing accuracy is ±15-30°. With the stock omni antenna, use body shielding (your body attenuates 2.4GHz by ~3dB) for rough bearing.

---

## Project Structure

```
aegis6/
├── main.py              # Entry point, thread orchestration
├── config.py            # Configuration loader (aegis6.yaml + defaults)
├── state.py             # Global runtime state (thread-safe)
├── models.py            # Data models (DeviceState, BLEDevice, etc.)
├── database.py          # DuckDB storage, batch writer, pruner
├── wifi_handler.py      # WiFi packet capture + analysis pipeline
├── ble_handler.py       # BLE scanning (bleak / hcitool / btrpa)
├── gps_handler.py       # GPS polling (gpsd / serial NMEA, auto-baud)
├── analysis.py          # Signal analysis, WiFi 6 parsing, fingerprinting
├── rules_engine.py      # 37-rule threat detection engine
├── correlation.py       # Attack chain + P2P + relay detection
├── identity.py          # Device Identity Engine (persistent cross-MAC)
├── behavioral.py        # Behavioral Signature Engine
├── alert_lifecycle.py   # Stateful alert lifecycle manager
├── channel_scheduler.py # UCB1 Multi-Armed Bandit channel scheduler
├── zone_engine.py       # RSSI zone estimation + geofencing
├── hunt_mode.py         # RF Hunt Mode (Kalman, audio, bearing scan)
├── btrpa_bridge.py      # btrpa-scan integration bridge
├── countermeasures.py   # Active response (deauth, CSA)
├── notifications.py     # Webhook delivery (ntfy/Slack/Discord)
├── alerts_human.py      # Human-readable alert descriptions
├── alert_dedup.py       # Alert deduplication
├── alert_escalation.py  # Alert priority escalation
├── risk_scoring.py      # Composite device risk scoring
├── agent.py             # AI Agent (optional, LLM-powered analyst)
├── reports.py           # HTML report generation
├── hardware_detect.py   # Hardware auto-detection + monitor mode
├── web/
│   ├── __init__.py      # Flask app factory
│   ├── routes.py        # 50+ API endpoints
│   ├── events.py        # SSE emitter (real-time push, 10 event types)
│   ├── dashboard.py     # Serves React SPA or legacy template
│   └── frontend/        # KERNELCON React SPA
│       ├── dist/        # Pre-built (no Node.js needed to run)
│       ├── src/         # React 18 source (Vite + Zustand + Recharts)
│       ├── setup.sh     # Dev setup script (Linux/macOS)
│       └── setup.ps1    # Dev setup script (Windows)
├── tests/
│   ├── test_aegis6.py              # Core unit tests (64)
│   ├── test_identity.py            # Identity engine tests (18)
│   ├── test_behavioral.py          # Behavioral engine tests (10)
│   ├── test_alert_lifecycle.py     # Alert lifecycle tests (14)
│   ├── test_channel_scheduler.py   # MAB scheduler tests (10)
│   ├── test_zone_engine.py         # Zone engine tests (17)
│   ├── test_phase_integration.py   # WiFi 6 integration tests (51)
│   └── sim.py                      # Simulation mode (7 attack scenarios)
├── aegis6.yaml          # Configuration file (user-created)
└── requirements.txt     # Python dependencies
```

---

## API Endpoints

All endpoints are under `http://localhost:5000/api/`. Key endpoints:

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/system/status` | GET | System status + device counts |
| `/api/system/services` | GET | Subsystem health |
| `/api/devices` | GET | Live WiFi devices |
| `/api/ble_devices` | GET | Live BLE devices |
| `/api/alerts` | GET | Recent alerts |
| `/api/alerts/live` | GET | Active stateful alerts (lifecycle) |
| `/api/alerts/live/<id>/resolve` | POST | Resolve an alert |
| `/api/rules` | GET | Rules engine status (37 rules) |
| `/api/identities` | GET | Device identities (paginated) |
| `/api/identities/<id>/authorize` | PUT | Set identity authorization |
| `/api/channels/stats` | GET | MAB channel statistics |
| `/api/zones/summary` | GET | Device count per proximity zone |
| `/api/zones/geofences` | GET/POST | Geofence management |
| `/api/hunt/start` | POST | Start hunt mode |
| `/api/hunt/stop` | POST | Stop hunt mode |
| `/api/hunt/status` | GET | Hunt telemetry |
| `/api/hunt/bearing/start` | POST | Start bearing scan |
| `/api/hunt/bearing/stop` | POST | Stop bearing scan + get result |
| `/api/hunt/heatmap` | GET | GPS heatmap trail |
| `/api/setup/detect` | GET | First-run hardware detection |
| `/api/setup/complete` | POST | Mark setup done, start services |
| `/api/system/oui/download` | POST | Download IEEE OUI database |
| `/api/system/oui/status` | GET | OUI database status |
| `/api/stream` | GET | SSE real-time events |

---

## KERNELCON UI Development

The frontend is pre-built in `web/frontend/dist/` — end users do **not** need Node.js.

Developers making UI changes:

```bash
# Linux/macOS (auto-installs Node.js if needed)
cd web/frontend && ./setup.sh

# Windows PowerShell (uses winget or chocolatey)
cd web\frontend; .\setup.ps1

# Manual (if Node.js 18+ is already installed)
cd web/frontend && npm install && npm run build
```

To switch back to legacy UI: set `ui_frontend: "legacy"` in `aegis6.yaml`.

---

## AI Agent (Aegis Analyst)

Optional LLM-powered RF security analyst. Add to `aegis6.yaml`:

```yaml
agent:
  enabled: true
  provider: "openai"       # openai | ollama | litellm
  api_key: "sk-..."        # or env: AEGIS_AGENT_API_KEY
  model: "gpt-4o-mini"
  base_url: ""             # for ollama: http://localhost:11434/v1
```

Works with any OpenAI-compatible API (Ollama, LiteLLM, vLLM, etc.).

---

## btrpa-scan Integration

[btrpa-scan](https://github.com/HackingDave/btrpa-scan) adds BLE radar sweep visualization, GPS device mapping, distance estimation, and proximity alerts.

```bash
git clone https://github.com/HackingDave/btrpa-scan.git
pip install -r btrpa-scan/requirements.txt
```

Enable in `aegis6.yaml`:

```yaml
btrpa_scan_primary: true
btrpa_gui_port: 8089
```

---

## License

**PolyForm Noncommercial 1.0.0** — free for personal, educational, and non-commercial use. Commercial use requires a separate license from the author. See [LICENSE](LICENSE) for full terms.

For commercial licensing inquiries, contact Jacob Knowlton.

---

## Credits

- [btrpa-scan](https://github.com/HackingDave/btrpa-scan) by [@HackingDave](https://github.com/HackingDave) — BLE RPA resolution, radar, and mapping
- Built with [Flask](https://flask.palletsprojects.com/), [DuckDB](https://duckdb.org/), [Scapy](https://scapy.net/), [bleak](https://github.com/hbldh/bleak), [Leaflet](https://leafletjs.com/), [React](https://react.dev/), [Vite](https://vite.dev/), [Zustand](https://github.com/pmndrs/zustand), [Recharts](https://recharts.org/), [TanStack Table](https://tanstack.com/table)

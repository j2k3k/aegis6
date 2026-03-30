# Aegis-6 KERNELCON

**WiFi 6 + BLE Passive Threat Detection Platform**

Real-time wireless threat detection with a web dashboard, 53-rule detection engine, device identity tracking, behavioral analysis, RF hunt mode, configurable environment profiles, and optional BLE radar/map integration via [btrpa-scan](https://github.com/HackingDave/btrpa-scan).

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Tests](https://img.shields.io/badge/tests-2%2C564%20passing-brightgreen) ![License: PolyForm Noncommercial](https://img.shields.io/badge/license-PolyForm%20Noncommercial-purple)

---

## Features

**WiFi Monitoring**
- Passive packet capture across 2.4GHz, 5GHz, and 6GHz bands (WiFi 6/6E)
- UCB1 Multi-Armed Bandit adaptive channel scanning
- WiFi 6 HE Capability fingerprinting (48-bit MAC caps + 88-bit PHY caps)
- TSF clock skew fingerprinting for evil twin detection at the hardware level
- IE ordering fingerprinting for cross-MAC device correlation
- Antenna gain calibration for accurate distance estimation
- PCAP capture with size/duration rotation

**Threat Detection (53 Rules)**
- Evil twin / rogue AP detection (SSID + security + clock skew mismatch)
- Deauthentication flood detection with baseline deviation tracking
- Karma/MANA attack detection (multi-SSID response)
- PMKID credential harvest and sweep detection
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
- KRACK / Kr00k exploit detection
- Reassociation flood detection
- Crypto downgrade detection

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

**Environment Profiles & Threshold System**
- Three-layer threshold resolution: Code Default → Environment Posture → Baseline Context → User Override
- Five built-in environment profiles: `secure_facility` (0.3x attack sensitivity), `corporate` (1.0x balanced), `conference` (3.0x traffic tolerance), `field_ops` (0.5x strict), `home_lab` (2.0x relaxed)
- Per-threshold provenance tracking: every threshold carries its source — "user", "environment", "environment+baseline", or "default"
- 40+ configurable thresholds across categories: attack, traffic, behavioral, timing, structural, policy
- Live preview of threshold changes before applying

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
- Cross-protocol WiFi×BLE device correlation
- BLE identity clustering (fingerprint-based MAC rotation grouping)
- Optional integration with [btrpa-scan](https://github.com/HackingDave/btrpa-scan)

**Dashboard (KERNELCON UI)**
- React 18 SPA with resizable panels, maximizable sections, and pop-out system tray
- Device Intelligence panel: unified WiFi + BLE table with risk scores
- Operations Timeline: interleaved alerts, notes, AI findings, P2P sessions
- Mesh topology graph (D3 force layout) and Leaflet GPS map (dark/light mode tiles)
- Hunt Mode tab with radar display, compass rose, and real-time RSSI sparkline
- Rules Engine with expandable rule detail (description, cooldown, score, triggers)
- Omni-search (Cmd+K) across devices, alerts, and notes
- Security Posture dashboard with encryption/band distribution analysis
- Channel state heatmap with DFS event tracking
- Monitored Networks compliance panel with auto-discovery
- Asset inventory with authorization management
- Disconnect analytics with per-source reason code breakdown
- System Tray: Hardware, Thresholds, Attack Chains, Probe Intel, BLE Clusters, Cross-Protocol, OUI, Debug, Settings
- All icons are inline SVGs — no external icon dependencies

**Alerting**
- 53-rule detection engine with per-rule cooldowns and severity levels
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

**CI/CD**
- GitHub Actions pipeline: ruff lint + mypy type check + 2,564 pytest tests + frontend build
- Runs on Python 3.10 and 3.11, Node.js 20
- Pull-based deployment model for Raspberry Pi

---

## Quick Start

### Requirements

- Python 3.10+
- Linux recommended for full functionality (WiFi monitor mode, BLE, GPS)
- Windows supported in dashboard-only / PCAP replay / analysis mode

### Install

```bash
git clone https://github.com/YOUR_USERNAME/aegis6.git
cd aegis6

# Core install (dashboard + analysis — no root or hardware needed)
pip install -e .

# Full install with hardware support (Linux, needs root for monitor mode)
pip install -e ".[dev]"
```

### Run

```bash
# Linux (full functionality — needs root for monitor mode)
sudo python main.py

# Windows (dashboard + PCAP replay only)
python main.py

# Start fresh — wipe all data from previous sessions
python main.py --fresh
```

Open `http://localhost:5000` in your browser.

### CLI Flags

| Flag | Description |
|------|-------------|
| `--fresh` | Wipe all collected data, alerts, and trained models on startup. Keeps config and authorized devices. |

You can also reset at runtime from the dashboard: **System Tray → Settings → Maintenance → Full Reset**.

### First-Run Setup

On first boot, Aegis-6 launches only the web dashboard — hardware services (WiFi, BLE, GPS) are deferred until you complete the setup wizard. The wizard opens automatically and walks through: **Hardware Detection** (scans for WiFi adapters, BLE interfaces, GPS), **OUI Database** (downloads the IEEE MAC vendor database), **Environment Profile** (select your deployment context), **Channel Configuration** (select bands and channels to scan), **PCAP Upload** (optionally load captures for replay), and **Review & Start** (persists config and starts all services).

You can re-run setup anytime from System Tray → Setup tab.

---

## Testing

All 2,564 tests run without hardware, root, or a WiFi adapter.

```bash
# Run all tests
python -m pytest tests/ -q

# Run with verbose output
python -m pytest tests/ -v

# Run a specific test file
python -m pytest tests/test_rules_engine.py -v
```

### Test Coverage (2,564 tests across 78 files)

| Test File | Tests | Coverage |
|---|---|---|
| `test_btrpa.py` | 106 | BLE RPA resolution, bridge, scanning |
| `test_models.py` | 79 | Data models, serialization, validation |
| `test_antenna_gps.py` | 78 | GPS handler, antenna calibration |
| `test_autoencoder.py` | 76 | Anomaly detection autoencoder |
| `test_btrpa_bridge.py` | 75 | btrpa-scan integration bridge |
| `test_adversarial_detect.py` | 66 | Adversarial detection engine |
| `test_risk_scoring.py` | 66 | Device risk scoring |
| `test_aegis6.py` | 64 | Core: models, analysis, state, config |
| `test_rsn_compare.py` | 56 | RSN IE comparison engine |
| `test_mesh_detection.py` | 53 | Mesh network detection |
| _+ 68 more test files_ | 1,845 | Rules, correlation, API, lifecycle, ... |

### Simulation Mode

```bash
python tests/sim.py              # All attack scenarios
python tests/sim.py --all --web  # With dashboard at :5000
python tests/sim.py --list       # List scenarios
```

### Linting & Type Checking

```bash
ruff check .          # Fast Python linting (tuned for real bugs)
mypy --config-file pyproject.toml .  # Type checking
```

---

## Configuration

Configuration is stored in `aegis6.yaml` in the project root. Any setting not specified uses defaults from `config.py`. The file is created automatically after completing the setup wizard.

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
| `environment` | `corporate` | Environment profile (see below) |

### Environment Profiles

Environment profiles adjust detection thresholds for your deployment context. Set via the dashboard (System Tray → Thresholds → Environment Preview) or in config:

| Profile | Attack Multiplier | Traffic Multiplier | Use Case |
|---------|---|----|---|
| `secure_facility` | 0.3x (very strict) | 0.4x | Classified / restricted RF environments |
| `corporate` | 1.0x (default) | 1.0x | Standard office / enterprise |
| `conference` | 2.5x (relaxed) | 3.0x (very relaxed) | KernelCon, DEF CON, high-density events |
| `field_ops` | 0.5x (strict) | 0.6x | Outdoor / tactical deployments |
| `home_lab` | 2.0x (relaxed) | 2.0x | Development and testing |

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

### Raspberry Pi Deployment

Aegis-6 is designed to run on a Raspberry Pi 4/5 with a WiFi 6E adapter. The GitHub Actions CI/CD pipeline builds and tests on every push; the Pi pulls updates from the repo on a schedule or manually.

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
├── main.py                  # Entry point, CLI args, thread orchestration
├── config.py                # Configuration loader (aegis6.yaml + defaults)
├── threshold_resolver.py    # Three-layer threshold resolution engine
├── state.py                 # Global runtime state (thread-safe)
├── state_domains.py         # State domain classes (devices, detection, etc.)
├── models.py                # Data models (DeviceState, BLEDevice, etc.)
├── database.py              # DuckDB storage, batch writer, reset, pruner
├── engine_init.py           # Engine initialization and state restoration
├── thread_defs.py           # Background thread definitions
│
├── handlers/                # Packet processing pipeline
│   ├── wifi_handler.py      # WiFi packet capture + frame dispatch
│   ├── ble_handler.py       # BLE scanning (bleak / hcitool / btrpa)
│   ├── gps_handler.py       # GPS polling (gpsd / serial NMEA)
│   └── data.py              # AirSnitch data path analysis
│
├── rules/                   # Detection rule evaluators (10 modules)
│   ├── eval_rogue.py        # Evil twin, karma, hidden SSID rules
│   ├── eval_attack.py       # Deauth, PMKID, beacon tamper rules
│   ├── eval_mesh.py         # Rogue mesh network detection
│   ├── eval_anomaly.py      # Signal/clock/NAV anomaly rules
│   └── ...                  # Covert channel, burst, tool signatures
│
├── parsers/                 # Protocol parsers
│   ├── rsn.py               # RSN IE parsing (cipher suites, AKM, MFP)
│   ├── wifi6.py             # HE capabilities, trigger frames
│   └── radiotap.py          # Radiotap header parsing
│
├── signal_analysis/         # Signal processing
│   ├── trilateration.py     # RSSI-based position estimation
│   ├── clock_skew.py        # TSF clock skew fingerprinting
│   └── channel_analysis.py  # Channel utilization and congestion
│
├── alerts/                  # Alert pipeline
│   ├── dedup.py             # Alert deduplication
│   ├── escalation.py        # Severity escalation
│   └── human.py             # Human-readable descriptions
│
├── detection/               # Detection engines
│   ├── adversarial.py       # Adversarial behavior detection
│   └── autoencoder.py       # Anomaly detection autoencoder
│
├── rules_engine.py          # 53-rule threat detection engine
├── correlation.py           # Attack chain + P2P + relay detection
├── identity.py              # Device Identity Engine (persistent cross-MAC)
├── behavioral.py            # Behavioral Signature Engine
├── alert_lifecycle.py       # Stateful alert lifecycle manager
├── channel_scheduler.py     # UCB1 Multi-Armed Bandit channel scheduler
├── zone_engine.py           # RSSI zone estimation + geofencing
├── hunt_mode.py             # RF Hunt Mode (Kalman, audio, bearing)
├── risk_scoring.py          # Composite device risk scoring
├── countermeasures.py       # Active response (deauth, CSA)
├── notifications.py         # Webhook delivery (ntfy/Slack/Discord)
├── agent.py                 # AI Agent (optional, LLM-powered analyst)
├── reports.py               # HTML report generation
│
├── web/                     # Web layer (Flask)
│   ├── __init__.py          # Flask app factory
│   ├── routes.py            # Route registration hub
│   ├── routes_core.py       # Device, alert, identity, search endpoints
│   ├── routes_hardware.py   # Monitor, BLE, GPS, PCAP, antenna endpoints
│   ├── routes_sensor.py     # PCAP upload/replay, export, networks
│   ├── routes_system.py     # Thresholds, environments, posture, wizard
│   ├── routes_engines.py    # Rules, channels, zones, hunt, correlation
│   ├── routes_ops.py        # Notes, baselines, missions, reset, IRK
│   ├── routes_oui.py        # OUI database management
│   ├── routes_agent.py      # AI agent chat and tools
│   ├── responses.py         # Standardized API response helpers
│   ├── events.py            # SSE emitter (real-time push)
│   └── frontend/            # KERNELCON React SPA
│       ├── dist/            # Pre-built (no Node.js needed to run)
│       └── src/             # React 18 source (74 components)
│
├── tests/                   # 2,564 tests across 78 files
│   ├── conftest.py          # Shared fixtures
│   ├── sim.py               # Attack simulation mode
│   └── test_*.py            # Test modules
│
├── .github/workflows/
│   └── test.yml             # CI: ruff + mypy + pytest + frontend build
│
├── pyproject.toml           # Package config, deps, tool settings
└── aegis6.yaml              # Runtime configuration (user-created)
```

---

## API Endpoints (215 routes across 8 modules)

All endpoints are under `http://localhost:5000/api/`. Key endpoints:

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/system/status` | GET | System status + device counts |
| `/api/system/services` | GET | Subsystem health |
| `/api/system/reset` | POST | Full data reset (keeps config) |
| `/api/devices` | GET | Live WiFi devices |
| `/api/ble_devices` | GET | Live BLE devices |
| `/api/alerts` | GET | Recent alerts |
| `/api/alerts/live` | GET | Active stateful alerts (lifecycle) |
| `/api/alerts/live/<id>/resolve` | POST | Resolve an alert |
| `/api/rules` | GET | Rules engine status (53 rules) |
| `/api/identities` | GET | Device identities (paginated) |
| `/api/identities/<id>/authorize` | PUT | Set identity authorization |
| `/api/thresholds` | GET | All thresholds with source provenance |
| `/api/thresholds/preview/<env>` | GET | Preview environment profile |
| `/api/channels/stats` | GET | Channel statistics |
| `/api/channels/state` | GET | Per-channel utilization heatmap |
| `/api/zones/summary` | GET | Device count per proximity zone |
| `/api/hunt/start` | POST | Start hunt mode |
| `/api/hunt/stop` | POST | Stop hunt mode |
| `/api/hunt/status` | GET | Hunt telemetry |
| `/api/networks/monitored` | GET | Monitored network definitions |
| `/api/networks/monitored/status` | GET | Compliance status |
| `/api/assets/inventory` | GET | Asset inventory with auth states |
| `/api/setup/detect` | GET | First-run hardware detection |
| `/api/setup/complete` | POST | Mark setup done, start services |
| `/api/stream` | GET | SSE real-time events |

---

## KERNELCON UI Development

The frontend is pre-built in `web/frontend/dist/` — end users do **not** need Node.js.

Developers making UI changes:

```bash
cd web/frontend && npm ci && npm run build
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

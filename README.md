# Aegis-6 KERNELCON

**WiFi 6 + BLE Passive Threat Detection Platform**

Real-time wireless threat detection with a web dashboard, 89-rule detection engine, gated collection with ingestion filters, device identity tracking, behavioral analysis, RF hunt mode, configurable environment profiles, and optional BLE radar/map integration via [btrpa-scan](https://github.com/HackingDave/btrpa-scan).

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Tests](https://img.shields.io/badge/tests-127%20files-brightgreen) ![License: Elastic-2.0](https://img.shields.io/badge/license-Elastic--2.0-blue)

---

## Quick Start

### Requirements

- Python 3.10+
- Linux with root for full functionality (WiFi monitor mode, BLE, GPS)
- Windows supported in dashboard-only / PCAP replay / analysis mode

### Install

```bash
git clone https://github.com/j2k3k/aegis6.git
cd aegis6
pip install -e ".[dev]"
```

### Run

```bash
# Linux — needs root for monitor mode, BLE, GPS
sudo python main.py

# Windows — dashboard + PCAP replay only
python main.py
```

Open `http://localhost:5000` in your browser.

### First Run

On first boot, Aegis-6 auto-generates an API key and saves it to `~/.aegis6/api_key` (or `/root/.aegis6/api_key` under sudo). The key and its file path are printed to the console at startup. You need this key to log in to the dashboard.

The API key is **never** written to `aegis6.yaml` or committed to version control. It only lives in the key file. You can also set it via the `AEGIS6_API_KEY` environment variable.

Hardware services (WiFi, BLE, GPS) are deferred until you complete the setup wizard, which opens automatically in the dashboard. The wizard walks through hardware detection, OUI database download, environment profile selection, collection focus (ingestion filter preset or custom filter selection), channel configuration, and starting all services.

**Gated Collection:** Every boot resets `collection_armed` to false. The operator must explicitly re-arm collection through the setup wizard or the resume screen before sniffers start capturing. This prevents accidental data collection.

### CLI Flags

| Flag | Description |
|------|-------------|
| `--fresh` | Wipe all collected data, alerts, and trained models. Keeps config and authorized devices. |
| `--erase` | Full factory reset — deletes database, config, API keys, captures, missions, reports, OUI cache. Prompts for confirmation (use `--yes` to skip). Mutually exclusive with `--fresh`. |
| `--debug` | Enable debug logging — verbose engine init, threshold details, thread list. |
| `--host` | Bind address (e.g. `0.0.0.0`). Auto-configures CSRF and requires API key for non-loopback. |
| `--port` | Dashboard port (default 5000). |
| `--json-log` | Output structured JSON logs instead of plain text. |
| `--yes` | Skip confirmation prompts (for `--erase`). |

---

## Features

### WiFi Monitoring
- Passive packet capture across 2.4GHz, 5GHz, and 6GHz bands (WiFi 6/6E)
- UCB1 Multi-Armed Bandit adaptive channel scanning
- WiFi 6 HE Capability fingerprinting (48-bit MAC caps + 88-bit PHY caps)
- TSF clock skew fingerprinting for evil twin detection at the hardware level
- IE ordering fingerprinting for cross-MAC device correlation
- Antenna gain calibration for accurate distance estimation
- PCAP capture with size/duration rotation

### Threat Detection (89 Rules)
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
- Reassociation flood and crypto downgrade detection

### Threat Tool Signatures
- WiFi Pineapple detection (Hak5 OUI + PineAP/karma SSID pool behavior)
- Flipper Zero WiFi activity (ESP32 OUI + deauth/beacon flood indicators)
- Evil twin tooling detection (hostapd-mana karma, wifiphisher clone-after-deauth)
- Rogue USB WiFi implant detection (O.MG cable patterns: close-range, data-only, Espressif/Realtek)
- Dedicated deauth tool detection (ESP8266/ESP32 deauther, aireplay-ng)

### Device Identity Engine
- Persistent device identities that survive MAC rotation
- Three matching axes: fingerprint similarity, clock skew (±0.5 ppm), IE order hash
- Bayesian confidence accumulation across observations
- Per-identity authorization, tagging, and alert history
- DuckDB persistence across restarts

### Behavioral Signature Engine
- Casing detection (repeated visits at same time of day across sessions)
- Loitering detection (sustained probe presence without association)
- Probe cadence anomaly (sudden timing shift indicating tool swap or mode change)
- Erratic RSSI detection (rapid signal fluctuations suggesting movement or manipulation)
- Shadow network detection (device operating as both AP and client)

### Environment Profiles & Threshold System
- Three-layer threshold resolution: Code Default → Environment Posture → Baseline Context → User Override
- Five built-in environment profiles: `secure_facility` (0.3x), `corporate` (1.0x), `conference` (3.0x), `field_ops` (0.5x), `home_lab` (2.0x)
- Per-threshold provenance tracking — every threshold carries its source
- 60+ configurable thresholds across categories: attack, traffic, behavioral, timing, structural, policy
- Live preview of threshold changes before applying

### Stateful Alert Lifecycle
- Alerts evolve through states: CREATED → ENRICHED → ESCALATED → RESOLVED
- Bayesian confidence accumulation with corroborating evidence
- Automatic severity upgrades after repeated corroboration
- Auto-resolve for transient alerts (deauth floods: 5min, evil twins: 1hr)
- Per-identity alert history and operator resolution workflow

### RSSI Zone Estimation + Geofencing
- RSSI-based proximity zones: IMMEDIATE (<10ft), NEAR (10-50ft), MEDIUM (50-150ft), FAR (150-500ft), DISTANT (>500ft)
- EMA-smoothed RSSI prevents zone flapping
- Configurable geofence policies (alert, suppress, watch) per zone
- Alert suppression for distant devices (reduces alert fatigue)

### Credential Leak Detection
- K-Anonymity based credential checking against wpa-sec API
- SHA-1 hash prefix lookup (only 5-char prefix sent — full hash never leaves the device)
- Batch checking on configurable interval
- Alerts when captured handshakes match known-compromised credentials

### Hunt Mode — RF Device Homing
- Kalman-filtered RSSI gradient tracking ("warmer/colder" homing)
- Median pre-filter → 2-state Kalman → trend classifier → proximity zone pipeline
- Audio Geiger-counter clicks (rate proportional to signal strength via simpleaudio)
- Bearing scan with directional antenna (peak detection) or body shielding (omni)
- Compass rose polar RSSI plot and radar proximity display
- GPS heatmap trail recording
- Channel locking for maximum sample rate during active hunts

### BLE Scanning
- Bluetooth Low Energy device discovery (via bleak or hcitool fallback)
- BLE RPA (Resolvable Private Address) resolution via IRK management
- MAC randomization detection
- RSSI anomaly detection for BLE relay/replay attacks
- Cross-protocol WiFi×BLE device correlation
- BLE identity clustering (fingerprint-based MAC rotation grouping)
- Optional integration with [btrpa-scan](https://github.com/HackingDave/btrpa-scan)

### Dashboard (KERNELCON UI)
- React 19 SPA with Vite 8 + Tailwind CSS 4 + Zustand 5
- 99 components, resizable panels, maximizable sections, pop-out system tray
- Device Intelligence panel: unified WiFi + BLE table with risk scores
- Operations Timeline: interleaved alerts, notes, AI findings, P2P sessions
- Mesh topology graph (D3 force layout) and Leaflet GPS map (dark/light mode tiles)
- Hunt Mode tab with radar display, compass rose, and real-time RSSI sparkline (fixed viewBox scaling)
- Rules Engine with expandable rule detail (description, cooldown, score, triggers, per-rule enable/disable)
- Health tab with performance metrics, detection rule hit chart, and service status grid
- Inventory tab with device class column and multi-sort (risk, type, class, signal)
- Omni-search (Cmd+K) across devices, alerts, and notes
- Security Posture dashboard with encryption/band distribution analysis
- Channel state heatmap with DFS event tracking
- Monitored Networks compliance panel with auto-discovery
- Asset inventory with authorization management
- Disconnect analytics with per-source reason code breakdown
- All icons are inline SVGs — no external icon dependencies

### Gated Collection & Ingestion Filters
- Collection gating: `collection_armed` resets to false on every boot — operator must explicitly re-arm before capture starts
- Setup wizard Collection Focus phase with 6 presets: full_spectrum, rogue_ap_hunt, rogue_mesh_detection, attack_detection, client_tracking, custom
- Ingestion filters at the pipeline level: per-frame-type (beacons, probes, deauth, management, control, data), per-device-class (AP, client, mobile, IoT, infrastructure, attack-tool, unknown), and BLE toggle
- Lightweight resume screen for restarts (re-arm without full wizard)
- Dashboard display filters: per-device-class HIDE/DIM/SHOW visibility cycling
- Persistent "Filtered" banner when ingestion filters are active
- Runtime filter toggle in Settings > Collection
- Device search: MAC, OUI prefix, vendor name, SSID, or fuzzy — with association reveal showing all devices communicating with matches

### Alerting
- 89-rule detection engine with per-rule cooldowns, severity levels, and per-rule enable/disable (FEATURE_DRIFT, GRADIENT_MASKING off by default)
- Webhook notifications (ntfy, Slack, Discord, generic)
- Audio alerts
- Human-readable alert descriptions with operator guidance
- Composite risk scoring per device

### Countermeasures (Active Response)

Aegis6 includes an optional active response capability that can disrupt confirmed threats by sending deauthentication frames. This is **disabled by default** and requires explicit operator opt-in.

**How it works:** When enabled, the countermeasure engine monitors HIGH and CRITICAL rule violations (evil twin, karma attack, deauth flood). Upon detection, it sends 802.11 deauthentication packets to the offending BSSID, disrupting client connections to rogue APs.

**Safety guards:**
- Disabled by default — must be toggled via `POST /api/countermeasures/toggle` with `X-Confirm: yes` header
- Requires the WiFi adapter to be in active monitor mode (`state.monitor_mode_active`)
- Only targets BSSIDs already classified as attacking by the rules engine
- All actions are logged to `countermeasure_log` in the database with timestamp, target, action, and packet count
- Cannot be enabled in PCAP replay / offline mode

**Activation:**
```bash
curl -X POST http://localhost:5000/api/countermeasures/toggle \
  -H "X-Confirm: yes" -H "X-API-Key: YOUR_KEY"
```

**Limitations:**
- Deauth frames are trivially ignored by WPA3-compliant clients with Protected Management Frames (PMF/802.11w) enabled
- Only effective against unprotected or WPA2-only networks
- Single-adapter constraint means countermeasure transmission competes with passive monitoring — you may miss frames while transmitting
- No channel-switch announcement (CSA) injection — only deauth responses
- Some jurisdictions may restrict transmission of deauth frames; verify local regulations before enabling

**What it does NOT do:** Aegis6 does not jam, block at the network layer, quarantine clients, or perform any active probing. Countermeasures are strictly reactive deauth responses to confirmed attacks.

### Resilient Startup
- First-run setup wizard auto-detects hardware, downloads OUI database, configures interfaces
- Hardware services deferred until setup completes — no wasted retry loops
- Collection gated behind explicit operator re-arm on every boot
- Boots and runs the dashboard even when hardware isn't available
- Each subsystem starts independently with graceful degradation
- Clean startup output — use `--debug` for verbose engine/thread details
- Thread monitor with automatic restart for crashed background threads

---

## Security

### API Key Authentication

The API key is auto-generated on first run using `secrets.token_urlsafe(32)` and saved to `~/.aegis6/api_key` with `0600` permissions. The key is **never** written to `aegis6.yaml`.

Priority order: `AEGIS6_API_KEY` env var → key file → auto-generate.

Authentication methods: `X-API-Key` header (programmatic) or session cookie (browser, set via `POST /api/auth/login`). Query-param auth is not supported.

Non-loopback bind (`0.0.0.0`) requires an API key — startup is refused otherwise.

### Key Rotation

Rotate the API key from the dashboard (Settings → Security → Rotate Key) or via `POST /api/auth/rotate`. This generates a new key, saves it to the key file, and invalidates all existing sessions.

### Additional Security
- CSRF protection via Origin/Referer validation on state-changing requests
- Per-IP rate limiting (token bucket, configurable via `api_rate_limit`/`api_rate_burst`)
- Session cookies: `HttpOnly`, `SameSite=Strict`
- HMAC-based API key comparison (timing-safe)
- Input validation on all endpoints (MAC, SSID, integer params)
- Generic error messages (no exception details leaked to clients)

---

## Configuration

Configuration is stored in `aegis6.yaml` in the project root. Created automatically on first run with defaults. Secrets (API key) are excluded from this file.

Key settings:

| Setting | Default | Description |
|---------|---------|-------------|
| `wifi_interface` | `wlan1mon` | Monitor mode interface |
| `ble_enabled` | `true` | Enable BLE scanning |
| `antenna_gain_dbi` | `5.0` | Antenna gain for distance calc |
| `web_host` | `127.0.0.1` | Bind address (`0.0.0.0` requires api_key) |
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

The GPS handler auto-detects USB serial receivers (BU-353N, u-blox, etc.) and their baud rate via direct serial NMEA parsing. No gpsd dependency is required. If auto-detection fails, set explicitly in `aegis6.yaml`:

```yaml
gps_serial_port: "/dev/ttyUSB0"
gps_serial_baud: 4800
```

**Permissions:** On Linux, ensure your user is in the `dialout` group: `sudo usermod -aG dialout $USER` (then log out and back in).

### Raspberry Pi Deployment

Aegis-6 runs on Raspberry Pi 4/5 with a WiFi 6E adapter. Install:

```bash
sudo git clone https://github.com/j2k3k/aegis6.git /opt/aegis6
cd /opt/aegis6
sudo pip install -e ".[dev]"
sudo python main.py
```

The API key is stored at `/root/.aegis6/api_key` (since you run with `sudo`). Read it with `sudo cat /root/.aegis6/api_key`.

To access the dashboard from another device on your network (e.g. a laptop), bind to all interfaces:

```bash
sudo python3 main.py --host 0.0.0.0
```

This automatically configures `aegis6.yaml` with the correct `web_host`, CSRF allowed origins, and API key requirement for non-loopback access. Then open `http://<pi-ip>:5000` from any browser on the same network.

For systemd service, create `/etc/systemd/system/aegis6.service`:

```ini
[Unit]
Description=Aegis-6 WiFi Threat Detection
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/aegis6
ExecStart=/usr/bin/python3 main.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Then: `sudo systemctl enable aegis6 && sudo systemctl start aegis6`

Updates: `cd /opt/aegis6 && sudo git pull && sudo systemctl restart aegis6`

---

## Testing

All tests run without hardware, root, or a WiFi adapter.

```bash
python -m pytest tests/ -q           # Run all tests
python -m pytest tests/ -v           # Verbose
python -m pytest tests/test_rules_engine.py -v  # Specific file
```

### Test Coverage (127 test files)

| Test File | Tests | Coverage |
|---|---|---|
| `test_btrpa.py` | 106 | BLE RPA resolution, bridge, scanning |
| `test_agent.py` | 100+ | AI agent tools, reasoning, memory |
| `test_models.py` | 79 | Data models, serialization, validation |
| `test_antenna_gps.py` | 78 | GPS handler, antenna calibration |
| `test_autoencoder.py` | 76 | Anomaly detection autoencoder |
| `test_btrpa_bridge.py` | 75 | btrpa-scan integration bridge |
| `test_adversarial_detect.py` | 66 | Adversarial detection engine |
| `test_risk_scoring.py` | 66 | Device risk scoring |
| `test_config.py` | 43 | Configuration, thresholds, key management |
| _+ 118 more test files_ | 2,429 | Rules, correlation, API, lifecycle, ... |

### Simulation Mode

```bash
python tests/sim.py              # All attack scenarios
python tests/sim.py --all --web  # With dashboard at :5000
python tests/sim.py --list       # List scenarios
```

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
├── main.py                  # Entry point, --fresh/--debug flags, thread orchestration
├── config.py                # Config loader, API key management, secret exclusions
├── config_schema.py         # Typed config accessor (TypedConfig dataclass), ingestion presets
├── device_classifier.py     # Device classification (OUI, vendor, behavioral, name-based)
├── state.py                 # Global runtime state (thread-safe, lock hierarchy)
├── state_domains.py         # State domain classes (DeviceDomain, DetectionDomain, etc.)
├── models.py                # Data models (DeviceState, BLEDevice, etc.)
├── engine_init.py           # ENGINE_MANIFEST + init orchestration
├── thread_defs.py           # Background thread definitions + deferred startup
├── oui_country.py           # OUI vendor → registration country mapping
│
├── analysis/                # Signal analysis package
│   ├── channels.py          # Channel tables (2G/5GHz/6GHz), frequency mapping
│   ├── serialization.py     # Device serialization, classification cache (FIFO)
│   ├── entropy.py           # Shannon entropy scoring
│   ├── fingerprint.py       # MAC fingerprint extraction, clustering
│   ├── timing.py            # Timing analysis
│   ├── mac_utils.py         # MAC randomization detection, authorization checks
│   ├── vendor_clusters.py   # Vendor cluster info
│   ├── learning.py          # Learning mode (baseline device capture)
│   ├── clock_skew.py        # TSF clock skew recording and comparison
│   ├── device_brand.py      # Device brand inference
│   ├── ess_grouping.py      # ESS grouping logic
│   ├── mesh_utils.py        # Mesh network utilities
│   ├── roaming_tracker.py   # Roaming event tracking
│   ├── temporal_correlation.py # Temporal correlation analysis
│   └── granger_causality.py # Granger causality testing
│
├── engines/                 # Detection engines (40 modules)
│   ├── rules_engine.py      # 89-rule threat detection engine
│   ├── correlation.py       # Attack chain + P2P + relay detection
│   ├── identity.py          # Device Identity Engine (persistent cross-MAC)
│   ├── behavioral.py        # Behavioral Signature Engine
│   ├── alert_lifecycle.py   # Stateful alert lifecycle manager
│   ├── channel_scheduler.py # UCB1 Multi-Armed Bandit channel scheduler
│   ├── zone_engine.py       # RSSI zone estimation + geofencing
│   ├── hunt_mode.py         # RF Hunt Mode (Kalman, audio, bearing)
│   ├── risk_scoring.py      # Composite device risk scoring
│   ├── autoencoder.py       # NumPy neural net anomaly detection
│   ├── adversarial_detect.py# Adversarial presence detection (100-point scoring)
│   ├── rsn_compare.py       # RSN IE fingerprinting + deauth baseline
│   ├── cross_protocol.py    # WiFi↔BLE device correlation
│   ├── attack_chains.py     # Multi-step attack pattern matching
│   ├── probe_intel.py       # Client probe behavior analysis
│   ├── ble_cluster.py       # BLE fingerprint clustering
│   ├── credential_leak.py   # K-Anonymity credential leak checking
│   ├── clock_skew.py        # Clock skew background thread
│   ├── threshold_resolver.py# Three-layer threshold resolution engine
│   ├── btrpa_bridge.py      # btrpa-scan integration
│   ├── ie_fingerprint.py    # IE fingerprint engine
│   ├── ml_profiler.py       # ML device profiling
│   ├── bayesian_scorer.py   # Bayesian confidence scoring
│   ├── spectrum_anomaly.py  # Spectrum anomaly detection
│   ├── coverage_analysis.py # Coverage analysis
│   ├── detection_metrics.py # Detection performance metrics
│   └── ...                  # baseline, countermeasures, heatmap, pcap, etc.
│
├── handlers/                # Packet processing pipeline
│   ├── pipeline.py          # Frame dispatch with ingestion filter gating
│   ├── beacon.py            # Beacon frame processing
│   ├── probe.py             # Probe request/response processing
│   ├── data.py              # Data frame + AirSnitch analysis
│   ├── mgmt.py              # Management frame processing
│   ├── shared.py            # Shared handler utilities
│   └── common.py            # Common handler utilities
│
├── rules/                   # Detection rule evaluators (13 evaluator modules)
│   ├── eval_rogue.py        # Evil twin, karma, hidden SSID rules
│   ├── eval_rogue_classify.py # Rogue AP classification
│   ├── eval_attack.py       # Deauth, PMKID, beacon tamper rules
│   ├── eval_mesh.py         # Rogue mesh network detection
│   ├── eval_anomaly.py      # Signal/clock/NAV anomaly rules
│   ├── eval_tools.py        # Pineapple, Flipper, deauth tool signatures
│   ├── eval_ble.py          # BLE anomaly and correlation rules
│   ├── eval_downgrade.py    # Cryptographic downgrade detection
│   ├── eval_eap_downgrade.py # EAP downgrade detection
│   ├── eval_network.py      # Open/WEP/monitored network rules
│   ├── eval_asset.py        # Unauthorized device detection
│   ├── eval_disconnect.py   # Disconnect pattern analysis
│   └── eval_protocol.py     # Protocol-level rule evaluators
│
├── parsers/                 # Protocol parsers
│   ├── rsn.py               # RSN IE parsing (cipher suites, AKM, MFP)
│   ├── wifi6.py             # HE capabilities, trigger frames
│   └── ie.py                # Information element parsing
│
├── alerts/                  # Alert pipeline
│   ├── dedup.py             # Alert deduplication
│   ├── escalation.py        # Severity escalation
│   ├── lifecycle.py         # Alert state machine
│   ├── post_filter.py       # Post-processing alert filters
│   └── records.py           # Alert record storage
│
├── detection/               # Detection modules
│   ├── airsnitch.py         # AirSnitch attack vector detection
│   ├── anomaly.py           # Signal anomaly detection
│   ├── deauth.py            # Deauth statistical analysis
│   ├── exfil.py             # Data exfiltration detection
│   ├── mesh.py              # Mesh network detection
│   ├── mesh_handler.py      # Mesh event handling
│   ├── esp_mesh.py          # ESP-MESH-LITE detection
│   ├── c2_detect.py         # Command & control detection
│   ├── mc_mitm.py           # MC-MitM detection
│   └── pmkid_harvest.py     # PMKID harvest detection
│
├── web/                     # Web layer (Flask + Waitress)
│   ├── __init__.py          # Flask app factory, CSRF, rate limiting, auth
│   ├── routes.py            # Route registration hub
│   ├── routes_core.py       # Device, alert, identity, search, device search endpoints
│   ├── routes_hardware.py   # Monitor, BLE, GPS, antenna, collection gating, ingestion filters
│   ├── routes_sensor.py     # PCAP upload/replay, export, networks
│   ├── routes_system.py     # Thresholds, environments, posture, wizard
│   ├── routes_engines/      # Engine endpoints (split into domain modules)
│   │   ├── analytics.py     # Risk trends, detection stats, chain stats
│   │   ├── detection.py     # Autoencoder, adversarial, RSN, deauth
│   │   ├── protocols.py     # Cross-protocol, attack chains, probe intel, BLE
│   │   ├── channels.py      # MAB scheduler, channel state, signal tracks
│   │   ├── spatial.py       # Bearing, zones, hunt mode, trilateration
│   │   ├── identity.py      # Identity engine, assets, alert lifecycle
│   │   └── status.py        # Engine status, mesh, credential leak
│   ├── routes_ops.py        # Notes, baselines, missions, reset, IRK
│   ├── routes_oui.py        # OUI database management
│   ├── routes_agent.py      # AI agent chat and tools
│   ├── routes_investigations.py # Investigation workflows
│   ├── config_helpers.py    # Config snapshot/rollback helpers
│   ├── validators.py        # Shared validation (_valid_mac, _clamp_int, etc.)
│   ├── responses.py         # Standardized API response helpers
│   ├── middleware.py         # Request middleware
│   ├── dashboard.py         # Dashboard helpers
│   ├── route_constants.py   # Shared route constants
│   ├── events.py            # Live polling endpoint (/api/live/all)
│   ├── mesh_viz.py          # Mesh topology visualization
│   └── frontend/            # KERNELCON React SPA
│       ├── dist/            # Pre-built (no Node.js needed to run)
│       └── src/             # React 19 source (99 components)
│
├── tests/                   # 127 test files
│   ├── conftest.py          # Shared fixtures, autouse state reset
│   ├── sim.py               # Attack simulation mode
│   └── test_*.py            # Test modules
│
├── .github/workflows/
│   └── test.yml             # CI: ruff + mypy + pytest + frontend build
│
├── pyproject.toml           # Package config, deps, tool settings
└── aegis6.yaml              # Runtime config (auto-created, secrets excluded)
```

---

## CI/CD

GitHub Actions pipeline runs on every push and PR to `main`:

- **Backend**: ruff lint + mypy type check + pytest (Python 3.10 + 3.11)
- **Frontend**: Node.js 22 + `npm ci` + `npm run build`
- **Pi deployment**: pull-based — `git pull` on the Pi, restart service

---

## KERNELCON UI Development

The frontend is pre-built in `web/frontend/dist/` — end users do **not** need Node.js.

Developers making UI changes:

```bash
cd web/frontend && npm ci && npm run build
```

---

## AI Agent (Aegis Analyst)

Optional LLM-powered RF security analyst. Add to `aegis6.yaml`:

```yaml
agent:
  enabled: true
  provider: "openai"       # openai | ollama | litellm
  model: "gpt-4o-mini"
  base_url: ""             # for ollama: http://localhost:11434/v1
```

Set the API key via `AEGIS_AGENT_API_KEY` environment variable (not in yaml).

Works with any OpenAI-compatible API (Ollama, LiteLLM, vLLM, etc.).

---

## btrpa-scan Integration

[btrpa-scan](https://github.com/HackingDave/btrpa-scan) adds BLE RPA resolution, GPS device mapping, distance estimation, and proximity alerts.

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

## Additional Documentation

- [API.md](API.md) — Full API reference (216 endpoints)
- [ARCHITECTURE.md](ARCHITECTURE.md) — System architecture, data flow, component design
- [THREADING.md](THREADING.md) — Threading model, lock hierarchy, thread-safe patterns
- [docs/design-ingestion-filter.md](docs/design-ingestion-filter.md) — Ingestion filter design

---

## License

**Elastic License 2.0 (ELv2)** — free to use, modify, and self-host for any purpose. You may not offer Aegis-6 as a hosted or managed service, and you may not remove or circumvent license key functionality. See [LICENSE](LICENSE) for full terms.

For commercial licensing inquiries (OEM, resale, managed service), contact Jacob Knowlton.

---

## Credits

- [btrpa-scan](https://github.com/HackingDave/btrpa-scan) by [@HackingDave](https://github.com/HackingDave) — BLE RPA resolution, radar, and mapping
- Built with [Flask](https://flask.palletsprojects.com/), [DuckDB](https://duckdb.org/), [Scapy](https://scapy.net/), [bleak](https://github.com/hbldh/bleak), [Leaflet](https://leafletjs.com/), [React](https://react.dev/), [Vite](https://vite.dev/), [Zustand](https://github.com/pmndrs/zustand), [Recharts](https://recharts.org/), [TanStack Table](https://tanstack.com/table)

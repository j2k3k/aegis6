# Aegis-6 KERNELCON

**WiFi 6 + BLE Threat Detection Platform**

Real-time wireless threat detection with a web dashboard, rules engine, and optional BLE radar/map integration via [btrpa-scan](https://github.com/HackingDave/btrpa-scan).

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![License: MIT](https://img.shields.io/badge/license-MIT-green)

---

## Features

**WiFi Monitoring**
- Passive packet capture across 2.4GHz, 5GHz, and 6GHz bands (WiFi 6/6E)
- 3-phase PSC-first adaptive channel scanning with randomized dwell times
- WiFi 6 HE Capability fingerprinting (48-bit MAC caps + 88-bit PHY caps)
- TSF clock skew fingerprinting for evil twin detection at the hardware level
- Antenna gain calibration for accurate distance estimation
- PCAP capture with size/duration rotation

**Threat Detection**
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
- P2P session tracking

**BLE Scanning**
- Bluetooth Low Energy device discovery (via bleak or hcitool fallback)
- BLE RPA (Resolvable Private Address) resolution via IRK management
- MAC randomization detection
- RSSI anomaly detection for BLE relay/replay attacks
- Optional integration with [btrpa-scan](https://github.com/HackingDave/btrpa-scan) for radar sweep, GPS map, proximity alerts, and distance estimation

**Dashboard (KERNELCON UI)**
- React 18 SPA with two resizable panels + collapsible system tray
- Device Intelligence panel: unified WiFi + BLE table with risk scores, AirSnitch indicators, inline device detail with signal sparklines
- Operations Timeline: interleaved alerts, notes, AI findings, P2P sessions with cross-filtering
- Mesh topology graph (D3 force layout) and Leaflet GPS map
- Omni-search (Cmd+K) across devices, alerts, and notes
- 8-tab System Tray: Hardware, Rules Engine, Services, OUI, Discovery, btrpa, Settings, Setup Wizard
- Dark/light theme, keyboard shortcuts, responsive layout
- Graceful degradation for optional subsystems (AI Agent, btrpa-scan)
- Legacy UI still available via config flag (`ui_frontend: "legacy"` in aegis6.yaml)

**Alerting**
- 31-rule detection engine with per-rule cooldowns and severity levels
- Webhook notifications (ntfy, Slack, Discord, generic)
- Audio alerts
- Human-readable alert descriptions with operator guidance
- Risk scoring per device

**Resilient Startup**
- Boots and runs the dashboard even when hardware isn't available
- Each subsystem (WiFi, BLE, GPS, database) starts independently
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

---

## Testing

All tests live in `tests/` and can run without hardware, root, or a WiFi adapter.

### Unit Tests

```bash
# 64 tests covering models, analysis, state, config, rules, correlation, BLE
python -m pytest tests/test_aegis6.py -v
```

### Phase 1-4 Integration Tests

```bash
# 51 tests covering WiFi 6 fingerprinting, clock skew, MAC de-randomization,
# covert channels, beacon hashing, RSN parsing, trigger frames
python -m pytest tests/test_phase_integration.py -v

# Or with unittest:
python -m unittest tests.test_phase_integration -v
```

### Run All Tests

```bash
python -m pytest tests/ -v
```

### Simulation Mode

The simulator (`tests/sim.py`) runs the full detection pipeline with synthetic packets — no antenna, GPS, or root required. Works on any OS.

```bash
# Run all 7 built-in attack scenarios
python tests/sim.py

# Run a specific scenario
python tests/sim.py --scenario evil_twin

# Replay a real pcap file through the pipeline
python tests/sim.py --pcap captures/example.pcap

# Replay at real-time speed (default is max speed)
python tests/sim.py --pcap captures/example.pcap --speed 1.0

# Run scenarios with the dashboard visible at :5000
python tests/sim.py --all --web

# Simulate GPS movement while running
python tests/sim.py --all --gps-walk

# List available scenarios
python tests/sim.py --list
```

**Built-in scenarios:**

| Scenario | What it tests |
|----------|---------------|
| `evil_twin` | Same SSID on 2 BSSIDs, triggers EVIL_TWIN rule |
| `deauth_flood` | 200 deauths in 2s, triggers DEAUTH_FLOOD rule |
| `mac_randomization` | Randomized MACs with shared IE fingerprints, triggers MAC_DERAND_CLUSTER |
| `beacon_tamper` | IE content change mid-session, triggers BEACON_HASH_CHANGE |
| `covert_channel` | Structured beacon timing patterns, triggers COVERT_CHANNEL |
| `rogue_ap` | WPA3 vs WPA2 downgrade on same SSID, triggers EVIL_TWIN with security mismatch |
| `mixed_traffic` | Realistic blend of beacons, probes, data frames, and deauths |

---

## Configuration

Copy and edit `aegis6.yaml` in the project root. Any setting not specified uses defaults from `config.py`.

Key settings:

| Setting | Default | Description |
|---------|---------|-------------|
| `wifi_interface` | `wlan1mon` | Monitor mode interface |
| `wifi_phy` | `wlan1` | Physical wireless device |
| `enable_6g` | `true` | Scan 6GHz channels |
| `ble_enabled` | `true` | Enable BLE scanning |
| `antenna_gain_dbi` | `5.0` | Antenna gain for distance calc |
| `web_port` | `5000` | Dashboard port |
| `alert_webhook` | _(none)_ | Webhook URL for remote alerts |
| `btrpa_scan_primary` | `false` | Delegate BLE to btrpa-scan |

See `config.py` for the full reference with defaults and comments.

---

## Hardware

### Tested Adapters

- **ALFA AWUS036AXML** — WiFi 6E, tri-band (2.4/5/6GHz), recommended
- **ALFA APA-M25-6E** — 10dBi directional panel antenna
- **Any hci0-compatible BLE adapter** — for Bluetooth scanning
- **GlobalSat BU-353N** — USB GPS receiver (gpsd or direct serial)

### Antenna Profiles

Set `antenna_gain_dbi` in your config when swapping antennas:

| Antenna | Gain | Type |
|---------|------|------|
| Stock rubber duck | 5 dBi | Omni |
| ALFA 9dBi omni | 9 dBi | Omni |
| ALFA APA-M25-6E | 10 dBi | Directional |

---

## btrpa-scan Integration

[btrpa-scan](https://github.com/HackingDave/btrpa-scan) adds BLE radar sweep visualization, GPS device mapping, distance estimation, and proximity alerts.

### Install

```bash
# Clone next to or inside the aegis6 directory
git clone https://github.com/HackingDave/btrpa-scan.git
pip install -r btrpa-scan/requirements.txt
```

### Enable as Primary BLE Scanner

In `aegis6.yaml`:

```yaml
btrpa_scan_primary: true
btrpa_gui_port: 8089
btrpa_environment: "outdoor"  # outdoor | indoor | office
```

When enabled, the Aegis dashboard adds a **BLE Radar** tab that embeds the btrpa-scan GUI with radar sweep and Leaflet GPS map. All device data flows back into Aegis for unified alerting and correlation.

If btrpa-scan is not installed, the dashboard service panel will show install instructions.

---

## Active Countermeasures

> **Warning: Use with caution and only where legally authorized.**

When enabled in the dashboard, Aegis-6 can automatically send deauthentication frames to disrupt detected rogue APs, evil twins, and karma attacks. Countermeasures require monitor mode and root privileges.

---

## Project Structure

```
aegis6/
├── main.py              # Entry point, thread orchestration
├── config.py            # Configuration loader (aegis6.yaml + defaults)
├── state.py             # Global runtime state (thread-safe)
├── models.py            # Data models (DeviceState, BLEDevice, etc.)
├── database.py          # DuckDB storage, batch writer, pruner
├── wifi_handler.py      # WiFi packet capture + analysis
├── ble_handler.py       # BLE scanning (bleak / hcitool / btrpa)
├── gps_handler.py       # GPS polling (gpsd / serial NMEA)
├── analysis.py          # Signal analysis, WiFi 6 parsing, fingerprinting
├── rules_engine.py      # 31-rule threat detection engine
├── correlation.py       # Attack chain + P2P + relay detection
├── btrpa_bridge.py      # btrpa-scan integration bridge
├── countermeasures.py   # Active response (deauth, CSA)
├── notifications.py     # Webhook delivery (ntfy/Slack/Discord)
├── alerts_human.py      # Human-readable alert descriptions
├── agent.py             # AI Agent (optional, LLM-powered analyst)
├── reports.py           # HTML report generation
├── hardware_detect.py   # Hardware auto-detection + monitor mode
├── system_control.py    # System status, PCAP capture
├── oui.py               # MAC vendor lookup
├── web/
│   ├── __init__.py      # Flask app factory
│   ├── routes.py        # API endpoints
│   ├── events.py        # SSE emitter thread (real-time push)
│   ├── dashboard.py     # Serves React SPA or legacy template
│   ├── templates/       # Legacy Jinja2 UI (fallback)
│   └── frontend/        # KERNELCON React SPA
│       ├── dist/        # Pre-built (no Node.js needed to run)
│       ├── src/         # React source (Vite + Zustand + Recharts)
│       ├── setup.sh     # Dev setup script (Linux/macOS)
│       └── setup.ps1    # Dev setup script (Windows)
├── tests/
│   ├── conftest.py      # Shared test config (sys.path setup)
│   ├── test_aegis6.py   # Unit tests (64 tests)
│   ├── test_phase_integration.py  # Phase 1-4 integration tests (51 tests)
│   └── sim.py           # Simulation mode — hardware-free pipeline testing
├── aegis6.yaml          # Configuration file (user-created)
└── requirements.txt     # Python dependencies
```

---

## API Endpoints

All endpoints are under `http://localhost:5000/api/`.

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/system/status` | GET | System status + counts |
| `/api/system/services` | GET | Subsystem health |
| `/api/devices` | GET | Live WiFi devices |
| `/api/ble_devices` | GET | Live BLE devices |
| `/api/signals` | GET | Signal history |
| `/api/alerts` | GET | Recent alerts |
| `/api/probes` | GET | Probe request tracker |
| `/api/rules` | GET | Rules engine status |
| `/api/chains` | GET | Detected attack chains |
| `/api/risk/top` | GET | Top risk-scored devices |
| `/api/btrpa/status` | GET | btrpa-scan bridge status |
| `/api/export/pcap` | GET | Download latest PCAP |
| `/api/export/csv` | GET | Export signals as CSV |
| `/api/reports/generate` | POST | Generate HTML report |
| `/api/notes` | GET/POST | Mission notes (CRUD) |
| `/api/notes/<id>` | DELETE | Soft-delete / purge note |
| `/api/notes/<id>/restore` | POST | Restore soft-deleted note |
| `/api/auth/whoami` | GET | Operator identity |
| `/api/auth/set_operator` | POST | Set operator name |
| `/api/agent/status` | GET | AI Agent status |
| `/api/agent/chat` | POST | Chat with AI Analyst |
| `/api/agent/findings` | GET | Agent findings |
| `/api/agent/history` | GET | Chat history |
| `/api/agent/clear` | POST | Clear chat history |
| `/api/oui/search` | GET | Search OUI database by prefix or vendor |
| `/api/device/<bssid>/detail` | GET | Composite device detail (risk + alerts + probes + chains + airsnitch) |
| `/api/stream` | GET | Server-Sent Events (real-time push) |

---

## KERNELCON UI Development

The frontend is pre-built in `web/frontend/dist/` — end users do **not** need Node.js. Developers making UI changes need to rebuild:

```bash
# Linux/macOS (auto-installs Node.js if needed)
cd web/frontend && ./setup.sh

# Windows PowerShell (uses winget or chocolatey)
cd web\frontend; .\setup.ps1

# Manual (if Node.js 18+ is already installed)
cd web/frontend && npm install && npm run build
```

**Development workflow:**
1. Start Flask backend: `python main.py` (port 5000)
2. Start Vite dev server: `cd web/frontend && npm run dev` (port 3000, proxies `/api/*` to Flask)
3. Edit React source in `web/frontend/src/`
4. When done: `npm run build` to update `dist/`

**To switch back to legacy UI:** set `ui_frontend: "legacy"` in `aegis6.yaml`.

---

## AI Agent (Aegis Analyst)

An optional LLM-powered RF security analyst that provides interactive chat and background anomaly detection. Follows the btrpa-scan pattern — completely optional with graceful degradation.

### Quick Start

1. Install the optional dependency:
   ```bash
   pip install openai
   ```

2. Add to `aegis6.yaml`:
   ```yaml
   agent:
     enabled: true
     provider: "openai"       # openai | ollama | litellm
     api_key: "sk-..."        # or env: AEGIS_AGENT_API_KEY
     model: "gpt-4o-mini"
     base_url: ""             # for ollama: http://localhost:11434/v1
   ```

3. Restart Aegis-6. The Analyst button appears in the tab bar.

### Using with Ollama (Local LLM)

```yaml
agent:
  enabled: true
  provider: "openai"
  api_key: "ollama"
  model: "llama3.1"
  base_url: "http://localhost:11434/v1"
```

The agent uses the OpenAI-compatible client, so any provider with an OpenAI-compatible API works (Ollama, LiteLLM, vLLM, etc.).

## License

MIT — see [LICENSE](LICENSE).

---

## Credits

- [btrpa-scan](https://github.com/HackingDave/btrpa-scan) by [@HackingDave](https://github.com/HackingDave) — BLE RPA resolution, radar, and mapping
- Built with [Flask](https://flask.palletsprojects.com/), [DuckDB](https://duckdb.org/), [Scapy](https://scapy.net/), [bleak](https://github.com/hbldh/bleak), [Leaflet](https://leafletjs.com/), [React](https://react.dev/), [Vite](https://vite.dev/), [Zustand](https://github.com/pmndrs/zustand), [Recharts](https://recharts.org/), [TanStack Table](https://tanstack.com/table)

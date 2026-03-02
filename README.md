# Aegis-6

**WiFi 6 + BLE Threat Detection Platform**

Real-time wireless threat detection with a web dashboard, rules engine, and optional BLE radar/map integration via [btrpa-scan](https://github.com/HackingDave/btrpa-scan).

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![License: MIT](https://img.shields.io/badge/license-MIT-green)

---

## Features

**WiFi Monitoring**
- Passive packet capture across 2.4GHz, 5GHz, and 6GHz bands (WiFi 6/6E)
- Adaptive channel dwell — spends more time on active channels
- Antenna gain calibration for accurate distance estimation
- PCAP capture with rotation

**Threat Detection**
- Evil twin / rogue AP detection (SSID + security mismatch)
- Deauthentication flood detection
- Karma/MANA attack detection (multi-SSID response)
- PMKID credential harvest detection
- Hidden SSID broadcaster tracking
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

**Dashboard**
- Real-time web UI with device tables, signal charts, and alert feed
- GPS tracking with Leaflet map overlay
- Service health monitoring with install guidance for missing components
- Setup wizard with hardware auto-detection
- System control panel (monitor mode, BLE, countermeasures)
- One-click HTML report generation
- PCAP and CSV export
- Mobile-friendly layout

**Alerting**
- Configurable rules engine with per-rule cooldowns and severity levels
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

See `aegis6.yaml` for the full reference with comments.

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

> **⚠️ Use with caution and only where legally authorized.**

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
├── rules_engine.py      # Threat detection rules
├── correlation.py       # Attack chain + P2P detection
├── btrpa_bridge.py      # btrpa-scan integration bridge
├── countermeasures.py   # Active response (deauth, CSA)
├── notifications.py     # Webhook delivery (ntfy/Slack/Discord)
├── alerts_human.py      # Human-readable alert descriptions
├── agent.py             # AI Agent (optional, LLM-powered analyst)
├── analysis.py          # Evil twin + signal analysis
├── reports.py           # HTML report generation
├── hardware_detect.py   # Hardware auto-detection + monitor mode
├── system_control.py    # System status, PCAP capture
├── oui.py               # MAC vendor lookup
├── web/
│   ├── __init__.py      # Flask app factory
│   ├── routes.py        # API endpoints
│   └── dashboard.py     # Single-page dashboard (HTML/CSS/JS)
├── aegis6.yaml          # Configuration file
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
---

## Mission Notes

The Notes tab provides structured mission logging with operator attribution, soft-delete, and full history tracking. Notes are included in generated reports.

### Features

- **Operator name** — manual entry now, future Authentik/Keycloak integration
- **Soft delete** — deleted notes are hidden from reports but recoverable
- **Hard purge** — permanently remove notes when "Show deleted" is checked
- **Mission tagging** — notes auto-tag with the active mission profile name
- **SSE push** — notes update in real-time across all connected dashboards

### API

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/notes` | GET | List notes (`?all=true` includes deleted) |
| `/api/notes` | POST | Create note `{note, operator?}` |
| `/api/notes/<id>` | DELETE | Soft-delete (`?purge=true` for hard delete) |
| `/api/notes/<id>/restore` | POST | Restore a soft-deleted note |
| `/api/auth/whoami` | GET | Current operator name |
| `/api/auth/set_operator` | POST | Set operator name `{name}` |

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

3. Restart Aegis-6. The 🤖 Analyst button appears in the tab bar.

### Configuration

| Setting | Default | Description |
|---------|---------|-------------|
| `agent.enabled` | `false` | Master toggle |
| `agent.provider` | `"openai"` | LLM provider |
| `agent.api_key` | `""` | API key (or `AEGIS_AGENT_API_KEY` env var) |
| `agent.model` | `"gpt-4o-mini"` | Model name |
| `agent.base_url` | `""` | Custom endpoint (required for Ollama) |
| `agent.temperature` | `0.3` | Response temperature |
| `agent.max_tokens` | `1024` | Max response tokens |
| `agent.system_prompt` | `""` | Override default system prompt |
| `agent.auto_review` | `true` | Periodically review device state |
| `agent.review_interval` | `60` | Seconds between background reviews |
| `agent.alert_on_findings` | `true` | Emit findings as dashboard alerts |
| `agent.agent_alert_severity` | `"MEDIUM"` | Default severity for agent alerts |
| `agent.include_devices` | `true` | Feed device data to LLM context |
| `agent.include_alerts` | `true` | Feed alert data to LLM context |
| `agent.include_rules` | `true` | Feed rules status to LLM context |
| `agent.max_context_devices` | `50` | Max devices in context |
| `agent.max_context_alerts` | `30` | Max alerts in context |

### How It Works

- **Chat**: Operators ask questions about the RF environment via the slide-out Analyst panel. The agent receives current device state, alerts, and rules as context.
- **Background review**: When `auto_review` is enabled, the agent periodically analyzes the environment and emits findings as `AGENT_FINDING` alerts (🤖 badge in the alert feed).
- **Zero footprint when disabled**: No button, no panel, no JS loaded, no API calls. The app works identically without it.

### API

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/agent/status` | GET | Agent status and config |
| `/api/agent/chat` | POST | Send message `{message}` |
| `/api/agent/findings` | GET | Background findings (`?limit=20`) |
| `/api/agent/history` | GET | Chat history |
| `/api/agent/clear` | POST | Clear chat history |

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
- Built with [Flask](https://flask.palletsprojects.com/), [DuckDB](https://duckdb.org/), [Scapy](https://scapy.net/), [bleak](https://github.com/hbldh/bleak), [Leaflet](https://leafletjs.com/)
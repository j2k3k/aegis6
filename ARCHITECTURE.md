# Aegis-6 Architecture

## System Overview

Aegis-6 is a passive WiFi 6 / BLE wireless intrusion detection system. It captures 802.11 and Bluetooth Low Energy frames in monitor mode, analyzes them through multiple detection engines, and presents results via a real-time web dashboard.

```
┌─────────────┐    ┌──────────────┐    ┌──────────────┐
│  WiFi Radio  │    │  BLE Radio   │    │  GPS Module  │
│  (monitor)   │    │  (passive)   │    │  (GPSD)      │
└──────┬───────┘    └──────┬───────┘    └──────┬───────┘
       │                   │                   │
       ▼                   ▼                   ▼
┌──────────────────────────────────────────────────────┐
│               Packet Handler Layer                    │
│  wifi_handler.py │ ble_handler.py │ gps_handler.py   │
└──────────────────┬───────────────────────────────────┘
                   │
       ┌───────────┼───────────┐
       ▼           ▼           ▼
┌──────────┐ ┌──────────┐ ┌──────────┐
│  State   │ │  Alert   │ │  Signal  │
│  (lock)  │ │  Queue   │ │  Queue   │
└────┬─────┘ └────┬─────┘ └────┬─────┘
     │            │            │
     ▼            ▼            ▼
┌──────────────────────────────────────────────────────┐
│                Detection Engines                      │
│  Rules │ Autoencoder │ Adversarial │ RSN │ Identity  │
│  Attack Chains │ Cross-Protocol │ Zone │ Behavioral  │
└──────────────────────┬───────────────────────────────┘
                       │
                       ▼
┌──────────────────────────────────────────────────────┐
│                 Persistence Layer                      │
│  DuckDB (single-writer) │ aegis6.yaml (config)       │
└──────────────────────┬───────────────────────────────┘
                       │
                       ▼
┌──────────────────────────────────────────────────────┐
│                   Web Layer                           │
│  Flask │ SSE (real-time) │ React/Vite Dashboard      │
└──────────────────────────────────────────────────────┘
```

## Core Components

### Packet Handlers
- **wifi_handler.py** — Processes 802.11 frames (beacons, probes, data, deauth, action). Extracts metadata, updates device state, feeds detection engines.
- **ble_handler.py** — Processes BLE advertisements. Tracks devices, resolves RPAs via IRK database.
- **gps_handler.py** — Polls GPSD for location fixes, maintains GPS track.

### State Management (`state.py`)
Central shared state with thread-safe access via lock hierarchy:

```
service_lock → alert_lock → lock
```

- `state.lock` — Protects device_history, probe_tracker, mac_fingerprints, mac_clusters, ble_devices, ssid_bssid_map
- `state.alert_lock` — Protects alert cooldowns, recent_alerts
- `state.service_lock` — Protects service status dict

Key pattern: **Snapshot-read-release** — acquire lock to snapshot state (O(1)), release immediately, process outside lock.

### Database (`database.py`)
- **DuckDB** single-writer pattern — all writes go through `state.write_queue` → `db_batch_writer` thread
- `db_read()` — thread-safe read function (DuckDB supports concurrent reads)
- Tables: signals, alerts, rule_hits, gps_track, p2p_sessions, mission_notes, baselines
- Auto-migration on startup (schema versioning via column presence checks)

### Detection Engines

| Engine | File | Purpose |
|--------|------|---------|
| Rules Engine | `rules_engine.py` | Configurable detection rules (evil twin, karma, deauth flood, etc.) |
| Autoencoder | `autoencoder.py` | NumPy neural net anomaly detection (16-feature environment snapshot) |
| Adversarial | `adversarial_detect.py` | Detects monitoring equipment via behavioral signatures (100-point scoring) |
| RSN Compare | `rsn_compare.py` | RSN IE fingerprinting + deauth baseline (σ-based outlier detection) |
| Identity | `identity.py` | Cross-frame device identity correlation (MAC rotation tracking) |
| Attack Chains | `attack_chains.py` | Multi-step attack pattern matching |
| Cross-Protocol | `cross_protocol.py` | WiFi↔BLE device correlation |
| Behavioral | `behavioral.py` | Long-term behavioral profiling per identity |
| Zone | `zone_engine.py` | Geofence-based access control zones |
| Probe Intel | `probe_intel.py` | Client probe behavior analysis and clustering |
| BLE Cluster | `ble_cluster.py` | BLE fingerprint clustering |
| Channel Scheduler | `channel_sched.py` | Multi-armed bandit channel selection |

### Web Layer

**Backend** (`web/`):
- `__init__.py` — Flask app factory, rate limiting, API key auth
- `routes_core.py` — Health, devices, signals, alerts, GPS, risk, rules
- `routes_system.py` — Hardware, monitor mode, OUI, diagnostics, PCAP, export
- `routes_engines.py` — All detection engine endpoints
- `routes_ops.py` — Notes, auth, agent, reports, baselines, missions, device ops
- `validators.py` — Shared validation helpers (_valid_mac, _clamp_int, _safe_int, etc.)
- `events.py` — SSE stream endpoint
- `dashboard.py` — Dashboard template route

**Frontend** (`web/frontend/`):
- React 19 + Vite 8 + TailwindCSS 4
- State: Zustand 5 stores (deviceStore, eventStore, systemStore)
- Tables: @tanstack/react-table
- Charts: Recharts
- Real-time: SSE via useSSE hook
- API: apiFetch with timeout, retry, error logging

Component structure:
```
App.jsx
├── CommandBar (search, status, toolbar)
├── DevicePanel/
│   ├── DeviceTable (sortable, filterable)
│   ├── DeviceDetail (expanded device view)
│   ├── DeviceHistoryTable (signal history)
│   ├── MeshGraph (force-directed network graph + minimap)
│   ├── MapView (GPS-based device map)
│   └── QuickFilters (filter chips)
├── Timeline/
│   ├── EventFeed (grouped by time blocks)
│   ├── EventCard (alert/note/event cards)
│   ├── NoteCompose (note editor with tag picker)
│   └── AnalyticsCharts (signal trends, alert rates)
├── SystemTray/
│   ├── HardwarePanel, ServiceHealth, SettingsPanel
│   ├── RulesEngine, DebugPanel, SetupWizard
│   ├── HuntMode, HuntSetup, RadarDisplay
│   ├── AttackChainPanel, CrossProtocolPanel
│   ├── ProbeIntelPanel, BLEClusterPanel, OuiPanel
│   └── BtrpaControls, DiscoveryScan
├── HuntOverlay (full-screen device tracking)
├── BaselinePanel, ExportPanel, MissionPanel
├── ErrorBoundary (wraps all major sections)
└── AlertToast, ActionToast, SoundAlerts
```

## Threading Model

See `THREADING.md` for complete documentation. Key threads:

| Thread | Purpose | Interval |
|--------|---------|----------|
| WiFi Scanner | Packet capture loop | Continuous |
| BLE Scanner | BLE advertisement capture | Continuous |
| Channel Scheduler | MAB-based channel hopping | 2-5s |
| Rules Engine | Periodic rule evaluation | 10s |
| Batch Writer | DuckDB write queue consumer | Continuous |
| GPS Poller | GPSD polling | 1s |
| Pruner | State cleanup (stale devices, caches) | 60s |
| Autoencoder | Environment anomaly check | 30s |
| Adversarial | Adversarial presence analysis | 15s |
| Deauth Baseline | Baseline computation | 60s |
| Alert Lifecycle | Alert expiry management | 30s |
| Burst Detector | Frame burst detection | 5s |
| SSE Broadcaster | Push events to connected clients | Event-driven |

## Data Flow

1. **Capture**: Radio → Scapy → packet handler
2. **Parse**: Extract metadata (BSSID, SSID, RSSI, channel, RSN, HE capabilities)
3. **State Update**: Acquire lock, update device_history (single lock block)
4. **Detection**: Feed frame data to all active engines
5. **Alert**: Engines emit alerts via `state.emit_alert()` (with cooldown/dedup)
6. **Persist**: Signals → signal_queue → batch writer → DuckDB
7. **Display**: SSE broadcasts events → React dashboard updates via Zustand stores

## Configuration (`aegis6.yaml`)

Key settings:
```yaml
wifi_interface: wlan1mon
ble_interface: hci0
api_key: ""                    # Set for production!
api_rate_limit: 10             # Requests/sec per IP
api_rate_burst: 30
autoencoder_check_interval: 30
autoencoder_adaptive_threshold: true
adversarial_analysis_interval: 15
adversarial_threshold: 40
web_port: 5000
```

## Security Model

- API key authentication (optional, mandatory for non-localhost)
- Per-IP rate limiting (token bucket)
- Input validation on all endpoints (MAC, SSID, integer params)
- Generic error messages (no exception details leaked to clients)
- HMAC-based API key comparison (timing-safe)
- Startup warning when no API key configured

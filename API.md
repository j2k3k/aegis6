# Aegis-6 API Reference

All endpoints return JSON. Authentication via `X-API-Key` header or session cookie when `api_key` is configured. Rate limited per-IP (configurable via `api_rate_limit`/`api_rate_burst`).

178 routes across 12 route modules plus infrastructure.

## Core (`routes_core.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/health` | Minimal liveness check (status + timestamp only) |
| GET | `/api/diagnostics` | Full operational telemetry: uptime, DB, threads, memory, services (auth required) |
| GET | `/api/devices` | Live WiFi device list (filtered by muted OUIs/SSIDs) |
| GET | `/api/signals` | Last 500 signal records from DB |
| GET | `/api/alerts` | Last 100 alerts from DB |
| GET | `/api/probes` | Active probe requests (top 50 clients, 10 SSIDs each) |
| GET | `/api/ble_devices` | Live BLE device list with distance estimates |
| GET | `/api/gps_status` | Current GPS fix (lat, lon, mode, satellites) |
| GET | `/api/gps_track` | GPS track points (memory or DB, last 500) |
| GET | `/api/p2p_sessions` | Last 50 peer-to-peer sessions |
| GET | `/api/risk/scores` | Risk scores for all tracked devices |
| GET | `/api/risk/top?n=10` | Top N highest-risk devices |
| GET | `/api/rules` | Rules engine status (all rules + enabled state) |
| POST | `/api/rules/<rule_id>/toggle` | Enable/disable a detection rule |
| GET | `/api/rules/hits` | Last 100 rule hits from DB |
| POST | `/api/rules/reset_cooldowns` | Reset all rule cooldown timers |
| GET | `/api/chains` | Detected relay/P2P chains |
| GET | `/api/devices/search?q=...&reveal_associations=true&limit=50` | Search devices by MAC, OUI, vendor, SSID, or fuzzy match with optional association reveal |

## Hardware (`routes_hardware.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/system/status` | Monitor mode, BLE, channel, GPS status |
| POST | `/api/system/monitor/start` | Start WiFi monitor mode |
| POST | `/api/system/monitor/stop` | Stop WiFi monitor mode |
| POST | `/api/system/ble/start` | Start BLE scanning |
| POST | `/api/system/ble/stop` | Stop BLE scanning |
| POST | `/api/auth_filter/toggle` | Toggle authorized-device filtering |
| GET | `/api/hardware/status` | Combined hardware status |
| GET | `/api/hardware/wifi` | WiFi adapter details |
| GET | `/api/hardware/ble` | BLE adapter details |
| GET | `/api/hardware/gps` | GPS receiver details |
| POST | `/api/hardware/auto_setup` | Auto-detect and configure all hardware |
| GET | `/api/setup/detect` | Detect available interfaces |
| POST | `/api/setup/complete` | Complete initial setup with selected interfaces |
| POST | `/api/setup/ingest-mode` | Switch to ingest/replay mode |
| GET | `/api/antenna/profiles` | Available antenna gain profiles |
| GET | `/api/antenna/active` | Current active antenna profile |
| POST | `/api/antenna/set` | Set antenna profile `{"profile": "..."}` |
| GET | `/api/system/services` | Service health status (all engines) |
| POST | `/api/system/install` | Install system packages |
| GET | `/api/system/diagnostics` | Deep system diagnostics (WiFi, BLE, GPS, DB) |
| GET | `/api/system/metrics` | Performance metrics (engine cycle times, lock contention) |
| GET | `/api/setup/collection-status` | Collection armed state and setup completion status |
| POST | `/api/setup/arm-collection` | Re-arm collection with optional preset/filter application (X-Confirm required) |
| GET | `/api/ingestion-filters` | Current ingestion filter configuration (frame types, device classes, BLE) |
| PATCH | `/api/ingestion-filters` | Update ingestion filters (partial merge, X-Confirm required) |
| POST | `/api/ingestion-preset/apply` | Apply a named ingestion filter preset (X-Confirm required) |
| GET | `/api/ingestion-presets` | List available ingestion filter presets |
| POST | `/api/pcap/start` | Start PCAP capture |
| POST | `/api/pcap/stop` | Stop PCAP capture |

## OUI (`routes_oui.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/system/oui/download` | Download latest OUI database |
| GET | `/api/system/oui/status` | OUI database status (vendor count, age) |
| POST | `/api/system/oui/reload` | Reload OUI database from disk |
| GET | `/api/oui/search?q=...` | Search OUI database by prefix or vendor name |
| GET | `/api/oui/muted` | List muted OUI prefixes |
| POST | `/api/oui/mute` | Mute an OUI prefix `{"prefix": "AA:BB:CC"}` |
| POST | `/api/oui/unmute` | Unmute an OUI prefix |
| GET | `/api/ssid/muted` | List muted SSIDs |
| POST | `/api/ssid/mute` | Mute an SSID `{"ssid": "..."}` |
| POST | `/api/ssid/unmute` | Unmute an SSID |
| GET | `/api/oui/stats` | OUI database statistics |
| GET | `/api/oui/classify/<mac>` | Classify a MAC address by vendor |
| GET | `/api/oui/tags` | List custom OUI tags |
| POST | `/api/oui/tag` | Add custom OUI tag |
| POST | `/api/oui/tag/remove` | Remove custom OUI tag |

## Sensor (`routes_sensor.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/pcap/upload` | Upload PCAP file for replay |
| GET | `/api/pcap/list` | List available PCAP files |
| POST | `/api/pcap/delete` | Delete a PCAP file |
| POST | `/api/pcap/replay/start` | Start PCAP replay |
| POST | `/api/pcap/replay/stop` | Stop PCAP replay |
| GET | `/api/pcap/replay/status` | PCAP replay status |
| GET | `/api/export/csv?limit=50000` | Export signals as CSV |
| GET | `/api/export/alerts` | Export alerts |
| GET | `/api/export/pcap` | Download captured PCAP file |
| POST | `/api/events/clear` | Clear event queue |
| GET | `/api/networks/monitored` | List monitored networks |
| POST | `/api/networks/monitored/add` | Add network to monitoring |
| POST | `/api/networks/monitored/remove` | Remove network from monitoring |
| POST | `/api/networks/monitored/update` | Update monitored network config |
| GET | `/api/networks/monitored/discover` | Discover networks for monitoring |
| GET | `/api/networks/monitored/status` | Monitored network status |
| GET | `/api/infrastructure/channels` | Channel infrastructure data |

## System (`routes_system.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/infrastructure/learn/start` | Start infrastructure learning phase |
| POST | `/api/infrastructure/learn/stop` | Stop infrastructure learning |
| GET | `/api/infrastructure/learn/status` | Learning progress and state |
| GET | `/api/infrastructure/learn/results` | Learned infrastructure summary |
| POST | `/api/infrastructure/approve` | Approve learned infrastructure as baseline |
| GET | `/api/infrastructure/needs-setup` | Check if infrastructure setup is required |
| POST | `/api/infrastructure/complete-setup` | Mark infrastructure setup complete |
| POST | `/api/infrastructure/environment` | Apply environment-specific rules `{"environment":"..."}` |
| POST | `/api/infrastructure/save-mission` | Save mission configuration |
| GET | `/api/thresholds` | All detection thresholds (resolved values) |
| GET | `/api/thresholds/<key>` | Single threshold detail |
| PUT | `/api/thresholds/<key>` | Override threshold value |
| DELETE | `/api/thresholds/<key>/reset` | Reset threshold to default |
| GET | `/api/thresholds/snapshot` | Full threshold resolution snapshot |
| GET | `/api/security/posture` | Overall security posture assessment |

## Engines (`routes_engines/`)

Engine-specific endpoints are organized into 7 domain modules under `web/routes_engines/`.

### Autoencoder Anomaly Detection (`detection.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/autoencoder/status` | Training status, threshold, anomaly rate, recent scores |
| POST | `/api/autoencoder/train` | Trigger model training on collected samples |
| POST | `/api/autoencoder/collect` | Start/stop baseline collection `{"action":"start|stop"}` |
| GET | `/api/autoencoder/info` | Model architecture and feature list |

### Adversarial Detection (`detection.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/adversarial/detections` | Recent adversarial device detections |
| GET | `/api/adversarial/stats` | Tracked devices, detection count, threshold |

### RSN Deep Comparison (`detection.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/rsn/<bssid>` | RSN fingerprint for a BSSID (ciphers, AKMs, capabilities) |
| GET | `/api/rsn/<bssid>/changes` | RSN change history for a BSSID |
| GET | `/api/rsn/all_changes` | All RSN changes across all BSSIDs |
| GET | `/api/rsn/stats` | Tracked BSSIDs, total changes, downgrades |

### Deauth Baseline (`detection.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/deauth/baselines` | Per-source deauth baselines (mean, std) |
| GET | `/api/deauth/stats/<mac>` | Deauth statistics for a specific source MAC |
| GET | `/api/deauth/top_sources?n=10` | Top N deauth sources |

### Cross-Protocol Correlation (`protocols.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/cross_protocol/links?min_confidence=0.0` | WiFi↔BLE correlation links |
| GET | `/api/cross_protocol/cluster/<mac>` | Device cluster for a MAC |

### Attack Chains (`protocols.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/attack_chains?n=20` | Recent attack chain detections |
| GET | `/api/attack_chains/stats` | Templates, active chains, completed total |

### Probe Intelligence (`protocols.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/probe_intel/profile/<mac>` | Client probe behavior profile |
| GET | `/api/probe_intel/clusters` | Probe behavior clusters |
| GET | `/api/probe_intel/rotations` | MAC rotation link candidates |
| GET | `/api/probe_intel/network/<ssid>` | Network intelligence by SSID |

### BLE Clustering (`spatial.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/ble_clusters` | All BLE clusters |
| GET | `/api/ble_clusters/mac/<mac>` | Cluster containing a specific MAC |
| GET | `/api/ble_clusters/stats` | Active fingerprints, cluster count |

### Channel Scheduler (`channels.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/channels/stats` | Channel reward statistics |
| POST | `/api/channels/reset` | Reset channel scheduler |
| GET | `/api/channels/priority?n=10` | Top N priority channels |

### Zones & Geofences (`spatial.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/zones/summary` | Zone engine summary |
| GET | `/api/zones/geofences` | List geofences |
| POST | `/api/zones/geofences` | Add geofence `{"name","zone","policy"}` |
| DELETE | `/api/zones/geofences/<fence_id>` | Remove geofence |

### Hunt Mode (`spatial.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/hunt/start` | Start hunt `{"mac","channel?","device_type?","reason?"}` |
| POST | `/api/hunt/stop` | Stop active hunt |
| GET | `/api/hunt/status` | Hunt telemetry (RSSI, bearing, proximity) |
| POST | `/api/hunt/bearing/start` | Start bearing scan `{"antenna_mode?"}` |
| POST | `/api/hunt/bearing/sample` | Feed bearing sample `{"angle"}` |
| POST | `/api/hunt/bearing/stop` | Stop bearing scan |
| GET | `/api/hunt/heatmap` | RSSI heatmap trail |

### Identity Engine (`identity.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/identities?limit=50&offset=0` | Paginated identity list |
| GET | `/api/identities/<id>` | Identity detail |
| PUT | `/api/identities/<id>/authorize` | Set authorization `{"status":"..."}` |
| PUT | `/api/identities/<id>/tag` | Add/remove tags `{"add":"tag"}` or `{"remove":"tag"}` |
| POST | `/api/identities/<id>/merge` | Merge identities `{"target_id":"..."}` |

### Alert Lifecycle (`status.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/alerts/live` | Active (unresolved) alerts |
| GET | `/api/alerts/live/<alert_id>` | Alert detail |
| POST | `/api/alerts/live/<alert_id>/resolve` | Resolve alert `{"resolution?":"..."}` |
| GET | `/api/alerts/identity/<identity_id>` | Alerts for an identity |
| GET | `/api/alerts/lifecycle/stats` | Alert lifecycle statistics |
| GET | `/api/engines/status` | Combined status of all engines |

## Operations (`routes_ops.py`)

### Notes

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/notes?limit=50&tag=...` | List notes (filterable by tag) |
| POST | `/api/notes` | Create note `{"note","operator?","tag?"}` |
| PUT | `/api/notes/<id>` | Update note `{"note?","tag?"}` |
| DELETE | `/api/notes/<id>` | Soft-delete note |
| POST | `/api/notes/<id>/restore` | Restore deleted note |

### Reports

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/reports/generate` | Generate report |
| GET | `/api/reports` | List generated reports |
| GET | `/api/reports/latest` | Most recent report |

### Baselines

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/baselines` | List saved baselines |
| POST | `/api/baselines/capture` | Capture current state `{"name":"..."}` |
| POST | `/api/baselines/<name>/activate` | Activate baseline for comparison |
| POST | `/api/baselines/deactivate` | Deactivate baseline |
| GET | `/api/baselines/compare` | Compare active baseline vs. current |
| DELETE | `/api/baselines/<name>` | Delete baseline |

### Missions

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/missions` | List mission profiles |
| POST | `/api/missions/save` | Save mission profile |
| POST | `/api/missions/activate` | Load/activate mission |
| POST | `/api/missions/delete` | Delete mission |

### Device Operations

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/authorize` | Authorize device `{"bssid":"..."}` |
| POST | `/api/authorize/bulk` | Bulk authorize devices `{"bssids":["..."]}` |
| GET | `/api/device/<bssid>/detail` | Extended device detail (baseline match, signal history, airsnitch) |
| GET | `/api/device_names` | Custom device name mappings |
| POST | `/api/device_names` | Set device name `{"mac","name"}` |
| POST | `/api/countermeasures/toggle` | Toggle countermeasures |
| POST | `/api/scan/discovery` | Trigger active discovery scan |
| GET | `/api/scan/discovery/status` | Discovery scan progress |
| GET | `/api/detection/metrics` | Detection accuracy metrics (precision/recall/F1) |
| POST | `/api/detection/feedback` | Record operator feedback `{"rule_id","bssid","verdict":"tp|fp|fn"}` |

### BLE RPA (Bluetooth Resolvable Private Address)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/irk` | List tracked IRKs |
| POST | `/api/irk` | Add IRK `{"irk":"hex","label?":"..."}` |
| DELETE | `/api/irk` | Remove IRK `{"irk":"hex"}` |
| GET | `/api/irk/resolve_log` | IRK resolution log |
| GET | `/api/btrpa/status` | BT-RPA engine status |
| POST | `/api/btrpa/scan` | Trigger RPA scan |
| POST | `/api/btrpa/live/start` | Start live RPA monitoring |
| POST | `/api/btrpa/live/stop` | Stop live RPA monitoring |
| GET | `/api/btrpa/live/status` | Live monitoring status |
| GET | `/api/btrpa/live/devices` | Live resolved devices |
| GET | `/api/btrpa/gui_url` | BT-RPA GUI URL |

### AirSnitch (Rogue Mesh Detection)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/airsnitch/gateways` | Detected gateway devices |
| GET | `/api/airsnitch/mac_bssid_map` | MAC-to-BSSID associations |
| GET | `/api/airsnitch/seq_tracker` | Sequence number tracking |
| GET | `/api/airsnitch/mesh` | Mesh topology data |
| GET | `/api/airsnitch/broadcast_rates` | Broadcast rate anomalies |
| GET | `/api/mesh/status` | Mesh detection engine status |

### Discovery

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/scan/discovery` | Trigger active discovery scan |
| GET | `/api/scan/discovery/status` | Discovery scan progress |

## AI Agent (`routes_agent.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/agent/status` | Agent availability |
| POST | `/api/agent/toggle` | Enable/disable agent |
| POST | `/api/agent/chat` | Send message `{"message":"...","timeout?":30}` |
| POST | `/api/agent/chat/stream` | Streaming chat response |
| GET | `/api/agent/findings` | Agent findings |
| GET | `/api/agent/history` | Conversation history |
| POST | `/api/agent/clear` | Clear agent state |
| POST | `/api/agent/hunt/brief` | Agent hunt briefing |
| GET | `/api/agent/situations` | Agent situation assessments |
| GET | `/api/agent/situations/escalated` | Escalated situations |
| POST | `/api/agent/situations/<sit_id>/resolve` | Resolve a situation |

## Investigations (`routes_investigations.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET/PUT | `/api/investigations/auto-config` | Auto-investigation configuration |
| GET | `/api/investigations` | List investigations |
| POST | `/api/investigations` | Create investigation |
| GET | `/api/investigations/<inv_id>` | Investigation detail |
| PUT | `/api/investigations/<inv_id>` | Update investigation |
| DELETE | `/api/investigations/<inv_id>` | Delete investigation |
| POST | `/api/investigations/<inv_id>/items` | Add item to investigation |
| DELETE | `/api/investigations/<inv_id>/items/<item_id>` | Remove item from investigation |
| POST | `/api/investigations/<inv_id>/report` | Generate investigation report |

## Analytics (`routes_engines/analytics.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/analytics/profile_history?bssid=...&hours=24` | Device profile history and risk score time series |
| GET | `/api/analytics/risk_trends?hours=24&bucket_minutes=5` | Aggregate risk score percentiles over time |
| GET | `/api/analytics/detection_stats?hours=24&min_hits=1` | Detection rule hit counts, severity, affected devices |
| GET | `/api/analytics/bayesian_stats` | Bayesian scorer calibration statistics |
| GET | `/api/analytics/chain_stats?hours=24` | Relay chain detection statistics by type |

## Real-Time Data (Polling)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/live/all` | All cached event data in one JSON response (replaces SSE) |
| GET | `/api/debug/sse` | Emitter diagnostic info |

The frontend polls `/api/live/all` every 2.5s. Response includes all event types: status, devices, ble_devices, alerts, signals, probes, chains, services, notes_data, agent_findings, p2p_sessions, risk_scores, airsnitch, mesh_status, channel_stats, hunt_telemetry, cross_protocol, attack_chains_data, probe_intel, ble_clusters, investigations, and more.

## Mesh Visualization (`mesh_viz.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/mesh/viz/topology` | Mesh topology graph |
| GET | `/api/mesh/viz/timeline` | Mesh event timeline |
| GET | `/api/mesh/viz/scores` | Mesh scoring data |
| GET | `/api/mesh/viz/status` | Viz engine availability |
| POST | `/api/mesh/viz/enable` | Enable/disable mesh visualization |

## Map Tile Cache (`web/__init__.py`)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/tiles/<z>/<x>/<y>.png` | Serve cached map tile |
| POST | `/api/tiles/download` | Start downloading map tiles for offline use |
| DELETE | `/api/tiles/download` | Cancel tile download |
| POST | `/api/tiles/estimate` | Estimate download size for a bounding box |
| GET | `/api/tiles/progress` | Tile download progress |
| GET | `/api/tiles/stats` | Cache statistics (tile count, disk usage) |
| DELETE | `/api/tiles/cache` | Clear tile cache |

## Authentication

Aegis-6 supports two authentication methods:

- **Session cookie** (browser): `POST /api/auth/login` with `{"key": "<api_key>"}` sets an `HttpOnly` session cookie. Polling requests and report viewing (`window.open`) use this cookie automatically.
- **`X-API-Key` header** (programmatic): Include `X-API-Key: <key>` on each request.

### Key management

An API key is auto-generated on first run and saved to `~/.aegis6/api_key`. Override with:
- Environment variable: `AEGIS6_API_KEY`
- Config file: `api_key` in `aegis6.yaml` (not recommended — secrets should stay in `~/.aegis6/`)

### Auth endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/api/auth/login` | POST | Authenticate with API key, receive session cookie |
| `/api/auth/logout` | POST | Clear session cookie |
| `/api/auth/check` | GET | Check if auth is required and session validity |
| `/api/auth/rotate` | POST | Generate new API key, invalidate all sessions |
| `/api/auth/current_key` | GET | Retrieve current API key (authenticated only) |
| `/api/auth/whoami` | GET | Current operator name |
| `/api/auth/set_operator` | POST | Set operator name `{"operator":"name"}` |

### Security defaults

- Default bind: `127.0.0.1` (loopback only)
- Non-loopback bind (`0.0.0.0`) requires `api_key` to be configured — startup is refused otherwise
- Session cookies: `HttpOnly`, `SameSite=Strict`
- Query-param auth is not supported (leaks to logs/proxies/referrers)
- Secrets never written to `aegis6.yaml`

## Rate Limiting

Default: 10 requests/sec per IP, burst of 30. Configure in `aegis6.yaml`:
```yaml
api_rate_limit: 10    # requests/sec per IP (0 to disable)
api_rate_burst: 30    # burst allowance
```

Returns `429 Too Many Requests` when exceeded.

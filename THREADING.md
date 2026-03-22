# Aegis-6 Threading Model

## Threads

| Thread | Source | Purpose |
|--------|--------|---------|
| Main | main.py | Flask/Waitress WSGI server (16 worker threads) |
| WiFiSniffer | wifi_handler.py | scapy packet capture loop |
| WiFiSniffer6G | wifi_handler.py | 6 GHz band capture (optional) |
| ChannelHop | wifi_handler.py | MAB-scheduled channel rotation |
| BLEScanner | ble_handler.py | Bluetooth LE scanning (bleak/hci) |
| GPS | gps_handler.py | gpsd/serial GPS polling |
| SSE-Emitter | web/events.py | Periodic SSE broadcast to clients |
| DBWriter | database.py | Single-writer DuckDB batch inserts |
| MemoryPruner | database.py | TTL-based eviction of tracking dicts |
| RulesEval | rules_engine.py | Periodic device evaluation loop |
| ThreadMonitor | main.py | 30s health check on all threads |
| DiscoveryScan | main.py | Periodic full-band discovery |
| Agent | agent.py | AI agent analysis (optional) |

All threads are daemons, coordinated via `state.shutdown` Event.

## Lock Hierarchy

Acquire locks in this order to prevent deadlocks:

```
service_lock  (lowest contention — service status updates)
    ↓
alert_lock    (alert queue, cooldowns, recent_alerts)
    ↓
lock          (primary — all other shared state)
```

**Rules:**
1. Never hold `lock` then acquire `alert_lock` — reverse order causes deadlock.
2. `emit_alert()` uses `alert_lock` only. It may read `lock` earlier (for SSID suppression) but releases it before acquiring `alert_lock`.
3. `service_lock` is independent — safe to acquire in any order, but prefer acquiring it first if you also need `lock`.
4. Correlation engine has its own `CorrelationEngine._lock` for `tx_events` — never hold it while acquiring `state.lock`.

## Lock Domains

| Lock | Guards |
|------|--------|
| `state.lock` | device_history, ble_devices, probe_tracker, ssid_bssid_map, mac_seq_tracker, mac_bssid_map, all *_tracker dicts, gps_cache, p2p_sessions, p2p_graph, chain_candidates, detected_chains, authorized_devices, muted_ouis, muted_ssids, custom_device_names |
| `state.alert_lock` | alert_queue, recent_alerts, _alert_cooldowns |
| `state.service_lock` | service_status |
| `CorrelationEngine._lock` | tx_events |
| `_clients_lock` (events.py) | SSE client queue list |
| `Rule._lock` (rules_engine.py) | Per-rule _last_fired cooldown |

## Migration Plan

The long-term goal is to further partition `state.lock` into:
- `wifi_lock` — device_history, hidden_ssid_map, deauth_tracker, probe_tracker, ssid_bssid_map
- `ble_lock` — ble_devices, rpa_resolve_log
- `sensor_lock` — current_channel, gps_cache, monitor_mode_active, ble_active
- `correlation_lock` — chain_candidates, detected_chains, p2p_sessions, p2p_graph

For now, `state.lock` remains the catch-all. New code should prefer the domain locks where available.

## Thread-Safe Patterns

- **Write queue:** All DB writes go through `state.write_queue` (thread-safe Queue). Never write to DuckDB directly.
- **SSE broadcast:** `_broadcast()` holds `_clients_lock` briefly. Client queues have `maxsize=100`.
- **Rules engine:** Per-rule `_lock` prevents cooldown races. `evaluate_device()` snapshots state under `lock`, then releases before rule evaluation.
- **`_safe_thread_target`:** Wraps every thread entry point with try/except and restart logic.

# Aegis-6 Threading Model

## Thread Definitions

All threads are daemon threads, coordinated via `state.shutdown` Event. Thread definitions live in `thread_defs.py` and are organized by subsystem via `build_*` functions.

### Database Threads (`build_db_threads`)

| Thread | Target | Restartable | Purpose |
|--------|--------|-------------|---------|
| DBWriter | `db_writer.db_batch_writer` | Yes | Single-writer DuckDB batch inserts from write_queue |
| MemPruner | `db_writer.memory_pruner` | Yes | TTL-based eviction of tracking dicts |

### GPS Threads (`build_gps_threads`)

| Thread | Target | Purpose |
|--------|--------|---------|
| GPS | `gps_handler.gps_poller` | GPSD/serial GPS polling (~1s interval) |

### WiFi Threads (`build_wifi_threads`)

| Thread | Target | Purpose |
|--------|--------|---------|
| WiFiSniffer | `wifi_handler.wifi_sniffer` | Scapy packet capture loop (primary interface) |
| ChannelHop | `wifi_handler.channel_hopper` | MAB-scheduled channel rotation |
| WiFiSniffer6G | `wifi_handler.wifi_sniffer_6g` | 6 GHz band capture (conditional on `wifi_interface_6g`) |
| ChannelHop6G | `wifi_handler.channel_hopper_6g` | 6 GHz channel rotation (conditional on `wifi_interface_6g`) |

### BLE Threads (`build_ble_threads`)

| Thread | Target | Purpose |
|--------|--------|---------|
| BLEScanner | `ble_handler.ble_scanner` | Bluetooth LE advertisement scanning |

### Hunt & Lifecycle Threads (`build_hunt_and_lifecycle_threads`)

| Thread | Target | Restartable | Purpose |
|--------|--------|-------------|---------|
| HuntLostChecker | `hunt_mode.hunt_lost_checker` | No | Detect when hunt target is lost |
| LifecycleTimeout | `alert_lifecycle.lifecycle_timeout_checker` | Yes | Alert expiry and auto-resolution |

### Engine Threads (`build_engine_threads`)

| Thread | Interval | Condition | Purpose |
|--------|----------|-----------|---------|
| IdentitySaver | 60s | identity engine | Persist identity state to DB |
| CrossProtocol | 60s | cross_protocol engine | WiFi↔BLE correlation cycle |
| ProbeIntel | 120s | probe_intel engine | Probe behavior analysis cycle |
| BLECluster | 120s | ble_cluster engine | BLE fingerprint clustering cycle |
| Autoencoder | configurable | autoencoder engine | Environment anomaly check (~30s) |
| AdversarialDetect | configurable | adversarial detector | Adversarial presence analysis (~15s) |
| DeauthBaseline | 60s | deauth_baseline | Deauth baseline computation |
| RulesEngine | 10s | rules engine | Periodic device rule evaluation (restartable) |
| ClockSkew | continuous | always | TSF clock skew fingerprinting |

### Utility Threads (`build_utility_threads`)

| Thread | Interval | Purpose |
|--------|----------|---------|
| EngineStateSaver | 300s | Periodic engine state persistence to DB |
| AgentReviewer | configurable | AI agent auto-review (conditional on agent + config) |

### System Threads (launched by `main.py`)

| Thread | Source | Purpose |
|--------|--------|---------|
| DiscoveryScan | `thread_defs._discovery_scan_loop` | Full-band discovery scan (requires root, non-Windows) |
| ThreadMonitor | `main._thread_monitor` | 30s health check on all threads, auto-restart |
| WebServer | `main.start_web_server` | Flask/Waitress WSGI server (16 worker threads) |
| SSE-Emitter | `web/events.py` | Periodic SSE broadcast to connected clients |

## Auto-Restart

The `ThreadMonitor` thread checks all tracked threads every 30 seconds. Threads marked as restartable are automatically restarted on crash:

- **DBWriter** — critical for data persistence
- **MemPruner** — critical for memory management
- **RulesEngine** — core detection loop
- **LifecycleTimeout** — alert management

Non-restartable threads that die are logged and marked as "dead" in `state.service_status`.

## Lock Hierarchy

Order is enforced at runtime by `OrderedLock` (see `utils/locks.py`) when
debug mode is enabled. Lower `order` = higher priority, acquired first.

```
state.lock          (order=1)  — primary shared state (device_history, trackers, …)
    ↓
state.alert_lock    (order=2)  — alert queue, cooldowns, recent_alerts
```

Independent locks — NOT in the `OrderedLock` graph. Do not hold these while
acquiring `state.lock` or `state.alert_lock` unless specifically called out:

- `state.service_lock`       — service_status dict
- `state.gps_cache_lock`     — GPS position cache
- `CorrelationEngine._lock`  — tx_events (never held while acquiring `state.lock`)
- `_clients_lock` (events.py)— SSE client queue list (held very briefly)
- `Rule._lock` (rules_engine.py) — per-rule `_last_fired` cooldown

**OrderedLock read/write semantics:**

OrderedLock wraps a real `RWLock`, so `with lock.read():` provides shared
access (multiple concurrent readers allowed) while `with lock:` or
`with lock.write():` acquires exclusive access. Debug mode validates lock
ordering for both read and write acquisitions. This ensures debug/test runs
exercise the same concurrency model as production — concurrent-reader races
can surface under test rather than being masked by serialized reads.

**Rules:**

1. Never hold `alert_lock` then acquire `lock` — reverse order causes deadlock.
   The correct nesting is `with state.lock: with state.alert_lock:`.
2. `emit_alert()` uses `alert_lock` only. It may read `lock` earlier (for SSID
   suppression) but releases it before acquiring `alert_lock` — both patterns
   (nested inside `lock`, or acquired independently) are valid under the
   hierarchy.
3. `service_lock` is independent — safe to acquire in any order, but prefer
   acquiring it first if you also need `lock`.
4. Correlation engine has its own `CorrelationEngine._lock` for `tx_events` —
   never hold it while acquiring `state.lock`.

## Lock Domains

| Lock | Guards |
|------|--------|
| `state.lock` | device_history, ble_devices, probe_tracker, ssid_bssid_map, mac_seq_tracker, mac_bssid_map, all *_tracker dicts, gps_cache, p2p_sessions, p2p_graph, chain_candidates, detected_chains, authorized_devices, muted_ouis, muted_ssids, custom_device_names |
| `state.alert_lock` | alert_queue, recent_alerts, _alert_cooldowns |
| `state.service_lock` | service_status |
| `CorrelationEngine._lock` | tx_events |
| `_clients_lock` (events.py) | SSE client queue list |
| `Rule._lock` (rules_engine.py) | Per-rule _last_fired cooldown |

## Thread-Safe Patterns

- **Write queue:** All DB writes go through `state.write_queue` (thread-safe Queue). Never write to DuckDB directly.
- **SSE broadcast:** `_broadcast()` holds `_clients_lock` briefly. Client queues have `maxsize=100`.
- **Rules engine:** Per-rule `_lock` prevents cooldown races. `evaluate_device()` snapshots state under `lock`, then releases before rule evaluation.
- **`_safe_thread_target`:** Wraps every thread entry point with try/except, updates `service_status` on crash.
- **Detection state sweep:** `ThreadMonitor` periodically sweeps stale detection entries (every ~120 cycles / ~1 hour) to bound memory on long-running deployments.

## Deferred Service Startup

When running the first-time setup wizard, hardware-dependent threads (WiFi, BLE, GPS, DiscoveryScan) are deferred until the wizard completes. `start_deferred_services()` in `main.py` is called by `/api/setup/complete` and launches these threads post-setup using the same `build_*` functions from `thread_defs.py`.

## Recovery Patterns

### Thread Restart Error Handling

The `ThreadMonitor` in `main.py` wraps thread restarts in try/except with error logging. If a restart itself fails, the error is logged rather than crashing the monitor, allowing recovery attempts to be made in the next cycle.

### DB Recovery from Any Thread

Any thread encountering a fatal DuckDB error (detected via `is_fatal_db_error()`) can trigger `recover_database()`. The recovery lock (`_recovery_lock` in `schema.py`) serializes concurrent recovery attempts:

- If recovery is already in progress, waiting threads block until complete.
- If another thread already recovered, the health check succeeds and the existing recovered DB is reused.
- If recovery fails, an exception is raised and logged by the thread.

### Read Connection Invalidation

After recovery, threads must clear their thread-local read connection and refresh:

1. Set `_read_local.con = None` to invalidate the stale connection.
2. Call `get_read_connection()` to acquire a fresh connection from the recovered DB.

The stale connection would fail with "invalidated" errors on any subsequent query.

### Single-Writer Enforcement During Recovery

`recover_database()` returns a read-write connection. Callers in read paths (`db_read`, `db_read_dict`) must:

- Close the returned connection immediately after reading.
- Never store it in the thread-local read pool.

Storing a write connection in the read pool would violate the single-writer-via-write-queue pattern and create race conditions.

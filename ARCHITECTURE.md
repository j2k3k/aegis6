# Aegis-6 Architecture

## System Overview

Aegis-6 is a passive WiFi 6 / BLE wireless intrusion detection system designed for Raspberry Pi. It captures 802.11 and Bluetooth Low Energy frames in monitor mode, filters them through configurable ingestion gates, analyzes them through 40 detection engines, and presents results via a real-time web dashboard.

```
┌─────────────┐    ┌──────────────┐    ┌──────────────┐
│  WiFi Radio  │    │  BLE Radio   │    │  GPS Module  │
│  (monitor)   │    │  (passive)   │    │  (serial)    │
└──────┬───────┘    └──────┬───────┘    └──────┬───────┘
       │                   │                   │
       ▼                   ▼                   ▼
┌──────────────────────────────────────────────────────┐
│            Collection Gate (collection_armed)          │
│  Resets to false on every boot — operator must re-arm │
└──────────────────┬───────────────────────────────────┘
                   │
                   ▼
┌──────────────────────────────────────────────────────┐
│          Ingestion Filter Layer (pipeline.py)          │
│  frame_type / device_class / BLE gates (config-driven)│
└──────────────────┬───────────────────────────────────┘
                   │
                   ▼
┌──────────────────────────────────────────────────────┐
│               Packet Handler Layer                    │
│  handlers/ — beacon, probe, data, mgmt, pipeline     │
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
│             Detection & Analysis Engines              │
│  engines/ (40 modules) │ analysis/ (10 sub-modules)  │
│  rules/ (89 rules, 13 evaluator modules)             │
└──────────────────────┬───────────────────────────────┘
                       │
                       ▼
┌──────────────────────────────────────────────────────┐
│                 Persistence Layer                      │
│  DuckDB (single-writer) │ aegis6.yaml (config)       │
│  ~/.aegis6/api_key (secrets)                          │
└──────────────────────┬───────────────────────────────┘
                       │
                       ▼
┌──────────────────────────────────────────────────────┐
│                   Web Layer                            │
│  Flask/Waitress │ Polling │ React 19/Vite 8 Dashboard │
└──────────────────────────────────────────────────────┘
```

## Project Structure

```
aegis6/
├── main.py                  # Entry point — signal handling, collection gating, thread launch, web server
├── config.py                # YAML config loader, secret management, threshold resolution
├── state.py                 # Central shared state (lock hierarchy, device tracking)
├── database/                # DuckDB persistence package
│   ├── schema.py            #   Init, migration, recovery (recover_database)
│   ├── reader.py            #   Thread-local read connections, db_read, db_read_dict
│   └── writer.py            #   Batch writer (db_batch_writer), memory pruner
├── engine_init.py           # ENGINE_MANIFEST table-driven engine initialization
├── thread_defs.py           # All background thread definitions (build_* functions)
├── oui.py                   # IEEE OUI vendor lookup + custom tags
├── system_control.py        # Monitor mode, BLE, GPS hardware control
├── agent.py                 # AI agent analysis (optional)
├── notifications.py         # Alert dispatch (Ntfy, webhook)
│
├── handlers/                # Packet handler pipeline (7 modules)
│   ├── pipeline.py          #   Frame dispatch with ingestion filter gating
│   ├── beacon.py            #   802.11 beacon processing
│   ├── probe.py             #   Probe request/response handling
│   ├── data.py              #   Data frame analysis
│   ├── mgmt.py              #   Management frame handling
│   └── shared.py            #   Shared handler utilities
│
├── engines/                 # Detection & analysis engines (40 modules)
│   ├── rules_engine.py      #   89-rule configurable evaluation loop
│   ├── autoencoder.py       #   NumPy neural net anomaly detection
│   ├── adversarial_detect.py#   Monitoring equipment detection (100-point scoring)
│   ├── rsn_compare.py       #   RSN fingerprinting + deauth baseline
│   ├── identity.py          #   Cross-frame device identity correlation
│   ├── attack_chains.py     #   Multi-step attack pattern matching
│   ├── cross_protocol.py    #   WiFi↔BLE device correlation
│   ├── behavioral.py        #   Long-term behavioral profiling
│   ├── zone_engine.py       #   Geofence-based access control
│   ├── probe_intel.py       #   Client probe behavior analysis
│   ├── ble_cluster.py       #   BLE fingerprint clustering
│   ├── channel_scheduler.py #   Multi-armed bandit channel selection
│   ├── correlation.py       #   TX correlation + burst detection
│   ├── alert_lifecycle.py   #   Alert expiry and resolution management
│   ├── alert_dedup.py       #   Alert deduplication
│   ├── alert_escalation.py  #   Severity escalation logic
│   ├── alerts_human.py      #   Human-readable alert formatting
│   ├── hunt_mode.py         #   Active device tracking (RSSI, bearing, audio)
│   ├── credential_leak.py   #   Cleartext credential detection
│   ├── clock_skew.py        #   TSF clock skew fingerprinting
│   ├── channel_analysis.py  #   Channel anomaly detection
│   ├── risk_scoring.py      #   Device risk score computation
│   ├── baseline.py          #   Environment baseline capture/compare
│   ├── threshold_resolver.py#   Adaptive threshold computation
│   ├── antenna_profile.py   #   Antenna gain profile management
│   ├── countermeasures.py   #   Active countermeasure control
│   ├── auto_quarantine.py   #   Automatic device quarantine
│   ├── heatmap_export.py    #   RSSI heatmap generation
│   ├── trilateration.py     #   Multi-antenna position estimation
│   ├── pcap_on_alert.py     #   Alert-triggered PCAP capture
│   ├── pcap_replay.py       #   PCAP file replay engine
│   └── btrpa_bridge.py      #   BLE RPA resolution (btrpa-scan bridge)
│
├── analysis/                # Pure analysis functions (10 sub-modules)
│   ├── channels.py          #   Channel tables, frequency mapping
│   ├── clock_skew.py        #   TSF clock skew fingerprinting
│   ├── entropy.py           #   Byte-level entropy analysis
│   ├── fingerprint.py       #   MAC fingerprinting & clustering
│   ├── learning.py          #   Learning mode baseline capture
│   ├── mac_utils.py         #   MAC randomization, authorized checks
│   ├── serialization.py     #   Device serialization for API
│   ├── timing.py            #   Inter-frame timing analysis
│   └── vendor_clusters.py   #   Vendor cluster identification
│
├── rules/                   # Detection rules (89 rules, 13 evaluator modules)
│   ├── eval_anomaly.py      #   Signal/behavior anomaly rules
│   ├── eval_asset.py        #   Asset tracking rules
│   ├── eval_attack.py       #   Active attack detection
│   ├── eval_ble.py          #   BLE-specific rules
│   ├── eval_disconnect.py   #   Deauth/disassoc flood rules
│   ├── eval_downgrade.py    #   Security downgrade rules
│   ├── eval_mesh.py         #   Mesh network rules
│   ├── eval_network.py      #   Network infrastructure rules
│   ├── eval_rogue.py        #   Rogue AP / evil twin rules
│   └── eval_tools.py        #   Tool/recon detection rules
│
├── web/                     # Flask backend (18 modules)
│   ├── __init__.py          #   App factory, rate limiting, CSRF, auth
│   ├── routes.py            #   Blueprint registration
│   ├── routes_core.py       #   Health, devices, signals, alerts, GPS, risk, device search
│   ├── routes_system.py     #   Hardware control, OUI, PCAP, export
│   ├── routes_hardware.py   #   Hardware detection, setup, collection gating, ingestion filters
│   ├── routes_sensor.py     #   Sensor management endpoints
│   ├── routes_ops.py        #   Notes, missions, baselines, device ops
│   ├── routes_oui.py        #   OUI search, mute/unmute
│   ├── routes_agent.py      #   AI agent chat endpoints
│   ├── routes_investigations.py  # Investigation workflows
│   ├── routes_engines/      #   Engine API endpoints (7 domain modules)
│   │   ├── channels.py      #     Channel scheduler endpoints
│   │   ├── detection.py     #     Autoencoder, adversarial, RSN, deauth
│   │   ├── identity.py      #     Identity engine endpoints
│   │   ├── protocols.py     #     Cross-protocol, attack chains, probe intel
│   │   ├── spatial.py       #     Hunt mode, zones, BLE clusters
│   │   ├── status.py        #     Combined engine status
│   │   └── analytics.py     #     Analytics: risk trends, detection stats, chain stats
│   ├── events.py            #   Live polling endpoint (/api/live/all)
│   ├── dashboard.py         #   Dashboard template route
│   ├── validators.py        #   Shared validation helpers
│   ├── middleware.py        #   Request/response middleware
│   ├── responses.py         #   Standardized JSON response helpers
│   ├── config_helpers.py    #   Config read/write helpers for routes
│   ├── route_constants.py   #   Shared route constants
│   └── mesh_viz.py          #   Mesh visualization endpoints
│
├── web/frontend/            # React 19 + Vite 8 + Tailwind CSS 4 (99 components)
│   ├── src/App.jsx          #   Root component
│   ├── src/components/      #   UI components
│   ├── src/stores/          #   Zustand 5 state stores
│   └── src/hooks/           #   Custom React hooks (polling, API, etc.)
│
├── tests/                   # 127 test files
└── docs/                    # ADRs and reference docs
```

## Core Components

### Packet Handler Pipeline (`handlers/`)

The handler pipeline was extracted from monolithic handler files into focused modules. `pipeline.py` dispatches incoming frames to the appropriate handler (beacon, probe, data, mgmt). Each handler extracts metadata, updates device state, and feeds detection engines.

### Collection Gating & Ingestion Filters

Aegis-6 gates all packet collection behind an explicit operator action. On every boot, `collection_armed` resets to `false` in `main.py`. No sniffers start until the operator re-arms via the setup wizard's Collection Focus phase or the lightweight Resume screen.

**Ingestion filter pipeline** (`handlers/pipeline.py`): Before any frame reaches the handler chain, two filter gates check the runtime configuration:

1. **Frame type filter** (`_frame_type_allowed()`): Drops frames based on type — beacons, probes, deauth, management, control, data. Each toggleable independently.
2. **Device class filter** (`_device_class_allowed()`): Uses `quick_classify()` from `device_classifier.py` to infer the device class (AP, client, mobile, IoT, infrastructure, attack-tool, unknown) and drops frames from disabled classes.

Filter configuration lives in `aegis6.yaml` under `ingestion_filters` with two sub-dicts (`frame_types`, `device_classes`) plus a `ble_enabled` toggle. Six named presets are defined in `config_schema.py` under `INGESTION_PRESETS`: `full_spectrum`, `rogue_ap_hunt`, `rogue_mesh_detection`, `attack_detection`, `client_tracking`, and `custom`.

**Display filters** (frontend-only): Independent of ingestion filters, the dashboard provides per-device-class HIDE/DIM/SHOW visibility cycling via `classVisibility` in the Zustand `deviceStore`. These affect rendering only — no packets are dropped.

### State Management (`state.py`)

Central shared state with thread-safe access via 2-level lock hierarchy (acquire in ascending order):

```
state.lock (order=1) → state.alert_lock (order=2)
```

- `state.lock` — RWLock. Protects device_history, probe_tracker, mac_fingerprints, mac_clusters, ble_devices, ssid_bssid_map, and all tracker dicts. Read-heavy paths use `state.lock.read()` for shared concurrent reads; writers use `with state.lock:` or `state.lock.write()` for exclusive access.
- `state.alert_lock` — Protects alert cooldowns, recent_alerts

Key pattern: **Snapshot-read-release** — acquire lock to snapshot state (O(1)), release immediately, process outside lock. See `THREADING.md` for full lock hierarchy and domains.

### Database (`database/`)

DuckDB single-writer pattern with package-based module split: `schema.py` (init, migration, recovery), `reader.py` (thread-local read connections, read helpers), and `writer.py` (batch writer, memory pruner). All writes go through `state.write_queue` → `db_batch_writer` thread. `db_read()` provides thread-safe reads (DuckDB supports concurrent reads). Auto-migration on startup via column presence checks.

### Database Recovery & Resilience

**Database Module Structure**: The database layer is organized as a `database/` package with three focused modules:
- `schema.py` — Schema definition, initialization, migrations, and recovery
- `reader.py` — Thread-local read connections, read helpers, and fatal error detection
- `writer.py` — Batch writer thread and memory pruner

**`recover_database()`** (in `database/schema.py`): Nuclear recovery option for corrupted databases. Holds `_recovery_lock` during recovery. First attempts a health check by loading `schema_version` and `signals` table. If healthy, returns the existing connection. If corrupt, deletes the DB file and all DuckDB sidecars (`.wal`, `.tmp`), then recreates the schema from scratch. Returns a read-write connection (callers must close it and open a proper read connection via `get_read_connection()`).

**`is_fatal_db_error()`** (in `database/reader.py`): Centralized fatal error detection — returns True if exception message contains "invalidated" or "fatal". Used by `db_read()`, `db_read_dict()`, and `db_write_sync()` to trigger recovery. Pattern:

```python
try:
    # ... execute query ...
except Exception as e:
    if is_fatal_db_error(e):
        recover_database()
        # retry or handle
```

**Read-Pool Integrity**: `get_read_connection()` returns thread-local connections via `threading.local()`. After recovery, the recovery connection (read-write) must NOT be stored in the read pool. Standard pattern:

```python
con = recover_database()  # returns read-write connection
con.close()
_read_local.con = None   # clear thread-local cache
con = get_read_connection()  # get fresh read connection
```

**Connection Leak Prevention**: `recover_database()` uses a `test_con = None` guard pattern. If the health check fails partway through, the except block safely closes `test_con` if it was opened:

```python
test_con = None
try:
    test_con = duckdb.connect(...)
    test_con.execute("SELECT schema_version FROM schema_version").fetchall()
    return test_con  # healthy
except Exception:
    if test_con:
        test_con.close()
    # delete db file and sidecars, recreate schema
```

**`db_write_sync()`**: Synchronous write for operations requiring immediate visibility (e.g., investigation creation). Opens its own connection, executes, closes. On fatal error, attempts recovery and retry:

```python
def db_write_sync(query_str, params):
    try:
        con = duckdb.connect(db_path)
        result = con.execute(query_str, params).fetchall()
        con.close()
        return result
    except Exception as e:
        if is_fatal_db_error(e):
            recover_database()
            return db_write_sync(query_str, params)  # retry
        raise
```

### Engine Initialization (`engine_init.py`)

Engines are initialized via `ENGINE_MANIFEST` — a table-driven list where each entry specifies the import path, class name, state attribute, service name, and optional post-init callback. Engines with custom init logic (multi-class modules, conditional init, persistence-backed state) are initialized separately after the manifest walk.

```
ENGINE_MANIFEST (20 table-driven entries)
    ↓
CUSTOM_ENGINES (btrpa, identity, channel scheduler, monitored networks, zones)
    ↓
Engine state restore from database
    ↓
GAP_SINGLETONS (12 module-level instances)
    ↓
AI agent init (optional)
```

### Detection Engines (`engines/`)

40 engine modules covering anomaly detection, behavioral analysis, attack pattern matching, identity correlation, geofencing, and more. Key engines:

| Engine | Module | Purpose |
|--------|--------|---------|
| Rules Engine | `rules_engine.py` | 89 configurable rules across 13 evaluator modules (FEATURE_DRIFT, GRADIENT_MASKING disabled by default) |
| Autoencoder | `autoencoder.py` | NumPy neural net anomaly detection (16-feature snapshot) |
| Adversarial | `adversarial_detect.py` | Monitoring equipment detection (100-point scoring) |
| RSN Compare | `rsn_compare.py` | RSN IE fingerprinting + deauth baseline (σ-based outlier) |
| Identity | `identity.py` | Cross-frame identity correlation (MAC rotation tracking) |
| Attack Chains | `attack_chains.py` | Multi-step attack pattern matching |
| Cross-Protocol | `cross_protocol.py` | WiFi↔BLE device correlation |
| Behavioral | `behavioral.py` | Long-term behavioral profiling per identity |
| Zone | `zone_engine.py` | Geofence-based access control zones |
| Correlation | `correlation.py` | TX correlation + distributed burst detection |
| Hunt Mode | `hunt_mode.py` | Active device tracking (RSSI, bearing, audio feedback) |
| Credential Leak | `credential_leak.py` | Cleartext credential detection in frames |
| Clock Skew | `clock_skew.py` | TSF clock skew fingerprinting |
| Channel Scheduler | `channel_scheduler.py` | Multi-armed bandit channel selection |

### Analysis Package (`analysis/`)

Pure analysis functions extracted into 10 sub-modules. The `__init__.py` re-exports all functions for backward compatibility with existing imports. Covers channel tables, MAC fingerprinting, timing analysis, entropy, vendor clusters, clock skew, and device serialization.

### Rules Package (`rules/`)

89 detection rules organized into 13 evaluator modules by domain (anomaly, asset, attack, BLE, disconnect, downgrade, mesh, network, rogue, tools). Each module exports rule instances that the rules engine evaluates on a 10-second cycle.

### Web Layer

**Backend** (`web/`, 18 modules + `routes_engines/` sub-package):

The routes were split from 4 monolithic files into focused modules. Engine-specific endpoints live in `web/routes_engines/` (7 domain modules: analytics, channels, detection, identity, protocols, spatial, status). Hardware, sensor, OUI, agent, and investigation routes each have dedicated files.

216 API routes total. See `API.md` for full endpoint reference.

**Frontend** (`web/frontend/`, 99 JSX components):

- React 19 + Vite 8 + Tailwind CSS 4 + Zustand 5
- State management: Zustand stores (deviceStore, eventStore, systemStore)
- Tables: @tanstack/react-table
- Charts: Recharts
- Maps: Leaflet
- Real-time: Polling via useLivePolling hook (2.5s interval, manual refresh via `aegis-refresh` custom event)
- API: apiFetch with timeout, retry, error logging

## Threading Model

See `THREADING.md` for complete documentation. ~20 daemon threads coordinated via `state.shutdown` Event. Thread definitions live in `thread_defs.py` with `build_*` functions for each subsystem.

Critical threads (auto-restart on crash): DBWriter, MemPruner, RulesEngine, LifecycleTimeout.

## Data Flow

1. **Gate**: Collection must be armed (`collection_armed = true`) before capture begins
2. **Capture**: Radio → Scapy → handler pipeline (`handlers/pipeline.py`)
3. **Filter**: Ingestion filters drop frames by type and device class before processing
4. **Parse**: Extract metadata (BSSID, SSID, RSSI, channel, RSN, HE capabilities)
5. **State Update**: Acquire lock, update device_history (single lock block)
6. **Detection**: Feed frame data to all active engines
7. **Alert**: Engines emit alerts via `state.emit_alert()` (with cooldown/dedup)
8. **Persist**: Signals → signal_queue → batch writer → DuckDB
9. **Display**: Frontend polls `/api/live/all` every 2.5s → React dashboard updates via Zustand stores (display filters apply HIDE/DIM/SHOW per device class)

## Configuration

`aegis6.yaml` holds all non-secret configuration. API keys and session secrets are stored in `~/.aegis6/` and never written to the yaml file (enforced by `_YAML_SECRET_EXCLUSIONS`).

Key settings are documented in `config.py` with typed access via `typed_config()`.

## Gap Analysis Engines

Six new engine modules address coverage gaps in audit, privacy, metrics, spectrum, and PCAP management. All use module-level singletons initialized in `engine_init.py → _init_gap_analysis_engines()`.

### Engine Summary

| Engine | Module | Purpose | Storage |
|--------|--------|---------|---------|
| AuditLog | `engines/audit_log.py` | SHA-256 hash-chain append-only log | DuckDB `audit_log` table |
| PrivacyManager | `engines/privacy.py` | MAC hashing + per-table retention enforcement | Config-driven |
| DetectionMetrics | `engines/detection_metrics.py` | TP/FP/FN feedback tracking, precision/recall/F1 | DuckDB `detection_feedback` |
| CoverageAnalyzer | `engines/coverage_analysis.py` | Channel coverage scoring + gap identification | In-memory (1h window) |
| SpectrumAnalyzer | `engines/spectrum_anomaly.py` | 4-method RF anomaly detection (noise, utilization, RSSI, beacon loss) | In-memory (bounded deques) |
| PcapIndexer | `engines/pcap_indexer.py` | PCAP file metadata indexing + search | DuckDB `pcap_metadata` |

### Audit Log Hash Chain

Each entry contains `prev_hash` — the SHA-256 of the previous entry's `(ts_us, category, action, details, prev_hash)`. `verify_chain()` walks all rows to detect retroactive tampering. Timestamps use integer microseconds (`ts_us BIGINT`) to avoid IEEE 754 precision loss.

### Detection Rules (New)

| Rule Module | Rules Added |
|-------------|-------------|
| `rules/eval_rogue_classify.py` | Rogue AP classification (NEIGHBOR, ON_WIRE, EVIL_TWIN, MISCONFIGURED) |
| `rules/eval_attack.py` | Association/disassociation flood detection via shared `_eval_flood()` helper |

The `rule_evaluator` wrapper in `rules/__init__.py` provides consistent error handling for rule evaluation functions — it catches exceptions and returns `(False, "")` so a buggy rule can't crash the evaluation loop. Not every rule uses it: it is applied selectively in `engines/rules_engine.py` to functions that handle complex state (e.g., `_eval_assoc_flood`, `_eval_disassoc_flood`, `_eval_rogue_classification`, `_eval_spectrum_anomaly`). New rules added via the `@rule(...)` decorator automatically get equivalent wrapping.

## Concurrency & Memory Architecture

### Lock Hierarchy

Only `state.lock` and `state.alert_lock` are in the `OrderedLock` graph.
`state.service_lock` and `state.gps_cache_lock` are independent plain
`threading.Lock` instances and must NOT be held while acquiring the
ordered locks.

```
Ordered (acquire in ascending order, enforced in debug mode):
  state.lock       (order=1) — device_history, detection state, all trackers
  state.alert_lock (order=2) — alert emission, cooldowns, recent_alerts

Independent (not in the OrderedLock graph):
  state.service_lock   — service status dict
  state.gps_cache_lock — GPS position cache
```

Correct nesting rule: `with state.lock: with state.alert_lock: ...`. The
reverse (holding `alert_lock` then acquiring `lock`) is a deadlock.

**RWLock** (`utils/locks.py`): `state.lock` is an `RWLock` in production.
Read-heavy paths (`agent_tools.py` query functions) use `state.lock.read()`
for concurrent readers. Writers use bare `with state.lock:` or
`state.lock.write()` for exclusive access.

**OrderedLock** (`utils/locks.py`): Debug-mode wrapper that validates lock
acquisition order via thread-local tracking. Enable with
`enable_debug_lock_ordering(True)`. `OrderedLock.read()` delegates to the
underlying `RWLock.read()` for shared concurrent reads, and `OrderedLock.write()`
(or bare `with lock:`) acquires exclusive access — matching production semantics.

### Memory Bounding

`state.py → GlobalState.TRACKER_LIMITS` defines size caps for 23 tracker types:

```
suspicion_tracker: 10,000    detection_hits: 50,000
vendor_cluster_tracker: 10,000    probe_tracker: 20,000
mac_seq_tracker: 10,000      mesh_beacons: 5,000
```

`state.enforce_memory_bounds()` evicts oldest entries when limits are exceeded. Pruning helpers `_prune_tracker_by_age()` and `_prune_tracker_by_size()` eliminate duplicated pruning logic.

### Alert Throttling

`AlertThrottler` (`utils/throttle.py`) rate-limits alerts by key (detector + MAC). Used by `handlers/shared.py` to prevent duplicate alert flooding. Supports explicit timestamps for deterministic testing.

## API Endpoints (New)

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/api/audit/log` | GET | Query audit log entries |
| `/api/audit/verify` | GET | Verify hash chain integrity |
| `/api/privacy/config` | GET | View retention policies |
| `/api/privacy/retention/enforce` | POST | Trigger data purge |
| `/api/coverage` | GET | RF coverage analysis |
| `/api/memory` | GET | Memory/tracker statistics |
| `/api/detection/feedback` | POST | Record TP/FP/FN feedback |

## Security Model

- API key auto-generated on first run, stored at `~/.aegis6/api_key`
- Override via `AEGIS6_API_KEY` environment variable
- HMAC-based timing-safe key comparison
- Per-IP rate limiting (token bucket, configurable)
- Session cookies: `HttpOnly`, `SameSite=Strict`
- Input validation on all endpoints (MAC, SSID, integer params)
- Generic error messages (no exception details leaked)
- Non-loopback bind requires api_key to be configured
- Secrets never written to `aegis6.yaml`

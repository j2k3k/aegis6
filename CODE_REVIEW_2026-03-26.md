# Aegis6 Code Review — March 26, 2026

**Scope:** Full codebase (~50 Python modules, ~17K+ LOC)
**Verdict:** Request Changes — 8 critical, 14 high, ~25 medium/low issues identified

---

## Critical Issues

### 1. Command Injection in hunt_mode.py and wifi_handler.py
**Severity:** CRITICAL
- `hunt_mode.py` ~line 723: `interface` parameter passed directly to `subprocess.run()` without validation
- `wifi_handler.py` ~lines 193-205: Channel number passed to subprocess without sanitization

An attacker who can influence the interface name or channel parameter could execute arbitrary system commands. These are the most dangerous findings in the codebase.

**Fix:** Validate `interface` against a whitelist of known interface names (alphanumeric + hyphens only). Validate `channel` is an integer within valid WiFi channel ranges before passing to subprocess.

---

### 2. No CSRF Protection on State-Changing Endpoints
**Severity:** CRITICAL
- `web/__init__.py`: Flask app sets `SECRET_KEY` but no CSRF middleware is configured
- All POST/PUT/DELETE routes (`/api/authorize`, `/api/cleanup`, `/api/countermeasures/toggle`, all mission/baseline writes) are unprotected

An attacker can craft a webpage that makes requests on behalf of an authenticated operator.

**Fix:** Add Flask-WTF CSRF protection or enforce Origin/Referer header checks on all state-changing endpoints.

---

### 3. API Key & Secrets in Plaintext Config
**Severity:** CRITICAL
- `config.py` ~line 97: `wifi_geo_api_key` stored in `aegis6.yaml`
- `config.py` ~line 116: `api_key` for web auth stored in yaml
- Default `web_host: 0.0.0.0` exposes the interface to all network addresses

**Fix:**
- Use environment variables: `os.environ.get("AEGIS6_GEO_API_KEY", "")`
- Change default `web_host` to `127.0.0.1`
- Add startup warning when `api_key` is empty and host is `0.0.0.0`

---

### 4. Unbounded Memory Growth — Multiple Locations
**Severity:** CRITICAL
- `state.py`: `ap_broadcast_baseline`, `ap_broadcast_rate`, `ap_rssi_baseline` — dicts with no size limit. 50K APs × 500-element deques = 25M objects
- `behavioral.py` ~line 450: `deque(maxlen=500)` per device, never pruned. 24h scan accumulates millions of entries
- `handlers/beacon.py` and `handlers/pipeline.py`: `_airsnitch_last_alert` dict duplicated in two files, both unbounded
- `state.ssid_bssid_map`, `state.deauth_source_tracker`, `state.sustained_flow_tracker` — all grow without eviction

On a Raspberry Pi target, this will eventually OOM-kill the process.

**Fix:** Implement LRU eviction with hard caps on all per-device/per-AP dictionaries. Consolidate duplicated caches. Add memory budget monitoring.

---

### 5. Race Conditions in Alert & GPS Subsystems
**Severity:** CRITICAL
- `state.py` ~lines 378-385: Alert cooldown check-then-update is TOCTOU — two threads can both pass cooldown before either writes
- `gps_handler.py` ~lines 188-193, 503-508, 757-768: Multiple threads write GPS cache fields non-atomically — a reader can see lat from one fix and lon from another
- `alerts/lifecycle.py` ~lines 89-120: `LiveAlert.evidence` list mutated by multiple threads without lock — `to_dict()` can slice mid-mutation
- `correlation.py` ~lines 104-151: Snapshot taken under lock but `.tolist()` called outside — stale data races

**Fix:** Use atomic dict replacement for GPS cache (write entire dict at once). Add threading lock to AlertLifecycle. Consider RWLock for high-frequency read paths.

---

### 6. Unsafe JSON Parsing from LLM in agent.py
**Severity:** CRITICAL
- `agent.py` ~line 248: LLM response parsed as JSON without type validation. Malformed or non-list responses cause crashes.

**Fix:** Wrap in try/except with type checking: `if not isinstance(parsed, list): parsed = []`

---

### 7. No Input Validation on Detection Entry Points
**Severity:** CRITICAL
- `detection/anomaly.py` ~line 15: `check_evil_twin()` doesn't validate BSSID format
- `detection/deauth.py`, `detection/exfil.py`: Same pattern — MAC addresses, RSSI values, timestamps accepted without validation
- `cross_protocol.py` ~lines 225-250: No bounds checking — `rssi=999999999` or `timestamp=float('inf')` accepted

Malformed packet data cascades through the entire detection pipeline.

**Fix:** Add MAC validation (`web/validators.py` `_valid_mac()`) at all detection entry points. Clamp RSSI to [-120, 0], validate timestamps are within reasonable epoch range.

---

### 8. Missing Modules Referenced in pyproject.toml
**Severity:** CRITICAL
- `pyproject.toml` lines 44,47,50,51: References `alert_export.py`, `config_validator.py`, `state_eviction.py`, `webhook.py` — these don't exist in the project root

**Fix:** Create stubs or remove from pyproject.toml.

---

## High Severity Issues

### 9. Alert Queue Overflow Causes Deadlock
`state.py` ~line 84: `Queue(maxsize=1000)` — `put()` blocks indefinitely when full. Under alert flood conditions, the calling thread (packet handler) deadlocks, halting all detection.

**Fix:** Use `put_nowait()` with drop-oldest fallback.

---

### 10. N+1 Query in Risk Scoring
`risk_scoring.py` ~line 70: Scoring 1000 devices iterates alerts 1000 times = 100K comparisons per cycle.

**Fix:** Batch-load alerts once, index by device, score in single pass.

---

### 11. O(n²) Pairwise Correlation
`correlation.py` ~line 149: 1000 devices = 500K pairwise correlations every 10s cycle. Will not scale on Pi.

**Fix:** Use vectorized numpy operations or limit to top-N most active devices.

---

### 12. Broad Exception Handling Masks Bugs
Throughout `web/routes_ops.py`, `web/routes_engines.py`: Bare `except Exception` clauses catch NameError, TypeError, etc. Bugs are silently swallowed and logged as "operation failed."

**Fix:** Catch specific exceptions (DatabaseError, ValueError). Let unexpected errors propagate.

---

### 13. Unvalidated JSON Access in Route Handlers
`web/routes_ops.py` ~lines 182-191: Mixed patterns — some routes use `get_json_body()` (safe), others access `request.json.get()` directly (crashes on None).

**Fix:** Use `get_json_body()` consistently in all handlers.

---

### 14. Stale GPS Data Used Indefinitely
`state.py` ~lines 124-128: GPS cache has no TTL. If GPS thread crashes, alerts continue using hours/days-old coordinates.

**Fix:** Add staleness check — return None if GPS timestamp is >30s old.

---

### 15. Missing Per-IP SSE Rate Limiting
`web/events.py` ~lines 77-84: Global cap of 50 SSE clients, but no per-IP limit. One attacker can exhaust all 50 slots.

**Fix:** Add per-IP connection limit (e.g., max 5 per IP).

---

### 16. Resource Leak in btrpa_bridge.py
`btrpa_bridge.py` ~lines 307-332: If thread start fails, subprocess is left orphaned with no cleanup.

**Fix:** Add try/except around thread start with subprocess termination in except block.

---

### 17. No NaN/Inf Handling in Autoencoder
`autoencoder.py` ~lines 293-297: Training loop has no numerical stability checks. NaN/Inf in weights causes silent model divergence.

**Fix:** Add `np.isnan(loss)` / `np.isinf(loss)` checks with early stopping.

---

### 18. RSN IE Bounds Checking Missing
`rsn_compare.py` ~lines 161-166: `pairwise_count` from network data not validated. Malformed RSN IE can cause DoS via oversized allocation.

**Fix:** Clamp `pairwise_count` to reasonable maximum (e.g., 32).

---

### 19. Mutable Default Config Values
`config.py` ~lines 18-48: Lists like `channels_2g: []` in DEFAULTS dict are mutable — modifications in one call persist across all callers.

**Fix:** Use `tuple()` for immutable defaults, or `copy.deepcopy(DEFAULTS)` in `load_config()`.

---

### 20. Silent Config Validation Failures
`config.py` ~line 334+: Invalid config values silently revert to defaults with only a warning log. Operators won't know their config was rejected.

**Fix:** Log at ERROR level. Consider raising on critical config errors (known_gateway_macs, api_key format).

---

### 21. Duplicate _airsnitch_last_alert Cache
`handlers/beacon.py:32` and `handlers/pipeline.py:32`: Same throttle cache defined in two files. Inconsistent state and doubled memory.

**Fix:** Consolidate to a single shared module.

---

### 22. Missing Pagination on High-Volume Endpoints
`web/routes_core.py` ~lines 108-122: `/api/signals` returns 500 rows, `/api/gps_track` 500 rows — no cursor pagination, no client-controlled limits.

**Fix:** Add `?limit=` and `?offset=` or cursor-based pagination.

---

## Medium Severity Issues

| # | File | Issue |
|---|------|-------|
| 23 | `state.py` | Inconsistent null-check patterns — some fields guarded, others not |
| 24 | `web/routes_engines.py:286` | Silent string truncation instead of 400 error |
| 25 | `detection/exfil.py:52` | `np.diff()` on single-element array → NaN division |
| 26 | `web/events.py:60` | SSE client queue stays in list after disconnect until timeout |
| 27 | `config.py:163` | Repeated regex compilation on every `load_config()` call |
| 28 | `state.py:163` | GPS track maxlen=20000 too small for long missions |
| 29 | `adversarial_detect.py` | O(n²) channel hop detection |
| 30 | `missions.py` | Unsafe filename sanitization |
| 31 | `config.py:143-149` | Hardcoded detection thresholds (5ms RTT etc.) not per-deployment |
| 32 | `alerts/records.py:666` | Unsanitized `details` field enables log injection |
| 33 | `web/validators.py:36` | SSID validator rejects valid UTF-8 SSIDs |
| 34 | `web/routes_engines.py:279` | Channel max 233 invalid for most regions |
| 35 | Multiple | Hardcoded thread counts, sleep intervals, cache sizes |

## Low Severity Issues

| # | File | Issue |
|---|------|-------|
| 36 | Multiple | Missing type hints, `any` instead of `Any` |
| 37 | Root | Stub files (alert_dedup.py etc.) should be documented or removed |
| 38 | Multiple | Inconsistent error message formats across routes |
| 39 | Handlers/detection | Log messages may expose GPS coordinates |
| 40 | `main.py:100` | Hardcoded `_RESTARTABLE` thread names — fragile if renamed |
| 41 | `state.py:459-591` | Prune methods missing docstrings on complexity/idempotency |
| 42 | `test_models.py` | Only 115 LOC — core data structures undertest |

---

## Test Coverage Assessment

**Well-tested (800+ LOC):** test_agent, test_autoencoder, test_adversarial_detect, test_hardware_detect

**Undertested (<200 LOC):** test_models (115), test_behavioral (125), test_oui_updater (115)

**Missing entirely:** Integration tests for the alert pipeline (generate → dedup → escalate → persist), concurrent access tests, SSE endpoint tests, memory pressure tests.

---

## What Looks Good

- Single-writer database pattern with DuckDB — solid architectural choice
- SSE migration from Flask-SocketIO — correct long-term transport
- Graceful degradation (btrpa pattern) — optional features don't crash the system
- Per-device circular buffers with maxlen — good memory discipline where applied
- Comprehensive multi-axis identity matching (fingerprint, clock skew, IE order)
- 64+ passing unit tests across 10+ test classes

---

## Priority Roadmap

**P0 — Before any production deployment:**
1. Fix command injection in hunt_mode/wifi_handler subprocess calls
2. Add CSRF protection or origin checks
3. Move secrets to environment variables, change default host to 127.0.0.1
4. Add memory caps to all unbounded state dictionaries
5. Fix GPS cache race condition (atomic dict swap)

**P1 — Next sprint:**
6. Validate all detection entry points (MAC, RSSI, timestamp)
7. Fix alert queue deadlock (non-blocking put)
8. Consolidate duplicate caches
9. Add pagination to API endpoints
10. Narrow exception handlers

**P2 — Next month:**
11. Optimize O(n²) algorithms (correlation, risk scoring)
12. Add integration tests for alert pipeline
13. Memory pressure testing on Raspberry Pi target
14. Implement structured logging with redaction

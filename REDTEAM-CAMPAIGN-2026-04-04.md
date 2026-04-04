# Aegis-6 Red Team Campaign Report

**Date:** 2026-04-04
**Methodology:** Multi-agent automated red team (11 agents, 4 sprints)
**Scope:** All web API endpoints, auth middleware, database layer, business logic
**Baseline:** Post-fix of REDTEAM-2026-04-03.md (11 findings, all resolved)

---

## Executive Summary

4-sprint campaign covering auth/session, injection/traversal, business logic, and data exposure. 16 confirmed findings across P1-P3 severity. No injection or traversal vulnerabilities found (Sprint 2 clean). Primary risk areas: CSRF bypass, race conditions, and missing authorization granularity.

---

## Confirmed Findings

### P1 - Critical

#### F1: CSRF Bypass via Host Header Injection
- **Sprint:** 1 (Auth/Session)
- **Location:** `web/__init__.py` CSRF middleware
- **Issue:** Origin/Referer validation compares against `request.host`. Attacker-controlled `Host:` header bypasses CSRF entirely.
- **Impact:** Full CSRF on all state-changing endpoints for browser-authenticated users.
- **Fix:** Validate against a hardcoded allowlist of trusted origins, not the Host header.

#### F2: CSRF Bypass via X-Forwarded-Proto
- **Sprint:** 1 (Auth/Session)
- **Location:** `web/__init__.py` CSRF middleware
- **Issue:** Scheme derived from `X-Forwarded-Proto` header. Attacker sets `X-Forwarded-Proto: https` to match `https://` origin against `http://` backend.
- **Impact:** CSRF bypass when behind a reverse proxy that doesn't strip/override this header.
- **Fix:** Trust `X-Forwarded-Proto` only from known proxy IPs, or use allowlist approach from F1.

#### F3: Auto-Investigation Config Race Condition
- **Sprint:** 3 (Business Logic)
- **Location:** `web/routes_investigations.py` `_auto_config` dict, `check_auto_investigations()`
- **Issue:** Module-level `_auto_config` dict written by HTTP thread (PUT handler) and read by SSE emitter thread with zero synchronization. `_auto_cooldowns` dict has the same problem.
- **Impact:** Inconsistent auto-investigation behavior, potential partial config reads, cooldown corruption.
- **Fix:** Protect `_auto_config` and `_auto_cooldowns` with `threading.Lock`.

### P2 - High

#### F4: Operator Identity Forgery
- **Sprint:** 3 (Business Logic)
- **Location:** `web/routes_ops.py` `api_set_operator()`
- **Issue:** Any authenticated user can set the global `state.operator_name` to any string via POST body. This name is then recorded in notes, baselines, missions, investigations, and device authorizations.
- **Impact:** Audit trail forgery. Any user can impersonate any operator.
- **Fix:** Tie operator identity to the authenticated session, not a mutable global.

#### F5: Device Authorization Accepts Non-Existent MACs
- **Sprint:** 3 (Business Logic)
- **Location:** `web/routes_ops.py` `authorize_device()`
- **Issue:** Only validates MAC format. Does not check if the BSSID exists in `state.device_history` or the database before adding to `state.authorized_devices`.
- **Impact:** Attacker can pre-authorize fabricated MACs, creating trust entries for devices never seen on the network.
- **Fix:** Require BSSID exists in device_history before authorization.

#### F6: PCAP Upload Quota TOCTOU
- **Sprint:** 3 (Business Logic)
- **Location:** `web/routes_sensor.py` `api_pcap_upload()`
- **Issue:** Quota check (file count + byte total) at request time, file save much later. Concurrent uploads can each pass the check and collectively exceed the quota.
- **Impact:** Disk exhaustion via parallel uploads.
- **Fix:** Use atomic file creation with quota re-check, or serialize uploads through a lock.

#### F7: Mesh-Viz Status Leaks Exception Details
- **Sprint:** 4 (Data Exposure)
- **Location:** `web/__init__.py` `mesh_viz_status_fallback()`
- **Issue:** When mesh_viz module fails to load, the raw exception message (including file paths, dependency info) is returned in the unauthenticated `/api/mesh/viz/status` response.
- **Impact:** Information disclosure to unauthenticated users (file paths, Python environment details).
- **Fix:** Return generic `{"installed": false, "available": false}` without the exception message.

### P3 - Medium

#### F8: Session Cookie Missing SECURE Flag
- **Sprint:** 1 (Auth/Session)
- **Location:** `web/__init__.py` Flask config
- **Issue:** `SESSION_COOKIE_SECURE` not set (defaults to False). Session cookie transmitted over HTTP.
- **Impact:** Session hijacking on non-TLS deployments.
- **Fix:** Set `SESSION_COOKIE_SECURE = True` when TLS is configured, or document HTTP-only as local-network-only.

#### F9: Note Update/Delete TOCTOU
- **Sprint:** 3 (Business Logic)
- **Location:** `web/routes_ops.py` `_note_exists()` + `write_queue.put()`
- **Issue:** Existence check reads DB, then write is queued asynchronously. Concurrent delete between check and queue causes silent no-op update.
- **Impact:** Low — silent failure on concurrent note operations.
- **Fix:** Handle "not found" in the write handler, or use DB-level constraints.

#### F10: Investigation Items Accept Arbitrary item_ids
- **Sprint:** 3 (Business Logic)
- **Location:** `web/routes_investigations.py` `api_investigation_add_item()`
- **Issue:** `item_id` validated for format but not existence. Can add items referencing non-existent devices, alerts, or other entities.
- **Impact:** Investigation pollution with fabricated evidence references.
- **Fix:** Validate item_id exists for the given item_type before insertion.

#### F11: Active Mission Deletable While Loaded
- **Sprint:** 3 (Business Logic)
- **Location:** `missions.py` `delete_mission()`
- **Issue:** No check whether the mission being deleted is `state.active_mission`. File removed while config still loaded in memory.
- **Impact:** Config desync — mission file lost but state persists until restart.
- **Fix:** Check `state.active_mission.name` and reject or warn.

#### F12: Report Generation Stale Data Snapshot
- **Sprint:** 3 (Business Logic)
- **Location:** `reports.py` `generate_report()`
- **Issue:** Data gathered from multiple sources (state.lock for devices, DB for alerts/notes) without a consistent snapshot. `_prune_reports()` may race with concurrent readers.
- **Impact:** Reports may contain inconsistent data across sections.
- **Fix:** Low priority — timestamp-based filenames prevent overwrites. Consider atomic snapshot.

#### F13: SELECT * Pattern in Investigation Queries
- **Sprint:** 4 (Data Exposure)
- **Location:** `web/routes_investigations.py` multiple functions
- **Issue:** `SELECT *` returns all columns including any future additions. Not a current vulnerability (IDs are UUIDs) but increases attack surface over time.
- **Impact:** Future-proofing risk.
- **Fix:** Specify explicit column lists in all queries.

---

## Clean Areas (No Findings)

- **SQL Injection:** All queries use parameterized statements. `_safe_table()` whitelist prevents table name injection. (Sprint 2)
- **Path Traversal:** PCAP upload validates filenames, report paths use `os.path.join` with sanitized names. (Sprint 2)
- **SSRF:** No user-controlled URL fetching. Tile proxy validates against configured tile server URL. (Sprint 2)
- **Command Injection:** No `os.system()` or `subprocess` with user input. (Sprint 2)
- **DoS via Unbounded Queues:** `write_queue` maxsize=10000, `alert_queue` maxsize=5000. Both bounded. (Sprint 3 — false positive)
- **Auth Bypass:** No unauthenticated access to protected endpoints. Extension-matching exemption (.js/.css/.png) doesn't match any real routes. (Sprint 1)
- **Error Message Leakage (general):** `json_error()` pattern correctly logs tracebacks server-side and returns generic messages to clients. Only exception is F7. (Sprint 4)

---

## Severity Summary

| Severity | Count | IDs |
|----------|-------|-----|
| P1 Critical | 3 | F1, F2, F3 |
| P2 High | 4 | F4, F5, F6, F7 |
| P3 Medium | 6 | F8-F13 |
| **Total** | **13** | |

## Recommended Fix Priority

1. **F1 + F2** (CSRF) — Highest risk, enables remote attacks on authenticated users
2. **F3** (Config race) — Data corruption in production under load
3. **F4** (Operator forgery) — Audit integrity
4. **F7** (Info leak) — Quick fix, unauthenticated exposure
5. **F5, F6** (Validation gaps) — Medium effort
6. **F8-F13** — Lower priority, fix opportunistically

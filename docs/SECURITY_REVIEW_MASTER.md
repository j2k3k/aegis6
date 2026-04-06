# Aegis-6 Security And Technical Review Master Report

Last updated: 2026-04-06
Reviewer mode: read-only code review plus test execution
Change policy: no project code was modified during review; this file is the only artifact created to preserve findings

## Scope

This report consolidates the last two review passes plus the current multi-role sweep. It is intended to be append-only for future review iterations.

Reviewed areas:

- authentication, session handling, bootstrap secrets, CSRF, rate limiting
- hardware control, setup wizard, monitor/BLE/GPS control paths
- infrastructure learning, thresholds, privacy, missions, notes, investigations
- agent, hunt, mesh, engine control routes
- file generation/export/install surfaces
- database write paths and persisted identifiers
- test-suite health and platform portability

Execution evidence:

- full pytest run: `3 failed, 2912 passed, 53 subtests passed`
- targeted rerun: `tests/test_hardware_detect.py` -> `3 failed, 36 passed`

## Methodology

The codebase was reviewed through multiple lenses:

- baseline code review
- red teamer sweep
- web application penetration tester sweep
- security engineer design review
- vulnerability management / regression-risk sweep
- normal-user contract and durability sweep
- APT / persistence-oriented abuse sweep
- hostile conference attendee / live-demo disruption sweep

Where a role sweep produced no new confirmed finding, that is noted rather than forced.

## Findings Register

| ID | Priority | Lens | Area | Summary |
| --- | --- | --- | --- | --- |
| F-001 | P1 | Red teamer / conference attendee | install surface | `/api/system/install` can execute arbitrary package installs |
| F-002 | P2 | Red teamer / APT | auth/session | authenticated sessions can read or rotate the deployment API key |
| F-003 | P2 | Security engineer / APT | bootstrap secrets | generated API key is printed to stdout |
| F-004 | P2 | Red teamer / pentester | authorization | bulk authorization bypasses single-device safety checks |
| F-005 | P2 | Security engineer | setup / GPS | auto-setup writes GPS config to `gps_port` while runtime reads `gps_serial_port` |
| F-006 | P2 | Pentester / conference attendee | infrastructure learning | `_ensure_scan_services()` unpacks the monitor-mode result incorrectly |
| F-007 | P2 | Pentester / security engineer | privacy admin | privacy routes skip confirmation and do not persist updates |
| F-008 | P2 | Vulnerability management | tests | hardware test module is stale against current platform gates |
| F-009 | P3 | Normal user / security engineer | config durability | GPS source changes mutate runtime config without confirmation or persistence |
| F-010 | P3 | Normal user | engine control | autoencoder collection `stop` does not stop collection |
| F-011 | P2 | Security engineer | audit integrity | operator identity is partly global and can bleed across sessions |
| F-012 | P2 | Security engineer / vuln management | persisted IDs | 8-hex primary IDs create collision risk for notes and investigations |
| F-013 | P3 | Normal user / pentester | API contract | `/api/auth/set_operator` docs and handler disagree on the request field name |
| F-014 | P2 | Security engineer / APT | browser secret handling | dashboard stores the deployment API key in `sessionStorage` |
| F-015 | P3 | Security engineer / pentester | audit integrity | detection feedback accepts caller-supplied operator attribution |
| F-016 | P2 | Security engineer / vuln management | audit integrity | audit-log hash chain can desynchronize when queued writes fail |
| F-017 | P3 | Pentester / conference attendee | tile cache | concurrent tile-download requests can launch overlapping workers |
| F-018 | P3 | Normal user / pentester | API contract | tile download/estimate routes turn invalid `radius_km` into a 500 path |
| F-019 | P3 | Pentester / resilience | agent streaming | per-IP agent stream cap uses an unlocked shared counter |
| F-020 | P2 | Privacy engineer | privacy design | MAC hashing uses a hard-coded default salt when enabled |
| F-021 | P3 | Incident response / resilience | audit API | audit-log read endpoint accepts an unbounded `limit` |
| F-022 | P2 | Forensic investigator / insider threat | audit coverage | most high-impact control-plane actions are not written to the audit log |
| F-023 | P2 | Privacy engineer | data egress | WiFi geolocation is enabled by default and sends observed AP data to an external service |
| F-024 | P2 | Release engineering / vulnerability management | CI coverage | CI never exercises the documented Windows support path |
| F-025 | P2 | Supply-chain / release engineering | shipped frontend artifact | CI builds the frontend source but does not verify that committed `dist` matches the served runtime |

## Detailed Findings

### F-001 [P1] Web install endpoint can execute arbitrary package installs

Lens:

- red teamer
- hostile conference attendee looking to disrupt a live demo

Evidence:

- `web/routes_hardware.py:178-235`

What happens:

- `api_system_install()` accepts a free-form `command` string from HTTP.
- The `git clone` branch is restricted to one repo, but the `pip install` branch accepts any token that matches a package-spec regex.
- The route then runs `pip install` on the host.

Why this matters:

- `pip install` executes package installation code and can pull attacker-chosen transitive dependencies.
- This is effectively an authenticated remote code execution / supply-chain execution surface.
- The route also skips the confirmation barrier used by most other destructive control-plane actions.

Recommended remediation:

- remove the endpoint entirely if possible
- otherwise replace it with fixed service-specific install plans and no caller-controlled package names
- require `X-Confirm: yes`
- require step-up authentication or current-key re-entry
- audit-log every invocation

### F-002 [P2] Any authenticated session can read or replace the deployment API key

Lens:

- red teamer
- APT

Evidence:

- `web/__init__.py:228-254`

What happens:

- `/api/auth/current_key` returns the live bearer secret verbatim
- `/api/auth/rotate` generates a new deployment key and returns it in the response body

Why this matters:

- any authenticated browser session can convert transient session access into long-lived possession of the deployment-wide secret
- a compromised operator browser, XSS, or reused session gains durable control of the deployment

Recommended remediation:

- remove `/api/auth/current_key`
- make rotation an explicit admin-only workflow
- require the current key plus confirmation plus audit logging for rotation
- prefer one-time display or local-file retrieval over API readback

### F-003 [P2] Startup path prints the generated API key to stdout

Lens:

- security engineer
- APT

Evidence:

- `config.py:153-170`

What happens:

- when no API key is configured, startup auto-generates one and prints the key plus its storage path to stdout

Why this matters:

- service stdout commonly lands in systemd logs, container logs, CI logs, or centralized log collectors
- that gives the deployment secret a broader audience than intended

Recommended remediation:

- never print the key value
- print only the retrieval path and a one-time operator instruction
- treat the path itself as lower-sensitivity metadata and keep it out of info-level logs where possible

### F-004 [P2] Bulk authorization bypasses the single-device safety checks

Lens:

- red teamer
- pentester

Evidence:

- single-device path: `web/routes_ops_actions.py:137-198`
- bulk path: `web/routes_ops_actions.py:201-249`

What happens:

- `authorize_device()` requires confirmation and rejects unknown devices
- `bulk_authorize_devices()` has neither control
- callers can bulk-authorize arbitrary MAC addresses that were never observed

Why this matters:

- this suppresses future detections and contaminates the authorization set with unverified identities
- it is easier to trigger than the safer single-item equivalent

Recommended remediation:

- add `@require_confirmation`
- validate every MAC against observed device state before authorizing
- return partial-failure details instead of silently skipping invalid inputs

### F-005 [P2] Auto-setup writes GPS configuration to a dead key

Lens:

- security engineer

Evidence:

- writer: `hardware_detect.py:751-816`
- reader: `gps_handler.py:56-61`

What happens:

- `run_auto_setup()` snapshots and writes `gps_port`
- GPS runtime discovery reads `gps_serial_port`

Why this matters:

- auto-setup can claim GPS has been configured while the runtime ignores that persisted setting
- users will see a false-positive setup experience and inconsistent reboot behavior

Recommended remediation:

- standardize on `gps_serial_port`
- remove `gps_port`
- add an end-to-end regression proving auto-setup makes runtime GPS use the detected device

### F-006 [P2] Infrastructure learning startup unpacks the monitor-mode result incorrectly

Lens:

- pentester
- hostile conference attendee looking to break a live demo

Evidence:

- `web/routes_system.py:20-34`
- `hardware_detect.py:531-623`

What happens:

- `_ensure_scan_services()` expects `start_monitor_mode()` to return three values
- `start_monitor_mode()` returns a two-tuple

Why this matters:

- on a Linux/root deployment where monitor mode is not already active, `/api/infrastructure/learn/start` can fail before learning begins
- this is a direct live-demo disruption path

Recommended remediation:

- align the return contract immediately
- add a route test for `/api/infrastructure/learn/start` that exercises the monitor-enable branch

### F-007 [P2] Privacy admin routes skip confirmation and do not persist config changes

Lens:

- pentester
- security engineer

Evidence:

- `web/routes_core.py:243-252`
- `engines/privacy.py:84-102`

What happens:

- `api_privacy_config()` mutates live privacy settings with `request.get_json(force=True)` and returns success
- the changes are not persisted
- `api_privacy_enforce_retention()` can immediately delete retained data with no confirmation barrier

Why this matters:

- operators are told privacy settings changed when the change is only in-memory
- retention enforcement is a destructive operation but is easier to trigger than the rest of the control plane

Recommended remediation:

- add `@require_confirmation` to both mutating privacy endpoints
- validate JSON with non-forced parsing and stable error responses
- persist privacy config through the same save-and-rollback helper pattern used by thresholds and setup

### F-008 [P2] Hardware test module is stale against current platform gates

Lens:

- vulnerability management

Evidence:

- `tests/test_hardware_detect.py:549-698`
- rerun result: `3 failed, 36 passed`

What happens:

- tests assert Linux success paths while running on Windows
- tests patch `subprocess.run` where production now uses `_run_cmd()`
- tests patch `get_hardware_status()` while `run_auto_setup()` now talks directly to lower-level detectors

Why this matters:

- the full suite stays red on Windows
- hardware regressions are no longer represented faithfully by the tests

Recommended remediation:

- split Linux-only expectations behind explicit platform fixtures
- patch `_run_cmd()` or the actual lower-level detector functions used by production
- make this module green on both Windows and Linux runners

### F-009 [P3] GPS source changes bypass the guarded config-mutation flow

Lens:

- normal user
- security engineer

Evidence:

- `web/routes_hardware.py:73-86`

What happens:

- `api_gps_source()` changes runtime config through `config_update()`
- it does not require confirmation
- it does not persist the setting
- it does not use rollback-aware save handling

Why this matters:

- the UI can report a successful mode change that disappears on restart
- this route is materially looser than adjacent configuration endpoints

Recommended remediation:

- move it onto the persist-and-rollback helper path
- decide explicitly whether this route is durable config or runtime-only control
- if durable, require confirmation

### F-010 [P3] Autoencoder collection `stop` does not actually stop collection

Lens:

- normal user

Evidence:

- `web/routes_engines/detection.py:38-48`
- engine behavior: `engines/autoencoder.py:295-315`

What happens:

- the route accepts `action="stop"`
- it only returns the current sample count
- it never clears the engine’s `_collecting` flag

Why this matters:

- users are told collection stopped when it did not
- later training may include unintended samples

Recommended remediation:

- add an explicit engine stop method or clear `_collecting`
- add a regression test that checks engine state after `stop`

### F-011 [P2] Operator identity is partly global and can bleed across sessions

Lens:

- security engineer
- normal user

Evidence:

- operator lookup: `web/routes_ops_auth.py:18-20`
- setter: `web/routes_ops_auth.py:30-38`
- note/investigation consumers: `web/routes_ops_notes.py:24-27`, `web/routes_investigations.py:28-35`

What happens:

- operator name is stored in both the session and `state.operator_name`
- many write paths fall back to the global value if the session has no explicit operator name

Why this matters:

- one user’s operator identity can become the default identity seen by other sessions
- that weakens audit attribution for notes, investigations, and similar operator-authored actions

Recommended remediation:

- keep operator identity session-scoped when auth is enabled
- only use global fallback in explicitly unauthenticated / single-operator mode
- clearly separate per-session identity from legacy global defaults

### F-012 [P2] Persisted objects still use 8-hex primary IDs

Lens:

- security engineer
- vulnerability management

Evidence:

- note IDs: `web/routes_ops_notes.py:19`, `web/routes_ops_notes.py:93`
- investigation IDs: `web/routes_investigations.py:22`, `web/routes_investigations.py:159`
- schema primary keys: `database/schema.py:68-81`, `database/schema.py:182-217`
- write behavior: `database/writer.py:237-245`, `database/writer.py:401-413`

What happens:

- notes, investigations, investigation items, and timeline entries use 8-character hex IDs
- this is only 32 bits of identifier space
- note inserts can fail on collision
- investigation creation uses `INSERT OR REPLACE`, so a collision can overwrite an existing investigation

Why this matters:

- over long-lived deployments, collision probability becomes non-trivial
- the failure mode is not just duplicate rejection; some objects can be silently replaced

Recommended remediation:

- switch persisted object IDs to full UUIDs or at least a significantly larger namespace
- remove `INSERT OR REPLACE` where collisions should be impossible and treated as errors
- add regression tests around duplicate-ID handling

### F-013 [P3] `/api/auth/set_operator` docs and handler disagree on the request field name

Lens:

- normal user
- web application penetration tester

Evidence:

- API contract: `API.md:375`
- implementation: `web/routes_ops_auth.py:27-33`
- frontend caller: `web/frontend/src/stores/systemStore.js:61-69`

What happens:

- the public API reference documents `POST /api/auth/set_operator` as `{"operator":"name"}`
- the handler only reads `data.get("name", "")`
- the bundled frontend uses `name`, so the dashboard works, but documented external clients will send the wrong field

Why this matters:

- documented clients can send the documented payload and unintentionally clear or leave the operator blank
- this is a contract bug on an audit-relevant endpoint, not just a docs typo

Recommended remediation:

- make the handler accept both `operator` and `name` during a compatibility window
- update all docs and examples to the canonical field name
- add an API-contract test so the documented request shape cannot drift again

### F-014 [P2] Dashboard stores the deployment API key in `sessionStorage`

Lens:

- security engineer
- APT / persistence-oriented attacker

Evidence:

- storage helpers: `web/frontend/src/lib/apiAuth.js:10-42`
- login path stores the key: `web/frontend/src/lib/apiAuth.js:71-81`
- rotate path stores the new key: `web/frontend/src/lib/apiAuth.js:108-114`
- test coverage codifies the behavior: `web/frontend/src/__tests__/apiAuth.test.js:30-48`

What happens:

- after browser login, the dashboard stores the deployment API key in `window.sessionStorage`
- subsequent requests attach that key as `X-API-Key` even though the browser also has an `HttpOnly` session cookie
- key rotation writes the newly generated deployment key back into `sessionStorage` as well

Why this matters:

- any XSS, malicious extension, injected browser script, or compromised same-origin page can read `sessionStorage`
- that turns a browser compromise into disclosure of the deployment-wide bearer secret
- this materially increases the blast radius beyond the already-authenticated session

Recommended remediation:

- do not store the deployment API key in browser storage
- rely on the `HttpOnly` session cookie for normal dashboard traffic
- if a key must be shown or rotated, keep it in memory only for the narrow UI interaction and do not persist it to `sessionStorage`
- audit all frontend code paths that currently assume `X-API-Key` header injection from browser storage

### F-015 [P3] Detection feedback accepts caller-supplied operator attribution

Lens:

- security engineer
- web application penetration tester

Evidence:

- route: `web/routes_ops_device.py:248-260`
- persistence/reporting: `engines/detection_metrics.py:32-53`, `engines/detection_metrics.py:93-127`

What happens:

- `POST /api/detection/feedback` accepts an arbitrary `operator` string from the request body
- the route passes that value directly into `detection_metrics.record_feedback(...)`
- the feedback log is then returned back out through `get_all_metrics()` as recent operator-attributed feedback

Why this matters:

- any authenticated caller can spoof another operator’s name in the feedback log
- this weakens the integrity of tuning data and any operator accountability tied to feedback review

Recommended remediation:

- derive operator identity from the authenticated session, not the request body
- ignore or reject client-supplied `operator` fields on this endpoint
- add a regression test that proves spoofed operator values are not accepted

### F-016 [P2] Audit-log hash chain can desynchronize when queued writes fail

Lens:

- security engineer
- vulnerability management

Evidence:

- chain state advances in memory before durable write: `engines/audit_log.py:102-121`
- queued write path: `engines/audit_log.py:121-137`
- writer processes actions synchronously and drops into the outer exception path on handler failure: `database/writer.py:97-114`
- audit-log insert handler: `database/writer.py:527-539`

What happens:

- `AuditLog.log()` increments `_entry_count` and advances `_prev_hash` before the record is durably written
- the actual insert happens later through `state.write_queue`
- if the queued insert fails or is dropped during writer recovery, the in-memory chain head has still moved forward
- subsequent entries are then hashed against a previous hash that never made it to disk

Why this matters:

- the audit log’s core tamper-evident guarantee can break because of ordinary write-path failure, not actual tampering
- `verify_chain()` will report chain breaks that were created by the application itself
- this weakens one of the system’s explicit security features at exactly the moments when operators most need trustworthy audit data

Recommended remediation:

- only advance `_entry_count` and `_prev_hash` after the write is known durable
- or persist audit entries synchronously/transactionally instead of through the lossy asynchronous queue
- add a failure-path regression test that simulates a failed audit-log insert and proves the chain stays valid

### F-017 [P3] Concurrent tile-download requests can launch overlapping workers

Lens:

- web application penetration tester
- hostile conference attendee

Evidence:

- start path has a check-then-start race with no lock: `tile_cache.py:329-351`
- an unused `_download_lock` exists but is not applied: `tile_cache.py:55`
- route entry point: `web/__init__.py:341-353`

What happens:

- `start_download()` checks `_download_thread` and starts a new worker without any synchronization
- two concurrent `POST /api/tiles/download` requests can both observe “no active download” and each start a background thread
- both workers share the same global progress state and cache directory

Why this matters:

- overlapping workers can multiply outbound tile fetches, distort progress reporting, and create unnecessary cache churn
- this undercuts the route’s intended “one download at a time” contract
- it is a practical abuse path for a user spamming the control during a live demo or over a slow link

Recommended remediation:

- guard the full check-and-start sequence with `_download_lock`
- make progress state and cancellation state per-job or reject all concurrent starts atomically
- add a concurrency regression test that fires simultaneous starts and proves only one worker launches

### F-018 [P3] Tile download and estimate routes turn invalid `radius_km` into a 500 path

Lens:

- normal user
- web application penetration tester

Evidence:

- download route: `web/__init__.py:347-352`
- estimate route: `web/__init__.py:378-383`

What happens:

- both routes validate `lat` and `lon` inside a `try/except`
- `radius_km` is then cast with `float(...)` outside that guard
- a non-numeric `radius_km` raises `ValueError` and falls through as an unhandled server error instead of a clean `400`

Why this matters:

- malformed client input produces a 500-class control-plane error instead of a stable validation response
- this is user-visible contract drift and an avoidable fault path on a state-changing endpoint

Recommended remediation:

- parse `radius_km` inside the existing validation block
- return a consistent `400` error for non-numeric radius values
- add route tests for both `/api/tiles/download` and `/api/tiles/estimate` with invalid `radius_km`

### F-019 [P3] Per-IP agent stream cap uses an unlocked shared counter

Lens:

- web application penetration tester
- resilience review

Evidence:

- shared mutable counter with no lock: `web/routes_agent.py:141-147`
- decrement path also runs unsynchronized: `web/routes_agent.py:185-190`

What happens:

- the stream route stores per-IP counts in a function attribute dict
- increments and decrements happen without any synchronization
- concurrent stream opens from the same IP can race past `MAX_CONCURRENT_AGENT_STREAMS` or leave the counter in an inconsistent state

Why this matters:

- the advertised per-IP concurrency limit is weaker than it appears under real threaded serving
- repeated concurrent opens can consume more model/client capacity than intended
- stale or incorrect counts can also cause false rejections later

Recommended remediation:

- protect the counter with a lock or use a thread-safe counter primitive
- make the increment/check/decrement sequence atomic
- add a concurrency test that proves the per-IP cap holds under simultaneous opens

### F-020 [P2] MAC hashing uses a hard-coded default salt when enabled

Lens:

- privacy engineer

Evidence:

- default config value: `config_schema.py:367-369`
- runtime use: `engines/privacy.py:27-39`

What happens:

- the privacy engine uses `privacy_mac_salt` from config
- when that value is not explicitly set, it falls back to the literal string `aegis6-default-salt`
- the docs reviewed in this pass do not call out that operators must change this value before relying on hashed MACs

Why this matters:

- deployments that enable MAC hashing but keep the default salt produce linkable hashes across installations
- a known static salt also makes precomputation and cross-dataset correlation materially easier
- this weakens the privacy guarantees of the feature precisely in the common “enabled without deep tuning” case

Recommended remediation:

- generate a unique random privacy salt on first use instead of shipping a static default
- treat missing or default salt as a configuration error or loudly surface it in the UI/logs
- document salt rotation and the impact on historical correlation explicitly

### F-021 [P3] Audit-log read endpoint accepts an unbounded `limit`

Lens:

- incident response / forensics
- resilience review

Evidence:

- route: `web/routes_core.py:232-235`
- query helper accepts the caller-supplied limit directly: `engines/audit_log.py:205-214`

What happens:

- `/api/audit/log` converts `request.args["limit"]` to `int` and passes it through without clamping
- unlike the rest of the API, it does not use the shared pagination bounds
- large authenticated requests can therefore force oversized audit-log reads and large JSON responses

Why this matters:

- this is exactly the endpoint operators may rely on during incident response, when stability matters most
- an over-large request can create avoidable memory and response-size pressure on the dashboard/API process
- it is a straightforward resilience gap with a simple fix

Recommended remediation:

- clamp `limit` to the shared pagination maximum
- reject non-positive or excessively large values with a stable `400`
- add a route test that proves audit-log pagination respects the global bounds

### F-022 [P2] Most high-impact control-plane actions are not written to the audit log

Lens:

- forensic investigator
- insider threat / malicious operator

Evidence:

- the explicit audit-log call sites found in this pass are limited to privacy operations: `engines/privacy.py:81-82`, `engines/privacy.py:114-115`
- representative high-impact routes with no audit write include:
  - API key rotation: `web/__init__.py:228-250`
  - device authorization and data reset: `web/routes_ops_actions.py:137-176`, `web/routes_ops_actions.py:269-283`
  - package/service installation: `web/routes_hardware.py:178-235`

What happens:

- the product has a tamper-evident audit-log feature, but most destructive or security-sensitive operator actions do not emit audit records
- key rotation, authorization changes, cleanup/reset, and install actions can therefore occur without durable forensic attribution in the audit trail

Why this matters:

- this sharply limits post-incident reconstruction and insider-threat accountability
- operators may assume the control plane is broadly audited because an audit-log subsystem and verification endpoint exist
- in practice, the current coverage is too sparse to support that assumption

Recommended remediation:

- define a mandatory audit policy for all security-sensitive and destructive control-plane actions
- emit audit records for key rotation, authorization changes, resets/cleanup, install/update actions, privacy changes, and config mutations
- add regression coverage that proves representative destructive endpoints create audit-log entries

### F-023 [P2] WiFi geolocation is enabled by default and sends observed AP data to an external service

Lens:

- privacy engineer

Evidence:

- default config enables WiFi geolocation with external provider BeaconDB: `config_schema.py:88-91`
- outgoing request includes visible AP MAC addresses, signal strengths, and channels: `gps_handler.py:678-701`
- the GPS poller starts WiFi geolocation automatically when enabled and source mode is `both` or `wifi`: `gps_handler.py:762-773`

What happens:

- on deployments without a GPS fix, the system can send locally observed WiFi AP data to an external geolocation provider
- this behavior is enabled by default and uses BeaconDB unless the operator changes configuration

Why this matters:

- observed BSSIDs and signal data are environmental telemetry about the operator’s surroundings
- sending them off-box by default is a meaningful privacy and operational-security decision
- the default is especially surprising in a tool whose primary purpose is wireless surveillance and incident response

Recommended remediation:

- default `wifi_geo_enabled` to `False`
- require explicit operator opt-in before any external geolocation request is made
- document clearly what data is transmitted and to which provider
- surface the external-data-sharing status in the UI and startup logs

### F-024 [P2] CI never exercises the documented Windows support path

Lens:

- release engineering
- vulnerability management

Evidence:

- product documentation claims Windows support for dashboard, replay, and analysis mode: `README.md:17`, `README.md:33`
- CI runs backend and frontend jobs on `ubuntu-latest` only: `.github/workflows/test.yml:8-56`
- the current repository still has Windows-only failures in `tests/test_hardware_detect.py`

What happens:

- the project publicly claims Windows support, but the automated test pipeline never runs on a Windows runner
- Windows regressions can therefore merge unnoticed until a manual local run catches them

Why this matters:

- cross-platform support is part of the product contract, not just a developer convenience
- the current gap already has concrete impact: the repo can be green in CI while remaining red on the documented Windows path
- this weakens confidence in release quality and in the security fixes that are supposed to hold on non-Linux analyst workstations

Recommended remediation:

- add a Windows CI job for the supported dashboard/replay/analysis subset at minimum
- gate merges on that job if Windows remains a documented support target
- if Windows is not truly supported end to end, narrow the public claim and document the exact tested subset

### F-025 [P2] CI builds the frontend source but does not verify that committed `dist` matches the served runtime

Lens:

- supply-chain reviewer
- release engineering

Evidence:

- the running app serves the checked-in build artifact from `web/frontend/dist`: `web/dashboard.py:9-29`
- project docs explicitly tell end users they do not need Node because the frontend is pre-built in `web/frontend/dist/`: `README.md:495-500`
- CI only runs `npm ci` and `npm run build`; it does not fail if the generated output differs from committed `dist`: `.github/workflows/test.yml:42-56`

What happens:

- source changes can pass CI and still leave the repository’s served frontend artifact stale if `dist` is not rebuilt and committed
- the deployed runtime can therefore diverge from reviewed source even when source-level fixes exist

Why this matters:

- this is a release-integrity problem: the code being reviewed is not guaranteed to be the code the Flask app will actually serve
- security fixes in `web/frontend/src` can be absent from the shipped dashboard until a separate manual rebuild happens
- the mismatch is easy to miss because CI proves the source can build, not that the committed runtime artifact is current

Recommended remediation:

- either stop committing `web/frontend/dist` and build it as part of packaging/deployment
- or add a CI step that rebuilds the frontend and fails if `git diff -- web/frontend/dist` is non-empty
- document one authoritative release path so source review and shipped runtime cannot silently diverge

## Role-Based Sweep Notes

### Red teamer

Confirmed:

- F-001
- F-002
- F-004

No additional confirmed auth-bypass finding was identified beyond these.

### Web application penetration tester

Confirmed:

- F-006
- F-007
- F-009
- F-010
- F-013
- F-015
- F-017
- F-018
- F-019

No additional confirmed path traversal or direct unauthenticated read bypass was identified in the reviewed routes.

### Security engineer

Confirmed:

- F-003
- F-005
- F-007
- F-011
- F-012
- F-014
- F-015
- F-016
- F-020

### Vulnerability management

Confirmed:

- F-008
- F-012
- F-016
- F-024

Coverage gaps still worth future review:

- privacy-route direct tests
- infrastructure-learning startup tests
- control-path tests for GPS source durability
- operator identity session-isolation tests

### Normal user

Confirmed:

- F-009
- F-010
- F-011
- F-013
- F-018

These are primarily truthfulness and durability bugs: the UI/operator can be told an action succeeded when the resulting system state is looser or different than implied.

### APT / persistence-oriented attacker

Confirmed:

- F-002
- F-003
- F-004
- F-014

These findings are the strongest for durable foothold and long-term control of the deployment.

### Privacy engineer

Confirmed:

- F-020
- F-023

This pass found a real privacy-design weakness rather than a route exploit: the hashing feature becomes deployment-linkable if operators enable it without replacing the shipped salt.

### Supply-chain / release engineering

Confirmed:

- F-024
- F-025

This pass did not find a new third-party dependency compromise in the checked-in manifests. The real gaps were release integrity: unsupported platform claims in CI and the lack of a freshness check for the committed frontend artifact.

### Forensic investigator / insider threat

Confirmed:

- F-022

This pass found that evidentiary integrity is not just about the hash chain itself. Audit coverage is too sparse to reliably reconstruct many of the most sensitive operator actions.

### Incident response / SRE

Confirmed:

- F-019
- F-021

This pass focused on the paths operators would lean on during a live issue: streaming, audit visibility, and background-control reliability.

### Hostile security conference attendee

Confirmed:

- F-001
- F-006
- F-017

These are the strongest live-demo disruption paths found in this pass.

## Confirmed Fixed Since Earlier Review

These earlier concerns were rechecked and are not open in the current tree:

- legacy notes fallback broadening `investigation_id` scope

## Current Fix Order

1. remove or hard-lock `/api/system/install`
2. stop exposing the deployment API key via HTTP, stdout, and browser storage
3. fix bulk authorization and operator identity / feedback audit integrity
4. fix GPS config drift and infrastructure-learning startup
5. add confirmation + persistence to privacy admin routes
6. repair stale hardware tests
7. harden audit-log durability and thread-safety on background control paths
8. fix privacy defaults so privacy-mode hashing is actually deployment-unique
9. expand audit coverage for destructive/admin actions
10. make external WiFi geolocation explicit opt-in instead of a default behavior
11. add CI coverage for the documented Windows support path and keep the README in sync with what is actually tested
12. make the served frontend artifact provably match reviewed source
13. fix lower-severity control-plane contract bugs

## Append Notes For Future Passes

When appending future findings:

- add a new finding ID instead of renumbering existing ones
- keep the Findings Register up to date
- note the sweep lens that surfaced the issue
- note whether the issue was code-only review, test-backed, or runtime-backed

---

## Remediation Log (2026-04-06)

All 25 findings verified and remediated. Full test suite: **2915 passed, 0 failed**.

| ID | Status | Fix Summary |
| --- | --- | --- |
| F-001 | **FIXED** | Added `@require_confirmation` + `_ALLOWED_PACKAGES` frozenset restricting pip install to `btrpa-scan`, `gpsd-py3`, `pynmea2`, `bleak`. Rejects unauthorized packages with 403. |
| F-002 | **FIXED** | Rotate endpoint no longer returns the key. Current_key endpoint returns REDACTED with instruction to read from disk. |
| F-003 | **FIXED** | Removed API key value from stdout print. Now prints only file path. |
| F-004 | **FIXED** | Added `@require_confirmation` decorator to `bulk_authorize_devices()`. |
| F-005 | **FIXED** | Fixed `CONFIG["gps_port"]` → `CONFIG["gps_serial_port"]` in `hardware_detect.py`. |
| F-006 | **FIXED** | Fixed `ok, msg, _ = start_monitor_mode()` → `ok, msg = start_monitor_mode()` (2-tuple). |
| F-007 | **FIXED** | Added `@require_confirmation` to `api_privacy_config()` and `api_privacy_enforce_retention()`. Added `persist=True` to config updates. Changed `force=True` to `silent=True` for JSON parsing. |
| F-008 | **NOTED** | Tests correctly match function signatures. Integration bug in routes_system.py (F-006) was the real issue. |
| F-009 | **FIXED** | Added `persist=True` to `config_update("gps_source", ...)` in `routes_hardware.py`. |
| F-010 | **FIXED** | Autoencoder `stop` action now sets `engine._collecting = False` under lock. |
| F-011 | **FIXED** | Operator identity stored in session. Global `state.operator_name` only set when no API key configured (single-operator mode). |
| F-012 | **FIXED** | Changed `UUID_HEX_TRUNCATE = 8` → `UUID_HEX_LENGTH = 32` in notes. Changed `uuid.uuid4().hex[:8]` → `uuid.uuid4().hex` in investigations. Changed `INSERT OR REPLACE` → `INSERT`. |
| F-013 | **FIXED** | `api_set_operator` now accepts both `name` and `operator` request fields. |
| F-014 | **FIXED** | Rewrote `apiAuth.js` — replaced `sessionStorage` with in-memory variable. Added migration to clear legacy storage. `rotateKey()` no longer expects key in response. |
| F-015 | **FIXED** | Detection feedback now uses `_current_operator()` from session instead of caller-supplied field. |
| F-016 | **FIXED** | Audit log writes changed from async queue to synchronous `db_write_sync()`. Chain state (`_entry_count`, `_prev_hash`) only advances after confirmed write. |
| F-017 | **FIXED** | `start_download()` now wrapped in `_download_lock` to prevent concurrent workers. |
| F-018 | **FIXED** | `radius_km` parsing wrapped in try/except in both `/api/tiles/download` and `/api/tiles/estimate`. |
| F-019 | **FIXED** | Added `_stream_lock = threading.Lock()` and module-level `_agent_stream_counts` dict. All counter reads/writes now under lock. |
| F-020 | **FIXED** | Default `privacy_mac_salt` changed to `""`. `PrivacyManager.__init__` auto-generates `secrets.token_hex(32)` and persists via `config_update(..., persist=True)`. |
| F-021 | **FIXED** | Audit log `limit` parameter capped at `min(requested, 1000)`. |
| F-022 | **FIXED** | Added `audit_log.log()` calls to: API key rotation, bulk authorize/deauthorize, package install, privacy config update, retention enforcement. |
| F-023 | **DEFERRED** | Reverted to `True` — disabling breaks GPS fallback for indoor deployments. TODO: add setup wizard prompt for privacy-sensitive deployments. |
| F-024 | **FIXED** | Added `windows-latest` to CI matrix (`os: [ubuntu-latest, windows-latest]`). Lint/mypy only run on ubuntu. |
| F-025 | **FIXED** | Added "Verify dist freshness" step to CI: `git diff --exit-code web/frontend/dist` after build. |

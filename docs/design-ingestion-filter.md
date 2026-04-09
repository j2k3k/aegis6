# Design: Gated Collection & Ingestion Filters

**Status:** Proposal  
**Problem:** At KernelCon, Aegis-6 is maxing out because it ingests every frame from every device class. There's no way to say "I only care about rogue APs" or "ignore all client probes" before collection starts. Additionally, collection starts immediately on restart if `setup_complete=True`, bypassing any opportunity to reconfigure. The DB is getting hammered because every processed packet writes signal records.

---

## Goals

1. **Wizard-gated collection** — Never auto-start ingestion until the wizard has been run. On every restart, require the operator to re-arm collection before sniffers start. No exceptions, no environment override.
2. **Per-category ingestion filters** — Let the operator choose what device/frame classes to ingest, configured during the wizard and changeable at runtime.
3. **Drop early** — Filtered packets are discarded in `packet_handler()` before any handler, signal emission, or DB write. Filtered packets never touch the database.
4. **Dashboard visibility controls** — Filtered device classes are fully HIDDEN from the dashboard (not dimmed). A MAC/OUI search can selectively reveal hidden items and their associations.

---

## Current Architecture (Relevant)

```
scapy.sniff(prn=packet_handler)
        │
        ▼
  packet_handler() ─── handlers/pipeline.py
        │
        ├── PCAP writer (writes to .pcap FILE, not DB)
        ├── spectrum_analyzer.feed()
        ├── coverage_analyzer.record()
        │
        ├── Dot11Beacon  → handle_beacon()  → emit_signal() → signal_queue → DB
        ├── Dot11ProbeReq → handle_probe_request() → emit_signal() → DB
        ├── Dot11ProbeResp → handle_probe_response() → emit_signal() → DB
        ├── Dot11Deauth  → handle_deauth() → emit_signal() → DB
        ├── Mgmt subtypes → handle_association/auth/action/trigger() → DB
        └── Data frames  → handle_data_frame() → DB
```

**DB write path:** `emit_signal()` → `state.signal_queue.put()` → `database/writer.py` batch insert. Only packets that reach a handler and call `emit_signal()` write to the DB. The PCAP writer writes to a `.pcap` file on disk — completely separate from the database.

**Existing gates:** `setup_complete` flag defers thread launch. `IGNORE_AUTHORIZED` skips known APs in beacon handler. Hunt mode filters by target MAC. No frame-type or device-class filtering exists.

**Device classes** (from `device_classifier.py`): `ap`, `client`, `mobile`, `iot`, `infrastructure`, `attack-tool`, `unknown`.

---

## Design

### A. Ingestion Filter Configuration

New config key `ingestion_filters` in `config_schema.py` DEFAULTS:

```python
"ingestion_filters": {
    "frame_types": {
        "beacons":      True,   # AP beacons + probe responses
        "probes":       True,   # Probe requests (client discovery)
        "deauth":       True,   # Deauth/disassoc frames
        "management":   True,   # Assoc, auth, action frames
        "data":         True,   # Data/QoS data frames
        "control":      True,   # Trigger frames, etc.
    },
    "device_classes": {
        "ap":             True,
        "client":         True,
        "mobile":         True,
        "iot":            True,
        "infrastructure": True,
        "attack-tool":    True,
        "unknown":        True,
    },
    "ble_enabled":    True,   # Master BLE toggle (separate from ble_enabled HW flag)
},
```

**Why two dimensions?** Frame-type filters are cheap — you check `pkt.haslayer()` which is already being done. Device-class filters require MAC lookup + classification first, so they're slightly more expensive but still much cheaper than running the full handler chain + DB write. Together they cover two use cases:

- "I don't care about data frames at all" → frame-type filter (zero-cost drop)
- "I only care about APs and attack tools" → device-class filter (classify → drop before handler)

### B. Filter Enforcement in pipeline.py

Insert a filter gate at the top of `packet_handler()`, after PCAP/spectrum feeds but before any handler dispatch:

```python
# ── Ingestion filter gate ──────────────────────────────────
_filters = CONFIG.get("ingestion_filters", {})
_frame_filters = _filters.get("frame_types", {})
_device_filters = _filters.get("device_classes", {})

def _frame_type_allowed(pkt) -> bool:
    """Check frame-type filter. Returns False to drop."""
    if not pkt.haslayer(Dot11):
        return True  # Non-802.11 packets pass through (rare)
    if pkt.haslayer(Dot11Beacon) or (pkt.type == 0 and pkt.subtype in (5, 8)):
        return _frame_filters.get("beacons", True)
    if pkt.haslayer(Dot11ProbeReq):
        return _frame_filters.get("probes", True)
    if pkt.haslayer(Dot11Deauth) or pkt.haslayer(Dot11Disas):
        return _frame_filters.get("deauth", True)
    if pkt.type == 0:  # Other management
        return _frame_filters.get("management", True)
    if pkt.type == 1:  # Control
        return _frame_filters.get("control", True)
    if pkt.type == 2:  # Data
        return _frame_filters.get("data", True)
    return True


def _device_class_allowed(pkt) -> bool:
    """Classify source MAC, check device-class filter. Returns False to drop."""
    if all(_device_filters.values()):
        return True  # Fast path: nothing excluded
    if not pkt.haslayer(Dot11):
        return True
    d = pkt[Dot11]
    src_mac = d.addr2  # Transmitter address
    if not src_mac:
        return True
    # Lightweight classification (OUI + cache only, no full handler)
    dev_class = _quick_classify(src_mac)
    return _device_filters.get(dev_class, True)
```

**`_quick_classify(mac)`** — A lightweight version that checks:
1. In-memory device cache (already classified devices — `state.devices` dict)
2. OUI prefix override table (static, fast)
3. Vendor name substring rules
4. Randomized MAC check → "mobile"
5. Default → "unknown"

This avoids running the full classification pipeline on every packet. It's a best-effort filter — a device might slip through as "unknown" on its first packet, then get correctly classified and filtered on subsequent ones. That's acceptable; the goal is throughput reduction, not perfection.

**Insertion point in `packet_handler()`:**

```python
def packet_handler(pkt):
    _PACKET_DIAGNOSTICS["total"] += 1
    try:
        # PCAP writer — ALWAYS runs (writes to .pcap file, NOT the DB)
        if state.pcap_active:
            ...

        # Spectrum + coverage feeds — ALWAYS run (cheap, needed for channel decisions)
        ...

        # ── INGESTION FILTER GATE ──
        # Everything below this line touches handlers → emit_signal() → DB.
        # Dropping here means zero DB writes for filtered packets.
        if not _frame_type_allowed(pkt):
            _PACKET_DIAGNOSTICS["filtered"] += 1
            return
        if not _device_class_allowed(pkt):
            _PACKET_DIAGNOSTICS["filtered"] += 1
            return

        # ── Existing handler dispatch ──
        if pkt.haslayer(Dot11Beacon):
            ...
```

**Key decision: PCAP writer runs before the filter gate.** The PCAP writer writes to a `.pcap` file on disk, not the database. Filtered packets never reach `emit_signal()` and therefore never write to the DB. This is what solves the DB overload: if you filter out 80% of device classes, that's 80% fewer DB writes. You still get the full capture in the PCAP file for replay later with different filters.

### C. Wizard Integration — New "Collection Focus" Phase

Add a new wizard phase between **EnvironmentPhase** (2) and **ChannelsPhase** (3):

**CollectionFocusPhase** (new index 2.5 → renumber to 3)

```
┌─────────────────────────────────────────────┐
│  What are you looking for?                  │
│                                             │
│  Presets:                                   │
│  [Full Spectrum] [Rogue AP Hunt]            │
│  [Rogue Mesh Detection] [Attack Detection]  │
│  [Client Tracking] [Custom]                 │
│                                             │
│  ── Selected: Rogue Mesh Detection ───────  │
│                                             │
│  Frame Types:              Device Classes:  │
│  ☑ Beacons (APs)           ☑ Access Points  │
│  ☐ Probe Requests          ☐ Clients        │
│  ☑ Deauth/Disassoc         ☐ Mobile         │
│  ☑ Management              ☑ IoT            │
│  ☐ Data Frames             ☑ Infrastructure  │
│  ☐ Control Frames          ☑ Attack Tools   │
│                            ☐ Unknown        │
│  ☑ BLE Scanning                             │
│                                             │
│            [Continue →]                     │
└─────────────────────────────────────────────┘
```

**Presets** map to specific filter combos:

| Preset | Frame Types | Device Classes | Use Case |
|--------|-------------|----------------|----------|
| **Full Spectrum** | All on | All on | Lab / low-density |
| **Rogue AP Hunt** | beacons, deauth | ap, infrastructure, attack-tool | Evil twin detection at cons |
| **Rogue Mesh Detection** | beacons, deauth, management | ap, iot, infrastructure, attack-tool | ESP-Mesh-Lite covert mesh hunting — needs beacons for Vendor IE (OUI 18:FE:34), management for mesh coordination frames, IoT for Espressif devices. BLE on for mesh-over-BLE variants. |
| **Attack Detection** | beacons, deauth, management | ap, attack-tool, unknown | Focused threat detection |
| **Client Tracking** | probes, data | client, mobile, unknown | Device tracking / privacy audit |

Selecting a preset populates the checkboxes. The operator can then customize further. Any manual change switches the label to "Custom".

**Backend API:**

```
POST /api/setup/ingestion-filters
Body: { "frame_types": {...}, "device_classes": {...}, "ble_enabled": bool }

GET /api/setup/ingestion-filters
Returns: current filter config

POST /api/setup/ingestion-preset
Body: { "preset": "rogue_mesh_detection" }
Returns: the filter config that preset applies
```

Filters are persisted in `aegis6.yaml` under the `ingestion_filters` key and survive restarts.

### D. Wizard-Gated Restart Behavior

**Current behavior:** If `setup_complete=True` in config, `main.py` auto-starts all sniffer threads on boot.

**New behavior:** Add a second flag: `collection_armed`. The wizard sets both `setup_complete=True` and `collection_armed=True`. On every restart, `collection_armed` is reset to `False` in config before thread launch is evaluated.

```python
# main.py startup — ALWAYS reset armed flag on boot
config_update("collection_armed", False)

_setup_done = CONFIG.get("setup_complete", False)

if _setup_done:
    # Setup was done before, but operator must re-arm before collection starts.
    # Web UI shows "Resume Collection" screen with current filter summary
    # and a single "Arm & Start" button.
    # Sniffers do NOT start until operator clicks it.
    pass
else:
    # Fresh install — show full wizard
    pass
```

**No environment exceptions.** Every restart requires the operator to explicitly arm collection. This is a 2-second gate — the Resume screen shows current filters, lets you tweak them, and has one button. At a con this prevents the Pi from inhaling frames on a network you didn't intend. At home it's a minor inconvenience that prevents accidental full-blast collection.

**Resume Collection screen** (lightweight, not the full wizard):
```
┌─────────────────────────────────────────────┐
│  Resume Collection                          │
│                                             │
│  Current filters:                           │
│  Preset: Rogue Mesh Detection               │
│  Frames: beacons, deauth, management        │
│  Classes: ap, iot, infrastructure,           │
│           attack-tool                        │
│  BLE: On                                    │
│                                             │
│  [Edit Filters]    [Arm & Start Collection] │
│                                             │
│  [Re-run Full Wizard]                       │
└─────────────────────────────────────────────┘
```

The "Arm & Start" button calls:
```
POST /api/setup/arm-collection
```
Which sets `collection_armed=True` and calls `start_deferred_services()`.

"Edit Filters" opens the CollectionFocusPhase inline.
"Re-run Full Wizard" resets `setup_complete=False` and shows the full wizard.

### E. Runtime Filter Changes

Filters are changeable without restarting Aegis-6. The config is hot-reloadable via `config_update()`. The pipeline reads from the config dict on every packet, so changes take effect immediately.

**Runtime API:**

```
PATCH /api/ingestion-filters
Body: { "frame_types": { "data": false } }
Returns: updated filter config
```

**Frontend:** Add a "Collection Focus" card to the Settings page. Shows current filter state with toggles. Changes are applied immediately via the PATCH endpoint.

**Dashboard indicator:** When filters are active (anything disabled), show a persistent banner on the header: "Filtered: probes, data, mobile, unknown OFF" so the operator always knows they're not seeing everything.

### F. Dashboard Visibility: HIDE + MAC/OUI Search

Filtered device classes support two visibility modes, toggled per-class in the dashboard toolbar:

- **HIDE** (default) — Completely removed from the dashboard. Gone. Zero visual noise.
- **DIM** — Grayed out / reduced opacity. Still visible for situational awareness but clearly deprioritized.

The operator can toggle individual classes between HIDE/DIM/SHOW via a visibility dropdown in the dashboard toolbar. This is a **display-only** setting — it doesn't affect ingestion. A class that's hidden on the dashboard still gets ingested and written to the DB if it passes the pipeline filter. Conversely, a class that's filtered at the pipeline level won't appear regardless of display setting (no data to show).

**Hidden device search:** A search bar on the dashboard allows the operator to search by MAC address or OUI prefix. When a search is active:

1. **The search overrides visibility filters for matching devices.** If you search for `18:FE:34` (Espressif OUI), all Espressif devices become visible regardless of their device class filter state.

2. **Association reveal:** When a searched device is revealed, any device it has been observed communicating with (association, data exchange, mesh coordination) is also revealed. This handles the use case: "show me this MAC and everything it's talking to."

3. **Search modes:**
   - `mac:AA:BB:CC:DD:EE:FF` — Exact MAC match + its associations
   - `oui:18:FE:34` or `vendor:espressif` — All devices matching that OUI/vendor + their associations
   - `ssid:MeshNetwork` — All devices advertising/probing that SSID

**Implementation:**

The search doesn't change ingestion filters — those stay at the pipeline level. Instead, it's a **display filter** on the frontend that queries the DB for matching devices even if their class is hidden.

```
GET /api/devices/search?q=18:FE:34&reveal_associations=true
Returns: [
    { mac: "18:FE:34:AA:BB:CC", class: "iot", visible: false, ... },
    { mac: "18:FE:34:DD:EE:FF", class: "iot", visible: false, ... },
    // Associated devices:
    { mac: "04:18:D6:11:22:33", class: "ap", visible: true, association: "beacon_response", ... }
]
```

The frontend renders search results in a separate panel or overlays them on the existing device list with a distinct visual treatment (e.g., highlighted border) so they're distinguishable from normally-visible devices.

**Important distinction:**
- **Ingestion filters** (pipeline level): Control what gets processed and written to DB. These save resources.
- **Display filters** (frontend level): Control what's shown on the dashboard. Hidden devices that ARE in the DB (because they passed ingestion filters) can be revealed via search. Hidden devices that were dropped by ingestion filters won't be in the DB at all — the search will return nothing for them, and the UI should indicate "No data — this device class is filtered at ingestion level."

For the mesh hunting use case: You'd set the "Rogue Mesh Detection" preset (which ingests ap, iot, infrastructure, attack-tool) and then use the search to zero in on `oui:18:FE:34` to see just the Espressif mesh devices and what they're coordinating with.

---

## Data Flow (With Filters)

```
scapy.sniff(prn=packet_handler)
        │
        ▼
  packet_handler()
        │
        ├── PCAP writer (writes to .pcap FILE — unfiltered, full capture)
        ├── spectrum_analyzer (unfiltered — need channel data)
        ├── coverage_analyzer (unfiltered — need channel data)
        │
        ├── ▶ FRAME TYPE FILTER ◀ ── drop → no handler, no emit_signal, no DB write
        ├── ▶ DEVICE CLASS FILTER ◀ ── drop → no handler, no emit_signal, no DB write
        │
        ├── Dot11Beacon  → handle_beacon()  → emit_signal() → signal_queue → DB
        ├── Dot11ProbeReq → handle_probe_request() → emit_signal() → DB
        └── ...

Dashboard visibility (display-only, independent of ingestion):
        │
        ├── SHOW classes → rendered normally
        ├── DIM classes → rendered at reduced opacity
        ├── HIDE classes → removed from view entirely
        └── MAC/OUI search → overrides all visibility modes, reveals device + associations
```

---

## Files to Change

| File | Change |
|------|--------|
| `config_schema.py` | Add `ingestion_filters`, `collection_armed` defaults |
| `handlers/pipeline.py` | Add `_frame_type_allowed()`, `_device_class_allowed()`, `_quick_classify()`, filter gate in `packet_handler()`, new `"filtered"` diagnostic counter |
| `device_classifier.py` | Extract `quick_classify(mac)` (OUI + cache, no behavioral) as public function |
| `main.py` | Reset `collection_armed=False` on every boot. Show Resume screen if `setup_complete` but not armed. |
| `web/routes_hardware.py` | Add `/api/setup/ingestion-filters`, `/api/setup/ingestion-preset`, `/api/setup/arm-collection`, `PATCH /api/ingestion-filters`, `GET /api/devices/search` |
| `web/frontend/.../SetupWizard/CollectionFocusPhase.jsx` | New wizard phase — presets + checkbox grid |
| `web/frontend/.../SetupWizard/SetupWizard.jsx` | Wire in CollectionFocusPhase, renumber phases |
| `web/frontend/.../SetupWizard/ResumePhase.jsx` | New lightweight re-arm screen (shown on restart) |
| `web/frontend/.../SetupWizard/DonePhase.jsx` | Show filter summary before "Start" |
| `web/frontend/.../Dashboard/` | Per-class visibility toggle (HIDE/DIM/SHOW), MAC/OUI search bar, search reveal panel, "Filtered" banner indicator |
| `web/frontend/.../Settings/` | Runtime filter toggle card |
| `main.py` (args) | Add `--erase` flag, confirmation prompt, factory reset logic |

---

### G. CLI: `--erase` Flag

Existing `--fresh` wipes collected data (DB tables, trained models) but keeps config (`aegis6.yaml`) and authorized devices. Add `--erase` for a full factory reset — equivalent to a fresh `git clone`.

```python
# main.py _parse_args()
parser.add_argument(
    "--erase", action="store_true",
    help="Full factory reset: wipe ALL data, config, authorized devices, "
         "API keys, and trained models. Returns Aegis-6 to fresh-clone state.",
)
```

**What `--erase` deletes:**

| Item | Path | `--fresh` | `--erase` |
|------|------|-----------|-----------|
| DB tables (signals, alerts, etc.) | `{db_path}` | Wiped | Wiped |
| Trained models (autoencoder weights, baselines) | DB engine_state table | Wiped | Wiped |
| `aegis6.yaml` (all config) | `./aegis6.yaml` | Kept | **Deleted** |
| Authorized devices | config + DB | Kept | **Deleted** |
| API key | `~/.aegis6/api_key` | Kept | **Deleted** |
| `setup_complete` flag | config | Kept | **Deleted** (with yaml) |
| `collection_armed` flag | config | Kept | **Deleted** (with yaml) |
| Ingestion filters | config | Kept | **Deleted** (with yaml) |
| PCAP capture files | `./pcaps/` | Kept | **Deleted** |
| Mission logs/exports | `./missions/` | Kept | **Deleted** |
| OUI database | `./oui.db` or cached | Kept | **Deleted** |

**Implementation:**

```python
if args.erase:
    logger.warning("--erase: FULL FACTORY RESET — wiping everything")
    # 1. Delete DB file entirely (not just tables)
    db_path = CONFIG.get("db_path", "aegis6.duckdb")
    if os.path.exists(db_path):
        os.remove(db_path)
    # 2. Delete config
    yaml_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "aegis6.yaml")
    if os.path.exists(yaml_path):
        os.remove(yaml_path)
    # 3. Delete API key
    key_dir = os.path.join(os.path.expanduser("~"), ".aegis6")
    if os.path.isdir(key_dir):
        shutil.rmtree(key_dir)
    # 4. Delete PCAPs, missions, OUI cache
    for d in ("pcaps", "missions"):
        if os.path.isdir(d):
            shutil.rmtree(d)
    for f in glob.glob("oui.*"):
        os.remove(f)
    # 5. Reload defaults (config.py will recreate aegis6.yaml from DEFAULTS)
    logger.info("--erase complete. Aegis-6 will start as fresh clone.")
```

**Safety:** `--erase` prints a confirmation prompt before proceeding unless `--yes` is also passed:

```
⚠  --erase will permanently delete ALL data, config, and credentials.
   This cannot be undone. Continue? [y/N]
```

`--fresh` and `--erase` are mutually exclusive (`--erase` subsumes `--fresh`).

---

## Sprint Plan

### Sprint 1: Pipeline Filter Gate + `--erase` (Backend Only)
**Goal:** Immediate DB relief. No frontend changes — filters controlled via config/API only.

**Files:**
- `config_schema.py` — Add `ingestion_filters` and `collection_armed` to DEFAULTS
- `device_classifier.py` — Extract `quick_classify(mac)` as public function
- `handlers/pipeline.py` — Add `_frame_type_allowed()`, `_device_class_allowed()`, filter gate in `packet_handler()`, `"filtered"` diagnostic counter
- `main.py` — Add `--erase` flag with confirmation prompt, factory reset logic, make `--fresh` and `--erase` mutually exclusive
- `web/routes_hardware.py` — Add `GET/POST /api/setup/ingestion-filters`, `POST /api/setup/ingestion-preset`, `PATCH /api/ingestion-filters`

**Tests:**
- Unit: `_frame_type_allowed()` with each frame type on/off
- Unit: `_device_class_allowed()` with each class on/off, fast-path when all enabled
- Unit: `quick_classify()` returns correct class for OUI overrides, vendor rules, randomized MACs
- Unit: `--erase` deletes all expected files, `--fresh` leaves config intact
- Integration: packets dropped by filter never appear in DB
- Integration: PCAP writer still captures filtered packets
- Integration: preset API returns correct filter combos

**Deliverable:** You can SSH in, edit `aegis6.yaml` ingestion_filters by hand or hit the API, restart, and see immediate DB write reduction. `--erase` works from CLI.

---

### Sprint 2: Wizard-Gated Restart + Collection Focus Phase (Backend + Frontend)
**Goal:** No more auto-start on boot. Wizard gets the new filter phase.

**Files:**
- `main.py` — Reset `collection_armed=False` on every boot, gate `start_deferred_services()` behind armed check
- `web/routes_hardware.py` — Add `POST /api/setup/arm-collection`
- `web/frontend/.../SetupWizard/CollectionFocusPhase.jsx` — New phase: preset buttons, frame-type checkboxes, device-class checkboxes, BLE toggle
- `web/frontend/.../SetupWizard/SetupWizard.jsx` — Wire in CollectionFocusPhase between Environment and Channels, renumber phase indices
- `web/frontend/.../SetupWizard/ResumePhase.jsx` — Lightweight re-arm screen: shows current filter summary, "Arm & Start", "Edit Filters", "Re-run Full Wizard"
- `web/frontend/.../SetupWizard/DonePhase.jsx` — Show filter summary before final "Start"

**Tests:**
- Unit: `collection_armed` resets to False on boot
- Unit: `arm-collection` endpoint sets flag and starts services
- E2E: Fresh boot with `setup_complete=True` shows Resume screen, not dashboard
- E2E: Full wizard flow with new CollectionFocusPhase saves filters to config
- E2E: Resume → Edit Filters → change preset → Arm & Start → sniffers run with new filters
- E2E: Resume → Re-run Full Wizard → resets `setup_complete`

**Deliverable:** On every boot, operator sees either full wizard (fresh) or Resume screen (returning). Filters are configured before any packet is processed.

---

### Sprint 3: Dashboard Visibility Controls (Frontend)
**Goal:** HIDE/DIM/SHOW per device class + "Filtered" banner.

**Files:**
- `web/frontend/.../Dashboard/` — Per-class visibility dropdown in toolbar (HIDE/DIM/SHOW), persistent "Filtered" banner when any ingestion filter is active
- `web/frontend/.../Settings/` — Runtime filter toggle card (mirrors CollectionFocusPhase controls for live editing)

**Tests:**
- E2E: HIDE removes devices of that class from all dashboard views
- E2E: DIM renders devices at reduced opacity
- E2E: SHOW renders normally
- E2E: Changing visibility doesn't affect ingestion (DB still writes)
- E2E: "Filtered" banner appears when any ingestion filter is off, disappears when all on
- E2E: Settings filter card changes take effect on next packet (no restart)

**Deliverable:** Dashboard is clean — operator only sees what they care about. Banner always reminds them when filters are active.

---

### Sprint 4: MAC/OUI Search + Association Reveal (Backend + Frontend)
**Goal:** "Show me this MAC and everything it's talking to."

**Files:**
- `web/routes_hardware.py` — Add `GET /api/devices/search?q=...&reveal_associations=true`
- `web/frontend/.../Dashboard/` — Search bar with `mac:`, `oui:`/`vendor:`, `ssid:` modes. Search results panel with highlighted border. "No data — filtered at ingestion level" indicator when class is pipeline-filtered.

**Backend logic:**
- Query DB for devices matching search term
- If `reveal_associations=true`, join on association/communication tables to find related MACs
- Return results with `visible` flag and `association` type

**Tests:**
- Unit: Search by exact MAC returns device + associations
- Unit: Search by OUI prefix returns all matching devices
- Unit: Search by vendor substring returns matching devices
- Unit: Search by SSID returns advertising/probing devices
- Unit: Association reveal includes devices observed communicating with matched devices
- E2E: Searching for a hidden device class reveals it in the search panel
- E2E: Searching for a pipeline-filtered class shows "filtered at ingestion level"
- E2E: Search results visually distinct from normal device list

**Deliverable:** Full investigative workflow — filter down to mesh detection preset, then search `oui:18:FE:34` to see Espressif devices and their communication partners.

---

### Sprint Summary

| Sprint | Focus | Backend | Frontend | Deps |
|--------|-------|---------|----------|------|
| 1 | Pipeline filter gate + `--erase` | Heavy | None | None |
| 2 | Wizard gate + Collection Focus phase | Medium | Heavy | Sprint 1 |
| 3 | Dashboard HIDE/DIM/SHOW + banner | Light | Heavy | Sprint 1 |
| 4 | MAC/OUI search + association reveal | Medium | Medium | Sprint 3 |

Sprints 2 and 3 can run in parallel after Sprint 1 ships.

---

## What I'd Revisit as It Grows

- **Per-SSID / per-MAC allowlist filters at ingestion level** — "Only ingest frames from these specific MACs." More aggressive than class-level, useful for targeted investigations.
- **Filter profiles** — Save/load named filter configs for different venues (KernelCon, DEF CON, office).
- **Adaptive filter suggestions** — If the system detects DB write queue backing up, suggest disabling low-priority categories.
- **Metrics per filter** — Track packets dropped per filter category so the operator knows the impact (e.g., "probes filter dropped 45,000 pkts/min").
- **Association graph depth** — Currently search reveals direct associations. Could expand to N-hop graph ("show me everything within 2 hops of this MAC").

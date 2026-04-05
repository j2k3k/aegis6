"""
Aegis-6 Operations Routes — notes, auth, reports, actions, baselines,
missions, btrpa, IRK, airsnitch, device detail, discovery, mesh, device names.

Agent routes are in routes_agent.py.
"""
import os
import time
import uuid
import logging
import statistics
from datetime import datetime
from flask import jsonify, request, send_file

from config import CONFIG
from state import state
from database import db_read
from oui import get_vendor, resolve_vendor
from engines.risk_scoring import score_all_devices
from web.validators import _valid_mac, _valid_baseline_name, _clamp_int, require_live_mode
from web.middleware import require_engine, require_bridge, get_json_body, require_confirmation
from web.responses import json_ok, json_error, json_page, json_status
from web.route_constants import DEVICE_ALERTS_QUERY_LIMIT, MAX_TAG_LENGTH

logger = logging.getLogger(__name__)


def _current_operator():
    """Get operator name from session (preferred) or global fallback."""
    from flask import session as _session
    return _session.get('operator_name', '') or getattr(state, 'operator_name', '')

# ── Magic Number Constants ────────────────────────────────────────
# Time windows (seconds)
RECENT_ACTIVITY_WINDOW_10S = 10
RECENT_ACTIVITY_WINDOW_60S = 60
BROADCAST_RATE_WINDOW_60S = 60

# Signal and beacon limits
SIGNAL_HISTORY_DISPLAY_LIMIT = 50
BEACON_HISTORY_DISPLAY_LIMIT = 100
BEACON_INTERVAL_SAMPLES_LIMIT = 30

# Thresholds
SOFTWARE_AP_JITTER_THRESHOLD = 2.0
CLOCK_SKEW_MATCH_THRESHOLD = 0.8
RSSI_CORRELATION_THRESHOLD = 0.85
RSSI_SIGNAL_DIFFERENCE_MAX = 15
SIBLING_MAC_MAX_DISTANCE = 16

# Data size limits
MAX_PAGINATION_LIMIT = 1000
MAX_PAGINATION_OFFSET = 100000
MAX_PROBES_PER_DEVICE = 20
MAX_SSIDS_PER_DEVICE = 20
MAX_NOTE_LENGTH = 2000
MAX_BASELINE_NAME_LENGTH = 64
MAX_DEVICE_NAME_LENGTH = 128
MAX_FIRST_BEACON_SIGNAL = -100

# Minimum sample thresholds
MIN_RSSI_SAMPLES_FOR_CORRELATION = 10
MIN_BEACON_SAMPLES_FOR_JITTER = 3
MIN_INTERVALS_FOR_STDEV = 2
UUID_HEX_TRUNCATE = 8
MAC_OUI_LENGTH = 8
MAC_OUI6_LENGTH = 6

# Bandit detection OUI prefixes
PWNAGOTCHI_OUI_PREFIXES = ('DEADBE', 'DAD00D')
WIFI_PINEAPPLE_OUI_PREFIXES = ('00C0CA', '1CBFCE')
FLIPPER_ZERO_OUI_PREFIXES = (
    'ACDD6F', 'DC5475', '240AC4', '3CE90E', 'BCDDC2',
    '7CDFA1', 'A4CF12', 'ECFABC', 'C8F09E', 'CC50E3'
)


# ── Mission Notes (CRUD) ──────────────────────────────────────

def api_notes_list():
    limit = _clamp_int(request.args.get('limit', 50), 1, 500, 50)
    mission = request.args.get('mission', '')
    investigation_id = request.args.get('investigation_id', '')

    # Column set depends on migration state — try full, fallback to core
    full_cols = "id, timestamp, operator, title, note, mission, deleted, tag, investigation_id"
    core_cols = "id, timestamp, operator, note, deleted, mission"

    def _build_rows(rows, full=True):
        if full:
            return [{
                "id": r[0], "timestamp": str(r[1]), "operator": r[2],
                "title": r[3], "note": r[4], "mission": r[5], "is_deleted": r[6],
                "tag": r[7], "investigation_id": r[8] if len(r) > 8 else "",
            } for r in rows]
        return [{
            "id": r[0], "timestamp": str(r[1]), "operator": r[2],
            "title": "", "note": r[3], "mission": r[5], "is_deleted": r[4],
            "tag": "", "investigation_id": "",
        } for r in rows]

    # Build WHERE clause and params based on filters
    def _query(cols, filters):
        where = "WHERE deleted = FALSE"
        params = []
        if filters.get("investigation_id"):
            where += " AND investigation_id = ?"
            params.append(filters["investigation_id"])
        elif filters.get("mission"):
            where += " AND mission = ?"
            params.append(filters["mission"])
        params.append(filters["limit"])
        return f"SELECT {cols} FROM mission_notes {where} ORDER BY timestamp DESC LIMIT ?", params

    filters = {"investigation_id": investigation_id, "mission": mission, "limit": limit}
    try:
        sql, params = _query(full_cols, filters)
        rows = db_read(sql, params)
        return json_ok(_build_rows(rows, full=True))
    except Exception as e:
        # Fallback for pre-migration DB (schema may lack newer columns).
        logger.warning("Notes query failed (falling back to core columns): %s", e)
        # If caller filtered by investigation_id, old schema can't honour that —
        # return empty rather than silently broadening scope.
        if investigation_id:
            logger.warning("investigation_id filter unavailable on legacy schema; returning empty")
            return json_error("investigation_id filter not available on legacy schema", 400)
        fallback_filters = {"investigation_id": "", "mission": mission, "limit": limit}
        try:
            sql, params = _query(core_cols, fallback_filters)
            rows = db_read(sql, params)
            return json_ok(_build_rows(rows, full=False))
        except Exception as e2:
            logger.error(f"Notes query failed even with fallback: {e2}", exc_info=True)
            return json_error("Failed to retrieve notes", 500)


def api_notes_create():
    data = get_json_body()
    note = data.get('note', '').strip()[:MAX_NOTE_LENGTH]
    if not note:
        return json_error("note is required", 400)
    note_id = uuid.uuid4().hex[:UUID_HEX_TRUNCATE]
    operator = _current_operator()
    mission = state.active_mission.name if state.active_mission else ''
    title = data.get('title', '').strip()[:200]
    tag = data.get('tag', '').strip()[:MAX_TAG_LENGTH]
    investigation_id = data.get('investigation_id', '').strip()
    state.write_queue.put(("note_create", {
        "id": note_id, "timestamp": datetime.now(),
        "operator": operator, "title": title, "note": note,
        "mission": mission, "tag": tag,
        "investigation_id": investigation_id,
    }))
    return json_status("created", id=note_id)


def _note_exists(note_id):
    """Check if a note exists (including soft-deleted). Returns True/False."""
    rows = db_read("SELECT 1 FROM mission_notes WHERE id = ? LIMIT 1", [note_id])
    return len(rows) > 0


def api_notes_update(note_id):
    if not _note_exists(note_id):
        return json_error("Note not found", 404)
    data = get_json_body()
    note = data.get('note', '').strip()
    if not note:
        return json_error("note is required", 400)
    state.write_queue.put(("note_update", {"id": note_id, "note": note}))
    return json_ok()


@require_confirmation
def api_notes_delete(note_id):
    if not _note_exists(note_id):
        return json_error("Note not found", 404)
    state.write_queue.put(("note_delete", {"id": note_id}))
    return json_ok()


@require_confirmation
def api_notes_restore(note_id):
    if not _note_exists(note_id):
        return json_error("Note not found", 404)
    state.write_queue.put(("note_restore", {"id": note_id}))
    return json_ok()


# ── Auth / Operator ───────────────────────────────────────────

def api_whoami():
    return json_ok({
        "operator": _current_operator(),
        "auth_provider": CONFIG.get("auth_provider", ""),
    })


@require_confirmation
def api_set_operator():
    from flask import session as _session
    data = get_json_body()
    name = data.get('name', '').strip()[:MAX_BASELINE_NAME_LENGTH]
    # Bind operator name to this session so users can only set their own identity.
    # The global state.operator_name is used as default for unauthenticated mode.
    _session['operator_name'] = name
    state.operator_name = name
    return json_ok({"operator": name})


# ── Reports ───────────────────────────────────────────────────

def api_generate_report():
    from reports import generate_report
    try:
        data = get_json_body()
        path = generate_report(title=data.get("title"), notes=data.get("notes", ""))
        return json_ok({"path": os.path.basename(path)})
    except (ValueError, TypeError) as e:
        # JSON parsing or type conversion errors
        logger.warning(f"Invalid report request: {e}")
        return json_error("Invalid report parameters", 400)
    except Exception as e:
        return json_error("Report generation failed", 500, exc=e)


def api_list_reports():
    from reports import list_reports
    return json_ok(list_reports())


def api_latest_report():
    from reports import list_reports
    reports = list_reports()
    if not reports:
        return json_error("No reports available", 404)
    latest = reports[0]
    reports_dir = os.path.abspath(CONFIG["reports_dir"])
    safe_name = os.path.basename(latest["filename"])
    filepath = os.path.join(reports_dir, safe_name)
    real_path = os.path.realpath(filepath)
    real_dir = os.path.realpath(reports_dir)
    if not real_path.startswith(real_dir + os.sep) and real_path != real_dir:
        return json_error("Invalid filename", 400)
    if not os.path.isfile(real_path) or os.path.islink(filepath):
        return json_error("File not found", 404)
    return send_file(real_path, mimetype="text/html")


def api_get_report(filename):
    """Serve a specific report by filename."""
    reports_dir = os.path.abspath(CONFIG["reports_dir"])
    safe_name = os.path.basename(filename)
    if not safe_name.endswith(".html"):
        return json_error("Invalid filename", 400)
    filepath = os.path.join(reports_dir, safe_name)
    real_path = os.path.realpath(filepath)
    real_dir = os.path.realpath(reports_dir)
    if not real_path.startswith(real_dir + os.sep) and real_path != real_dir:
        return json_error("Invalid filename", 400)
    if not os.path.isfile(real_path) or os.path.islink(filepath):
        return json_error("File not found", 404)
    return send_file(real_path, mimetype="text/html")


# ── Actions (writes via queue) ────────────────────────────────


def _discover_hardware_siblings(bssid: str) -> list:
    """Find and *verify* hardware siblings of an authorized BSSID.

    Multi-BSSID radios (Ubiquiti UniFi, etc.) create additional hidden
    interfaces for mesh backhaul, management, and guest networks using
    sequential MAC addresses from the same OUI. These are invisible to
    normal users and generate false ROGUE_MESH / EVIL_TWIN alerts.

    Phase 1 — candidate selection (all must match):
      1. Same OUI prefix (first 3 bytes)
      2. Sequential MAC address (last 3 bytes within ±16)
      3. Similar signal strength (within 15 dBm)
      4. Not already authorized

    Phase 2 — hardware verification (unforgeable signals):
      A. Clock skew match — TSF oscillator fingerprint. Two radios on the
         same physical AP share one crystal, so their clock drift in PPM is
         nearly identical. An attacker on different hardware will have a
         measurably different oscillator. Similarity >= 0.8 = confirmed.
      B. RSSI correlation — co-located antennas experience identical
         multipath fading over time. Pearson r >= 0.85 = co-located.

    Returns list of dicts with bssid, verification level, and evidence.
    Verification levels:
      "confirmed"  — clock skew matches (same oscillator, unforgeable)
      "likely"     — RSSI correlated + MAC sequential (strong but not proof)
      "unverified" — MAC heuristic only (needs more beacon samples)
    """
    from analysis import compare_clock_skew

    oui = bssid[:MAC_OUI_LENGTH].upper()
    try:
        target_bytes = bytes.fromhex(bssid.replace(":", ""))
        target_suffix = int.from_bytes(target_bytes[3:], "big")
    except (ValueError, IndexError) as e:
        logger.debug(f"Failed to parse target BSSID {bssid}: {e}")
        return []

    # Get the authorized device's signal for comparison
    target_signal = None
    target_rssi_samples = []
    with state.lock:
        target_dev = state.device_history.get(bssid)
        if target_dev:
            target_signal = getattr(target_dev, 'signal_dbm', None) or getattr(target_dev, 'rssi', None)
            target_rssi_samples = list(getattr(target_dev, 'signal_history', []))[-BEACON_HISTORY_DISPLAY_LIMIT:]

        # Scan all known devices for candidates
        candidates_raw = []
        for dev_bssid, dev in state.device_history.items():
            if dev_bssid == bssid:
                continue
            if dev_bssid in state.authorized_devices:
                continue
            if dev_bssid[:MAC_OUI_LENGTH].upper() != oui:
                continue

            try:
                dev_bytes = bytes.fromhex(dev_bssid.replace(":", ""))
                dev_suffix = int.from_bytes(dev_bytes[3:], "big")
            except (ValueError, IndexError) as e:
                logger.debug(f"Failed to parse device BSSID {dev_bssid}: {e}")
                continue

            mac_distance = abs(target_suffix - dev_suffix)
            if mac_distance > SIBLING_MAC_MAX_DISTANCE:
                continue

            dev_signal = getattr(dev, 'signal_dbm', None) or getattr(dev, 'rssi', None)
            if target_signal is not None and dev_signal is not None:
                if abs(target_signal - dev_signal) > RSSI_SIGNAL_DIFFERENCE_MAX:
                    continue

            dev_ssid = getattr(dev, 'ssid', '') or ''
            dev_vendor = getattr(dev, 'vendor', '') or get_vendor(dev_bssid)
            is_hidden = dev_ssid in ('', '<hidden>', '<HIDDEN>')
            dev_rssi_samples = list(getattr(dev, 'signal_history', []))[-BEACON_HISTORY_DISPLAY_LIMIT:]

            candidates_raw.append({
                "bssid": dev_bssid,
                "ssid": dev_ssid if not is_hidden else "(hidden)",
                "vendor": dev_vendor,
                "signal_dbm": dev_signal,
                "mac_distance": mac_distance,
                "is_hidden": is_hidden,
                "rssi_samples": dev_rssi_samples,
            })

    # Phase 2: verify each candidate with physics-based fingerprints
    candidates = []
    for c in candidates_raw:
        verification = "unverified"
        evidence = []

        # Check A: clock skew (strongest — same oscillator = unforgeable)
        skew_sim = compare_clock_skew(bssid, c["bssid"])
        if skew_sim >= CLOCK_SKEW_MATCH_THRESHOLD:
            verification = "confirmed"
            evidence.append(f"clock skew match ({skew_sim:.2f})")
        elif skew_sim > 0:
            evidence.append(f"clock skew partial ({skew_sim:.2f})")

        # Check B: RSSI correlation (strong — co-located antennas)
        rssi_corr = _rssi_correlation(target_rssi_samples, c["rssi_samples"])
        if rssi_corr is not None:
            if rssi_corr >= RSSI_CORRELATION_THRESHOLD and verification != "confirmed":
                verification = "likely"
                evidence.append(f"RSSI correlated (r={rssi_corr:.2f})")
            elif rssi_corr >= RSSI_CORRELATION_THRESHOLD:
                evidence.append(f"RSSI correlated (r={rssi_corr:.2f})")
            else:
                evidence.append(f"RSSI uncorrelated (r={rssi_corr:.2f})")

        if not evidence:
            evidence.append("awaiting beacon samples for verification")

        c["verification"] = verification
        c["evidence"] = evidence
        c["reason"] = (
            f"Same OUI as {bssid}, MAC offset ±{c['mac_distance']}"
            + (f", signal {c['signal_dbm']} dBm" if c["signal_dbm"] else "")
            + (" (hidden SSID)" if c["is_hidden"] else "")
            + f" — {verification}: {', '.join(evidence)}"
        )
        # Clean up internal fields
        del c["rssi_samples"]
        del c["is_hidden"]
        candidates.append(c)

    return candidates


def _rssi_correlation(samples_a: list, samples_b: list) -> float | None:
    """Compute Pearson correlation between two RSSI time series.

    Returns None if insufficient overlapping samples.
    Two antennas on the same AP experience identical multipath fading,
    producing highly correlated RSSI traces. Different physical locations
    produce uncorrelated fading.
    """
    if len(samples_a) < MIN_RSSI_SAMPLES_FOR_CORRELATION or len(samples_b) < MIN_RSSI_SAMPLES_FOR_CORRELATION:
        return None

    # samples may be (timestamp, rssi) tuples or bare values
    def _extract(s):
        if isinstance(s, (list, tuple)) and len(s) == 2:
            return float(s[1])
        return float(s) if s is not None else None

    a_vals = [_extract(s) for s in samples_a if _extract(s) is not None]
    b_vals = [_extract(s) for s in samples_b if _extract(s) is not None]

    # Align by taking the last N overlapping samples
    n = min(len(a_vals), len(b_vals))
    if n < MIN_RSSI_SAMPLES_FOR_CORRELATION:
        return None
    a_vals = a_vals[-n:]
    b_vals = b_vals[-n:]

    # Pearson correlation
    try:
        mean_a = sum(a_vals) / n
        mean_b = sum(b_vals) / n
        cov = sum((a - mean_a) * (b - mean_b) for a, b in zip(a_vals, b_vals, strict=True))
        var_a = sum((a - mean_a) ** 2 for a in a_vals)
        var_b = sum((b - mean_b) ** 2 for b in b_vals)
        denom = (var_a * var_b) ** 0.5
        if denom == 0:
            return None
        return cov / denom
    except (ValueError, ZeroDivisionError) as e:
        logger.debug(f"Correlation calculation error: {e}")
        return None


@require_confirmation
def authorize_device():
    data = request.get_json(silent=True) or {}
    bssid = data.get('bssid')
    if not bssid:
        return json_error("bssid required", 400)
    if not _valid_mac(bssid):
        return json_error("Invalid MAC address format", 400)
    # Validate device has been seen on the network before authorizing
    with state.lock:
        device_known = bssid.upper() in state.device_history or bssid in state.device_history
    if not device_known:
        return json_error("Device not found — only observed devices can be authorized", 404)
    authorized = data.get('authorized', True)
    auto_siblings = data.get('auto_authorize_siblings', True)
    if authorized:
        state.write_queue.put(("authorize", {
            "bssid": bssid, "vendor": get_vendor(bssid),
            "ssid": data.get('ssid', ''),
        }))
        with state.lock:
            state.authorized_devices.add(bssid)

        # Auto-discover related BSSIDs from same hardware.
        # Multi-BSSID radios (Ubiquiti, etc.) create hidden management/backhaul
        # interfaces with sequential MACs and the same OUI. A normal user has
        # no way to correlate these — we do it automatically.
        siblings = _discover_hardware_siblings(bssid)
        auto_authorized = []
        needs_review = []
        if auto_siblings and siblings:
            for sib in siblings:
                # Only auto-authorize if physics-verified or strong evidence.
                # "unverified" siblings get flagged for user review.
                if sib["verification"] in ("confirmed", "likely"):
                    with state.lock:
                        if sib["bssid"] not in state.authorized_devices:
                            state.authorized_devices.add(sib["bssid"])
                            state.write_queue.put(("authorize", {
                                "bssid": sib["bssid"],
                                "vendor": sib.get("vendor", ""),
                                "ssid": sib.get("ssid", ""),
                            }))
                            auto_authorized.append({
                                "bssid": sib["bssid"],
                                "verification": sib["verification"],
                                "evidence": sib["evidence"],
                            })
                else:
                    needs_review.append({
                        "bssid": sib["bssid"],
                        "verification": sib["verification"],
                        "evidence": sib["evidence"],
                        "reason": sib["reason"],
                    })
    else:
        with state.lock:
            state.authorized_devices.discard(bssid)
        state.write_queue.put(("unauthorize", {"bssid": bssid}))
        siblings = []
        auto_authorized = []
        needs_review = []

    resp = {"bssid": bssid, "authorized": authorized}
    if auto_authorized:
        resp["auto_authorized_siblings"] = auto_authorized
    if needs_review:
        resp["needs_review_siblings"] = needs_review
    if siblings:
        resp["discovered_siblings"] = siblings
    return jsonify(resp)


def bulk_authorize_devices():
    """Authorize or deauthorize multiple devices at once."""
    data = request.get_json(silent=True) or {}
    bssids = data.get('bssids', [])
    if not bssids or not isinstance(bssids, list):
        return json_error("bssids array required", 400)
    authorized = data.get('authorized', True)
    auto_siblings = data.get('auto_authorize_siblings', True)

    results = []
    all_auto_authorized = []
    for bssid in bssids:
        if not _valid_mac(bssid):
            continue
        if authorized:
            state.write_queue.put(("authorize", {
                "bssid": bssid, "vendor": get_vendor(bssid),
                "ssid": data.get('ssid', ''),
            }))
            with state.lock:
                state.authorized_devices.add(bssid)

            if auto_siblings:
                siblings = _discover_hardware_siblings(bssid)
                for sib in (siblings or []):
                    if sib["verification"] in ("confirmed", "likely"):
                        with state.lock:
                            if sib["bssid"] not in state.authorized_devices:
                                state.authorized_devices.add(sib["bssid"])
                                state.write_queue.put(("authorize", {
                                    "bssid": sib["bssid"],
                                    "vendor": sib.get("vendor", ""),
                                    "ssid": sib.get("ssid", ""),
                                }))
                                all_auto_authorized.append({
                                    "bssid": sib["bssid"],
                                    "verification": sib["verification"],
                                    "evidence": sib["evidence"],
                                })
        else:
            with state.lock:
                state.authorized_devices.discard(bssid)
            state.write_queue.put(("unauthorize", {"bssid": bssid}))
        results.append(bssid)

    resp = {"authorized": authorized, "count": len(results), "bssids": results}
    if all_auto_authorized:
        resp["auto_authorized_siblings"] = all_auto_authorized
    return jsonify(resp)


def save_mission_log():
    data = request.get_json(silent=True) or {}
    note = data.get('note', '')
    if not note:
        return json_error("note required", 400)
    state.write_queue.put(("mission", note))
    note_id = uuid.uuid4().hex[:UUID_HEX_TRUNCATE]
    operator = _current_operator()
    mission = state.active_mission.name if state.active_mission else ''
    state.write_queue.put(("note_create", {
        "id": note_id, "timestamp": datetime.now(),
        "operator": operator, "note": note, "mission": mission,
    }))
    return jsonify({"id": note_id})


@require_confirmation
def cleanup():
    state.write_queue.put(("cleanup", None))
    with state.lock:
        state.chain_candidates.clear()
        state.reported_chains.clear()
    return json_ok()


@require_confirmation
def system_reset():
    """Full data reset — clears all collected data, alerts, trained models,
    and in-memory state. Keeps config, authorized devices, and OUI database."""
    from database import reset_all_data
    cleared = reset_all_data()
    return json_ok({"cleared_tables": len(cleared), "tables": cleared})


@require_confirmation
@require_live_mode
def toggle_countermeasures():
    with state.lock:
        state._operator.countermeasures_active = not state._operator.countermeasures_active
        active = state._operator.countermeasures_active
    return jsonify({"active": active})


# ── Baselines ─────────────────────────────────────────────────

def api_baselines_list():
    try:
        from engines.baseline import list_baselines
        return jsonify(list_baselines())
    except (ImportError, ModuleNotFoundError) as e:
        return json_error("Baseline module not available", 503, exc=e)


@require_confirmation
def api_baselines_capture():
    from engines.baseline import capture_baseline
    data = get_json_body()
    name = data.get('name') or f'baseline-{int(time.time())}'
    if not _valid_baseline_name(name):
        return json_error("Invalid baseline name. Use only letters, numbers, dashes, and underscores (no spaces).", 400)
    ok = capture_baseline(name)
    if not ok:
        return json_error("Failed to capture baseline", 500)
    return jsonify({"name": name})


@require_confirmation
def api_baselines_activate(name):
    if not _valid_baseline_name(name):
        return json_error("Invalid baseline name", 400)
    from engines.baseline import activate_baseline
    ok = activate_baseline(name)
    if not ok:
        return json_error("Baseline not found", 404)
    return jsonify({"name": name})


@require_confirmation
def api_baselines_deactivate():
    from engines.baseline import deactivate_baseline
    deactivate_baseline()
    return json_ok()


def api_baselines_compare():
    from engines.baseline import compare_to_baseline
    result = compare_to_baseline()
    if result is None:
        return json_error("No active baseline", 400)
    return jsonify(result)


@require_confirmation
def api_baselines_delete(name):
    if not _valid_baseline_name(name):
        return json_error("Invalid baseline name", 400)
    from engines.baseline import delete_baseline
    ok = delete_baseline(name)
    if not ok:
        return json_error("Baseline not found", 404)
    return json_ok()


# ── Missions ──────────────────────────────────────────────────

def api_list_missions():
    try:
        from missions import list_missions
        return jsonify(list_missions())
    except (ImportError, ModuleNotFoundError) as e:
        return json_error("Missions module not available", 503, exc=e)


@require_confirmation
def api_save_mission():
    from missions import save_current_as_mission
    data = get_json_body()
    name = data.get('name', '').strip()
    if not name:
        return json_error("Name required", 400)
    ok = save_current_as_mission(name, data.get('description', ''))
    if not ok:
        return json_error("Failed to save mission", 500)
    return json_ok()


@require_confirmation
def api_activate_mission():
    from missions import activate_mission
    data = get_json_body()
    name = data.get('name', '').strip()
    if not name:
        return json_error("Name required", 400)
    ok = activate_mission(name)
    if not ok:
        return json_error("Mission not found", 404)
    return json_ok()


@require_confirmation
def api_delete_mission():
    from missions import delete_mission
    data = get_json_body()
    name = data.get('name', '').strip()
    if not name:
        return json_error("Name required", 400)
    # Guard: refuse to delete the active mission
    if state.active_mission and state.active_mission.name == name:
        return json_error("Cannot delete the active mission — deactivate it first", 409)
    ok = delete_mission(name)
    if not ok:
        return json_error("Mission not found", 404)
    return json_ok()


# ── IRK / btrpa ───────────────────────────────────────────────

_BTRPA_ERR = "btrpa-scan bridge not enabled"


@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_irk_list(bridge):
    return jsonify(bridge.get_all())


@require_confirmation
@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_irk_add(bridge):
    data = get_json_body()
    if not data:
        return json_error("JSON body required", 400)
    if not bridge.add_irk(data.get("irk", ""), data.get("label", ""), data.get("identity_address", "")):
        return json_error("Invalid IRK (need 32 hex chars)", 400)
    return jsonify({"count": len(bridge.irks)})


@require_confirmation
@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_irk_remove(bridge):
    data = get_json_body()
    if not data:
        return json_error("JSON body required", 400)
    if bridge.remove_irk(data.get("irk", "")):
        return jsonify({"status": "removed"})
    return json_error("IRK not found", 404)


@require_confirmation
@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_irk_import(bridge):
    """Import IRKs from Wireshark exports, HCI dumps, JSON, or plain hex."""
    data = get_json_body()
    payload = data.get("data", "")
    fmt = data.get("format", "auto")
    if not payload:
        return json_error("data field required (IRK text/JSON)", 400)
    if fmt not in ("auto", "json", "wireshark", "hci", "plain"):
        return json_error("format must be auto|json|wireshark|hci|plain", 400)
    results = bridge.import_irks(payload, fmt)
    added = sum(1 for r in results if r["status"] == "added")
    return jsonify({"results": results, "added": added, "total": len(results)})


def api_irk_resolve_log():
    # Parse and validate pagination parameters
    limit = request.args.get('limit', 100, type=int)
    offset = request.args.get('offset', 0, type=int)

    limit = max(1, min(limit, MAX_PAGINATION_LIMIT))
    offset = max(0, min(offset, MAX_PAGINATION_OFFSET))

    with state.lock:
        all_logs = list(state.rpa_resolve_log)
        total = len(all_logs)
        logs_slice = all_logs[offset:offset + limit]

    return json_page(logs_slice, limit, offset, total)


def api_btrpa_status():
    bridge = getattr(state, 'btrpa_bridge', None)
    if not bridge:
        return jsonify({"available": False, "reason": "bridge not initialized"})
    return jsonify(bridge.get_status())


@require_confirmation
@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_btrpa_scan(bridge):
    data = get_json_body()
    timeout = _clamp_int(data.get("timeout", 30), 1, 120, 30)
    result = bridge.run_scan(timeout=timeout, irk_hex=data.get("irk"))
    if result is None:
        return json_error("btrpa-scan not found or failed", 500)
    return jsonify(result)


@require_confirmation
@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_btrpa_live_start(bridge):
    if bridge.live_scanner.running:
        return jsonify({"status": "already_running", "gui_url": bridge.live_scanner.gui_url})
    data = get_json_body()
    if bridge.live_scanner.start(irk_hex=data.get("irk"), target_mac=data.get("target_mac")):
        return jsonify({"status": "started", "gui_url": bridge.live_scanner.gui_url})
    return json_error("Failed to start btrpa live scanner", 500)


@require_confirmation
@require_bridge('btrpa_bridge', error_msg=_BTRPA_ERR)
def api_btrpa_live_stop(bridge):
    bridge.live_scanner.stop()
    return jsonify({"status": "stopped"})


def api_btrpa_live_status():
    bridge = getattr(state, 'btrpa_bridge', None)
    if not bridge:
        return jsonify({"available": False, "reason": "bridge not initialized"})
    return jsonify(bridge.live_scanner.get_status())


@require_engine('btrpa_bridge', fallback=[])
def api_btrpa_live_devices(bridge):
    return jsonify(bridge.live_scanner.get_devices())


def api_btrpa_gui_url():
    bridge = getattr(state, 'btrpa_bridge', None)
    if not bridge:
        return jsonify({"available": False})
    running = bridge.live_scanner.running
    return jsonify({
        "available": running,
        "url": bridge.live_scanner.gui_url if running else None,
        "is_primary": bridge.is_primary,
        "port": CONFIG.get("btrpa_gui_port", 8089),
    })


# ── AirSnitch State ───────────────────────────────────────────

def api_airsnitch_gateways():
    with state.lock:
        return jsonify({
            "auto_detected": list(getattr(state, 'known_gateways', set())),
            "configured": CONFIG.get("known_gateway_macs", []),
        })


def api_airsnitch_mac_bssid():
    with state.lock:
        mac_map = getattr(state, 'mac_bssid_map', {})
        multi = {
            mac: list(bssids)
            for mac, bssids in mac_map.items()
            if len(bssids) > 1
        }
    return jsonify(multi)


def api_airsnitch_seq_tracker():
    # Parse and validate pagination parameters
    limit = request.args.get('limit', 50, type=int)
    offset = request.args.get('offset', 0, type=int)

    limit = max(1, min(limit, MAX_PAGINATION_LIMIT))
    offset = max(0, min(offset, MAX_PAGINATION_OFFSET))

    with state.lock:
        result = []
        for mac, tracker in state.mac_seq_tracker.items():
            if tracker.get("anomalies", 0) > 0 or tracker.get("rssi_jumps", 0) > 0:
                result.append({
                    "mac": mac,
                    "sn_anomalies": tracker.get("anomalies", 0),
                    "rssi_jumps": tracker.get("rssi_jumps", 0),
                    "last_seq": tracker.get("last_seq", -1),
                    "last_rssi": tracker.get("last_rssi", -100),
                })
        result.sort(key=lambda r: r["sn_anomalies"] + r["rssi_jumps"], reverse=True)
        total = len(result)
        data = result[offset:offset + limit]

    return json_page(data, limit, offset, total)


def api_airsnitch_mesh():
    with state.lock:
        beacons = [{"bssid": b, **info} for b, info in state.mesh_beacons.items()]
        actions = {mac: list(cats) for mac, cats in state.mesh_action_sources.items()}
    return jsonify({"mesh_beacons": beacons, "mesh_action_sources": actions})


def api_airsnitch_broadcast():
    now = time.time()
    with state.lock:
        rates = {}
        for bssid, history in state.ap_broadcast_rate.items():
            recent_10s = sum(1 for t in history if now - t < RECENT_ACTIVITY_WINDOW_10S)
            recent_60s = sum(1 for t in history if now - t < RECENT_ACTIVITY_WINDOW_60S)
            if recent_60s > 0:
                rates[bssid] = {"frames_10s": recent_10s, "frames_60s": recent_60s}
    return jsonify(rates)


# ── Device Detail & Names ─────────────────────────────────────

def _build_device_detail(mac, device_data):
    """
    Build complete device detail dict from MAC, device data, and state.

    Args:
        mac: MAC address (bssid_upper)
        device_data: device object from state.device_history or None

    Returns:
        dict with risk, alerts, probes, chains, airsnitch, baseline_match,
        signal_history, channels_seen, ssids_probed, beacon_jitter, bandit,
        deauth_stats, cross_protocol
    """
    result = {"bssid": mac}

    # ── Device identity fields (vendor, SSID, security, etc.) ──
    if device_data:
        result["vendor"] = resolve_vendor(getattr(device_data, 'vendor', ''), mac)
        result["last_ssid"] = getattr(device_data, 'last_ssid', '') or ''
        result["security"] = getattr(device_data, 'security', 'OPEN') or 'OPEN'
        result["he_capable"] = getattr(device_data, 'he_capable', False)
        result["device_type"] = getattr(device_data, 'device_type', 'WIFI')
        result["channel"] = (list(device_data.channels_seen)[-1]
                             if getattr(device_data, 'channels_seen', None) else 0)
        sigs = list(getattr(device_data, 'signal_history', []))
        result["signal_dbm"] = sigs[-1] if sigs else MAX_FIRST_BEACON_SIGNAL
    else:
        result["vendor"] = resolve_vendor('', mac)  # OUI fallback even without device data
        result["last_ssid"] = ''
        result["security"] = 'OPEN'
        result["he_capable"] = False
        result["device_type"] = 'WIFI'
        result["channel"] = 0
        result["signal_dbm"] = -100

    # Custom device name
    custom_names = getattr(state, 'custom_device_names', {})
    result["custom_name"] = custom_names.get(mac, '')

    all_scores = score_all_devices()
    result["risk"] = next((s for s in all_scores if s["bssid"].upper() == mac), None)

    try:
        alerts = db_read(
            f"SELECT timestamp, anomaly_type, severity, details "
            f"FROM alerts WHERE bssid = ? ORDER BY timestamp DESC LIMIT {DEVICE_ALERTS_QUERY_LIMIT}",
            [mac]
        )
        result["alerts"] = [{"timestamp": str(r[0]), "anomaly_type": r[1],
                             "severity": r[2], "details": r[3]} for r in alerts]
    except (OSError, IOError):
        # Database connection/access errors
        logger.warning(f"Could not fetch alerts from DB for {mac}")
        result["alerts"] = []
    except (ValueError, KeyError, TypeError) as e:
        # JSON/data parsing errors when constructing result
        logger.error(f"Unexpected error fetching alerts for {mac}: {e}", exc_info=True)
        result["alerts"] = []

    with state.lock:
        result["probes"] = list(state.probe_tracker.get(mac, set()))[:MAX_PROBES_PER_DEVICE]
        result["chains"] = []
        for key in state.reported_chains:
            if mac in key:
                cand = state.chain_candidates.get(key)
                if cand:
                    result["chains"].append({
                        "devices": list(cand.devices),
                        "score": round(cand.correlation_score, 2),
                    })

        tracker = state.mac_seq_tracker.get(mac, {})
        result["airsnitch"] = {
            "sn_anomalies": tracker.get("anomalies", 0),
            "rssi_jumps": tracker.get("rssi_jumps", 0),
            "multi_bssid": list(state.mac_bssid_map.get(mac, set())),
            "broadcast_rate_60s": sum(
                1 for t in state.ap_broadcast_rate.get(mac, [])
                if time.time() - t < BROADCAST_RATE_WINDOW_60S
            ),
        }

        baseline = state.active_baseline
        if baseline and mac in getattr(baseline, 'device_profiles', {}):
            result["baseline_match"] = True
        elif baseline:
            result["baseline_match"] = False
        else:
            result["baseline_match"] = None

        if device_data:
            result["signal_history"] = list(device_data.signal_history)[-SIGNAL_HISTORY_DISPLAY_LIMIT:]
            result["channels_seen"] = list(device_data.channels_seen)
            result["ssids_probed"] = list(device_data.ssids_probed)[:MAX_SSIDS_PER_DEVICE]
            beacon_times = list(getattr(device_data, 'beacon_timestamps', []))[-BEACON_HISTORY_DISPLAY_LIMIT:]
            if len(beacon_times) >= MIN_BEACON_SAMPLES_FOR_JITTER:
                intervals = [beacon_times[i+1] - beacon_times[i]
                             for i in range(len(beacon_times)-1)]
                mean_int = statistics.mean(intervals) * 1000
                std_int = statistics.stdev(intervals) * 1000 if len(intervals) > MIN_INTERVALS_FOR_STDEV else 0
                result["beacon_jitter"] = {
                    "mean_interval_ms": round(mean_int, 2),
                    "std_dev_ms": round(std_int, 2),
                    "sample_count": len(intervals),
                    "intervals_ms": [round(iv * 1000, 2) for iv in intervals[-BEACON_INTERVAL_SAMPLES_LIMIT:]],
                    "is_software_ap": std_int > SOFTWARE_AP_JITTER_THRESHOLD,
                }
            else:
                result["beacon_jitter"] = None

            result["bandit"] = None
            oui6 = mac.replace(':', '').replace('-', '')[:MAC_OUI6_LENGTH]
            ssid = getattr(device_data, 'last_ssid', '') or ''
            ssid_lower = ssid.lower()
            if oui6 in PWNAGOTCHI_OUI_PREFIXES or 'pwn' in ssid_lower:
                result["bandit"] = {"type": "pwnagotchi", "confidence": 0.9}
            elif oui6 in WIFI_PINEAPPLE_OUI_PREFIXES:
                result["bandit"] = {"type": "wifi_pineapple", "confidence": 0.9}
            elif oui6 in FLIPPER_ZERO_OUI_PREFIXES:
                result["bandit"] = {"type": "flipper_zero", "confidence": 0.5}
        else:
            result["signal_history"] = []
            result["channels_seen"] = []
            result["ssids_probed"] = []
            result["beacon_jitter"] = None
            result["bandit"] = None

    try:
        from analysis import get_deauth_statistics
        result["deauth_stats"] = get_deauth_statistics(mac)
    except (OSError, IOError):
        # Database errors
        logger.warning(f"Could not fetch deauth statistics for {mac}")
        result["deauth_stats"] = None
    except (ImportError, ModuleNotFoundError, AttributeError) as e:
        # Module not available or function not found
        logger.error(f"Unexpected error fetching deauth stats for {mac}: {e}", exc_info=True)
        result["deauth_stats"] = None

    try:
        engine = getattr(state, 'cross_protocol_engine', None)
        if engine:
            cluster = engine.get_cluster(mac)
            result["cross_protocol"] = cluster if isinstance(cluster, dict) else None
        else:
            result["cross_protocol"] = None
    except (OSError, IOError):
        # Database or engine errors
        logger.warning(f"Could not fetch cross-protocol cluster for {mac}")
        result["cross_protocol"] = None
    except (AttributeError, TypeError) as e:
        # Engine method errors or type mismatches
        logger.error(f"Unexpected error fetching cross-protocol data for {mac}: {e}", exc_info=True)
        result["cross_protocol"] = None

    return result


def api_device_detail(bssid):
    if not _valid_mac(bssid):
        return json_error("Invalid MAC address format", 400)
    bssid_upper = bssid.upper()
    bssid_lower = bssid.lower()

    with state.lock:
        # Scapy stores MACs lowercase; try both cases for robustness
        dev = (state.device_history.get(bssid_upper)
               or state.device_history.get(bssid_lower)
               or state.device_history.get(bssid))

    detail = _build_device_detail(bssid_upper, dev)
    return jsonify(detail)


def api_device_names():
    return jsonify(getattr(state, 'custom_device_names', {}))


@require_confirmation
def api_set_device_name():
    data = get_json_body()
    mac = data.get('mac', '').upper()
    name = data.get('name', '').strip()[:MAX_DEVICE_NAME_LENGTH]
    if not mac or not _valid_mac(mac):
        return json_error("Valid MAC address required", 400)
    if not hasattr(state, 'custom_device_names'):
        state.custom_device_names = {}
    if name:
        state.custom_device_names[mac] = name
    else:
        state.custom_device_names.pop(mac, None)
    return jsonify({"status": "ok", "mac": mac, "name": name})


# ── Discovery Scan ────────────────────────────────────────────

@require_confirmation
def trigger_discovery_scan():
    data = request.get_json(silent=True) or {}
    band = data.get("band", "all")
    if band not in ("all", "2ghz", "5ghz", "6ghz"):
        return json_error("Invalid band", 400)
    state.discovery_scan_requested = True
    return jsonify({"status": "queued", "band": band, "last_scan": state.last_discovery_scan})


def discovery_scan_status():
    return jsonify({
        "last_scan": state.last_discovery_scan,
        "seconds_ago": time.time() - state.last_discovery_scan if state.last_discovery_scan else None,
        "interval": getattr(state, 'discovery_scan_interval', 300),
        "pending": state.discovery_scan_requested,
    })


# ── Mesh Detection Status ─────────────────────────────────────

def mesh_detection_status():
    with state.lock:
        hidden_he_count = sum(
            1 for b in state.hidden_ssid_map
            if state.device_history.get(b) and
            getattr(state.device_history.get(b), 'he_capable', False)
        )
        clusters = {k: list(v) for k, v in state.mac_clusters.items() if len(v) >= 2}
        shared = {
            ssid: list(macs)
            for ssid, macs in state.shared_probe_ssids.items()
            if len(macs) >= 3 and ssid not in state.ssid_bssid_map
        }
        unassoc = list(state.unassociated_data_devices)
    return jsonify({
        "hidden_wifi6_aps": hidden_he_count,
        "fingerprint_clusters": clusters,
        "shared_probe_ssids": shared,
        "unassociated_data_devices": unassoc,
        "detected_chains": list(state.detected_chains),
    })


# ── Detection Metrics & Tuning ─────────────────────────────────

def api_detection_metrics():
    """Get detection accuracy metrics (precision/recall/F1)."""
    from engines.detection_metrics import detection_metrics
    return jsonify(detection_metrics.get_all_metrics())


def api_detection_feedback():
    """Record operator feedback on an alert accuracy."""
    from engines.detection_metrics import detection_metrics
    data = request.get_json(force=True)
    rule_id = data.get("rule_id", "")
    bssid = data.get("bssid", "")
    verdict = data.get("verdict", "")
    operator = data.get("operator", "")

    if not rule_id or not verdict:
        return json_error("rule_id and verdict required", 400)
    if verdict not in ("tp", "fp", "fn"):
        return json_error("verdict must be tp, fp, or fn", 400)

    detection_metrics.record_feedback(rule_id, bssid, verdict, operator)
    return jsonify({"ok": True, "metrics": detection_metrics.get_rule_metrics(rule_id)})


def register_ops_routes(app):
    """Register all operations routes with the Flask app."""
    # Mission Notes
    app.add_url_rule('/api/notes', 'api_notes_list', api_notes_list, methods=['GET'])
    app.add_url_rule('/api/notes', 'api_notes_create', api_notes_create, methods=['POST'])
    app.add_url_rule('/api/notes/<note_id>', 'api_notes_update', api_notes_update, methods=['PUT'])
    app.add_url_rule('/api/notes/<note_id>', 'api_notes_delete', api_notes_delete, methods=['DELETE'])
    app.add_url_rule('/api/notes/<note_id>/restore', 'api_notes_restore', api_notes_restore, methods=['POST'])

    # Auth / Operator
    app.add_url_rule('/api/auth/whoami', 'api_whoami', api_whoami)
    app.add_url_rule('/api/auth/set_operator', 'api_set_operator', api_set_operator, methods=['POST'])

    # Reports
    app.add_url_rule('/api/reports/generate', 'api_generate_report', api_generate_report, methods=['POST'])
    app.add_url_rule('/api/reports', 'api_list_reports', api_list_reports)
    app.add_url_rule('/api/reports/latest', 'api_latest_report', api_latest_report)
    app.add_url_rule('/api/reports/<filename>', 'api_get_report', api_get_report)

    # Actions
    app.add_url_rule('/api/authorize', 'authorize_device', authorize_device, methods=['POST'])
    app.add_url_rule('/api/authorize/bulk', 'bulk_authorize_devices', bulk_authorize_devices, methods=['POST'])
    app.add_url_rule('/api/mission_log', 'save_mission_log', save_mission_log, methods=['POST'])
    app.add_url_rule('/api/cleanup', 'cleanup', cleanup, methods=['POST'])
    app.add_url_rule('/api/system/reset', 'system_reset', system_reset, methods=['POST'])
    app.add_url_rule('/api/countermeasures/toggle', 'toggle_countermeasures', toggle_countermeasures, methods=['POST'])

    # Baselines
    app.add_url_rule('/api/baselines', 'api_baselines_list', api_baselines_list)
    app.add_url_rule('/api/baselines/capture', 'api_baselines_capture', api_baselines_capture, methods=['POST'])
    app.add_url_rule('/api/baselines/<name>/activate', 'api_baselines_activate', api_baselines_activate, methods=['POST'])
    app.add_url_rule('/api/baselines/deactivate', 'api_baselines_deactivate', api_baselines_deactivate, methods=['POST'])
    app.add_url_rule('/api/baselines/compare', 'api_baselines_compare', api_baselines_compare)
    app.add_url_rule('/api/baselines/<name>', 'api_baselines_delete', api_baselines_delete, methods=['DELETE'])

    # Missions
    app.add_url_rule('/api/missions', 'api_list_missions', api_list_missions)
    app.add_url_rule('/api/missions/save', 'api_save_mission', api_save_mission, methods=['POST'])
    app.add_url_rule('/api/missions/activate', 'api_activate_mission', api_activate_mission, methods=['POST'])
    app.add_url_rule('/api/missions/delete', 'api_delete_mission', api_delete_mission, methods=['POST'])

    # IRK / btrpa
    app.add_url_rule('/api/irk', 'api_irk_list', api_irk_list, methods=['GET'])
    app.add_url_rule('/api/irk', 'api_irk_add', api_irk_add, methods=['POST'])
    app.add_url_rule('/api/irk', 'api_irk_remove', api_irk_remove, methods=['DELETE'])
    app.add_url_rule('/api/irk/import', 'api_irk_import', api_irk_import, methods=['POST'])
    app.add_url_rule('/api/irk/resolve_log', 'api_irk_resolve_log', api_irk_resolve_log)
    app.add_url_rule('/api/btrpa/status', 'api_btrpa_status', api_btrpa_status)
    app.add_url_rule('/api/btrpa/scan', 'api_btrpa_scan', api_btrpa_scan, methods=['POST'])
    app.add_url_rule('/api/btrpa/live/start', 'api_btrpa_live_start', api_btrpa_live_start, methods=['POST'])
    app.add_url_rule('/api/btrpa/live/stop', 'api_btrpa_live_stop', api_btrpa_live_stop, methods=['POST'])
    app.add_url_rule('/api/btrpa/live/status', 'api_btrpa_live_status', api_btrpa_live_status)
    app.add_url_rule('/api/btrpa/live/devices', 'api_btrpa_live_devices', api_btrpa_live_devices)
    app.add_url_rule('/api/btrpa/gui_url', 'api_btrpa_gui_url', api_btrpa_gui_url)

    # AirSnitch State
    app.add_url_rule('/api/airsnitch/gateways', 'api_airsnitch_gateways', api_airsnitch_gateways)
    app.add_url_rule('/api/airsnitch/mac_bssid_map', 'api_airsnitch_mac_bssid', api_airsnitch_mac_bssid)
    app.add_url_rule('/api/airsnitch/seq_tracker', 'api_airsnitch_seq_tracker', api_airsnitch_seq_tracker)
    app.add_url_rule('/api/airsnitch/mesh', 'api_airsnitch_mesh', api_airsnitch_mesh)
    app.add_url_rule('/api/airsnitch/broadcast_rates', 'api_airsnitch_broadcast', api_airsnitch_broadcast)

    # Device Detail & Names
    app.add_url_rule('/api/device/<bssid>/detail', 'api_device_detail', api_device_detail)
    app.add_url_rule('/api/device_names', 'api_device_names', api_device_names, methods=['GET'])
    app.add_url_rule('/api/device_names', 'api_set_device_name', api_set_device_name, methods=['POST'])

    # Discovery Scan
    app.add_url_rule('/api/scan/discovery', 'trigger_discovery_scan', trigger_discovery_scan, methods=['POST'])
    app.add_url_rule('/api/scan/discovery/status', 'discovery_scan_status', discovery_scan_status, methods=['GET'])

    # Mesh Detection Status
    app.add_url_rule('/api/mesh/status', 'mesh_detection_status', mesh_detection_status, methods=['GET'])

    # Detection Metrics & Tuning
    app.add_url_rule('/api/detection/metrics', 'api_detection_metrics', api_detection_metrics)
    app.add_url_rule('/api/detection/feedback', 'api_detection_feedback', api_detection_feedback, methods=['POST'])

"""
Aegis-6 Operations — Device actions (authorization, cleanup, reset, etc).
Includes hardware sibling discovery with physics-based fingerprinting.
"""
import uuid
import logging
from datetime import datetime
from flask import jsonify, request

from state import state
from oui import get_vendor
from web.validators import _valid_mac, require_live_mode
from web.middleware import require_confirmation
from web.responses import json_ok, json_error

logger = logging.getLogger(__name__)

# Constants from parent module
BEACON_HISTORY_DISPLAY_LIMIT = 100
SIBLING_MAC_MAX_DISTANCE = 16
RSSI_SIGNAL_DIFFERENCE_MAX = 15
CLOCK_SKEW_MATCH_THRESHOLD = 0.8
RSSI_CORRELATION_THRESHOLD = 0.85
MIN_RSSI_SAMPLES_FOR_CORRELATION = 10
UUID_HEX_TRUNCATE = 8
MAC_OUI_LENGTH = 8


def _current_operator():
    """Get operator name from session (preferred) or global fallback."""
    from flask import session as _session
    return _session.get('operator_name', '') or getattr(state, 'operator_name', '')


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


def register_actions_routes(app):
    """Register action routes."""
    app.add_url_rule('/api/authorize', 'authorize_device', authorize_device, methods=['POST'])
    app.add_url_rule('/api/authorize/bulk', 'bulk_authorize_devices', bulk_authorize_devices, methods=['POST'])
    app.add_url_rule('/api/mission_log', 'save_mission_log', save_mission_log, methods=['POST'])
    app.add_url_rule('/api/cleanup', 'cleanup', cleanup, methods=['POST'])
    app.add_url_rule('/api/system/reset', 'system_reset', system_reset, methods=['POST'])
    app.add_url_rule('/api/countermeasures/toggle', 'toggle_countermeasures', toggle_countermeasures, methods=['POST'])

"""Aegis-6 ops: device authorization, hardware sibling discovery, cleanup, reset."""
import uuid, logging, time
from datetime import datetime
from flask import jsonify, request

from state import state
from oui import get_vendor
from web.validators import _valid_mac, require_live_mode
from web.middleware import require_confirmation
from web.responses import json_ok, json_error

logger = logging.getLogger(__name__)

BEACON_HISTORY_DISPLAY_LIMIT = 100
SIBLING_MAC_MAX_DISTANCE, RSSI_SIGNAL_DIFFERENCE_MAX = 16, 15
CLOCK_SKEW_MATCH_THRESHOLD = 0.8
RSSI_CORRELATION_THRESHOLD = 0.85
MIN_RSSI_SAMPLES_FOR_CORRELATION = 10
UUID_HEX_TRUNCATE, MAC_OUI_LENGTH = 8, 8


def _current_operator():
    from flask import session as _session
    return _session.get('operator_name', '') or getattr(state, 'operator_name', '')


def _extract_rssi_samples(samples_a: list, samples_b: list) -> tuple:
    """Extract and align RSSI values from sample pairs."""
    def extract(s):
        if isinstance(s, (list, tuple)) and len(s) == 2:
            return float(s[1])
        return float(s) if s is not None else None

    a_vals = [extract(s) for s in samples_a if extract(s) is not None]
    b_vals = [extract(s) for s in samples_b if extract(s) is not None]
    n = min(len(a_vals), len(b_vals))
    return (a_vals[-n:], b_vals[-n:]) if n >= MIN_RSSI_SAMPLES_FOR_CORRELATION else ([], [])


def _rssi_correlation(samples_a: list, samples_b: list) -> float | None:
    """Compute Pearson correlation between RSSI time series."""
    a_vals, b_vals = _extract_rssi_samples(samples_a, samples_b)
    if not a_vals:
        return None

    try:
        n = len(a_vals)
        mean_a, mean_b = sum(a_vals) / n, sum(b_vals) / n
        cov = sum((a - mean_a) * (b - mean_b) for a, b in zip(a_vals, b_vals, strict=True))
        denom = ((sum((a - mean_a) ** 2 for a in a_vals) * sum((b - mean_b) ** 2 for b in b_vals)) ** 0.5)
        return cov / denom if denom > 0 else None
    except (ValueError, ZeroDivisionError):
        return None


def _discover_hardware_siblings(bssid: str) -> list:
    """Find verified hardware siblings (multi-BSSID radios) for authorized BSSID."""
    from analysis import compare_clock_skew

    oui = bssid[:MAC_OUI_LENGTH].upper()
    try:
        target_bytes = bytes.fromhex(bssid.replace(":", ""))
        target_suffix = int.from_bytes(target_bytes[3:], "big")
    except (ValueError, IndexError):
        return []

    bssid_lower = bssid.lower()
    with state.lock:
        target_dev = state.device_history.get(bssid_lower) or state.device_history.get(bssid)
        target_signal = getattr(target_dev, 'signal_dbm', None) or getattr(target_dev, 'rssi', None) if target_dev else None
        target_rssi_samples = list(getattr(target_dev, 'signal_history', []))[-BEACON_HISTORY_DISPLAY_LIMIT:] if target_dev else []

        candidates_raw = []
        for dev_bssid, dev in state.device_history.items():
            if dev_bssid == bssid_lower or dev_bssid == bssid or dev_bssid in state.authorized_devices or dev_bssid[:MAC_OUI_LENGTH].upper() != oui:
                continue
            try:
                dev_bytes = bytes.fromhex(dev_bssid.replace(":", ""))
                dev_suffix = int.from_bytes(dev_bytes[3:], "big")
            except (ValueError, IndexError):
                continue

            mac_distance = abs(target_suffix - dev_suffix)
            if mac_distance > SIBLING_MAC_MAX_DISTANCE:
                continue

            dev_signal = getattr(dev, 'signal_dbm', None) or getattr(dev, 'rssi', None)
            if target_signal and dev_signal and abs(target_signal - dev_signal) > RSSI_SIGNAL_DIFFERENCE_MAX:
                continue

            dev_ssid = getattr(dev, 'ssid', '') or ''
            is_hidden = dev_ssid in ('', '<hidden>', '<HIDDEN>')
            candidates_raw.append({
                "bssid": dev_bssid,
                "ssid": "(hidden)" if is_hidden else dev_ssid,
                "vendor": getattr(dev, 'vendor', '') or get_vendor(dev_bssid),
                "signal_dbm": dev_signal,
                "mac_distance": mac_distance,
                "is_hidden": is_hidden,
                "rssi_samples": list(getattr(dev, 'signal_history', []))[-BEACON_HISTORY_DISPLAY_LIMIT:],
            })

    candidates = []
    for c in candidates_raw:
        verification = "unverified"
        evidence = []

        skew_sim = compare_clock_skew(bssid, str(c["bssid"]))
        if skew_sim >= CLOCK_SKEW_MATCH_THRESHOLD:
            verification = "confirmed"
            evidence.append(f"clock skew match ({skew_sim:.2f})")
        elif skew_sim > 0:
            evidence.append(f"clock skew partial ({skew_sim:.2f})")

        rssi_corr = _rssi_correlation(target_rssi_samples, list(c["rssi_samples"]) if isinstance(c["rssi_samples"], list) else [])
        if rssi_corr is not None:
            if rssi_corr >= RSSI_CORRELATION_THRESHOLD and verification != "confirmed":
                verification = "likely"
            evidence.append(f"RSSI {'correlated' if rssi_corr >= RSSI_CORRELATION_THRESHOLD else 'uncorrelated'} (r={rssi_corr:.2f})")

        if not evidence:
            evidence.append("awaiting beacon samples for verification")

        c["verification"] = verification
        c["evidence"] = evidence
        c["reason"] = (f"Same OUI as {bssid}, MAC offset ±{c['mac_distance']}"
                      + (f", signal {c['signal_dbm']} dBm" if c["signal_dbm"] else "")
                      + (" (hidden SSID)" if c["is_hidden"] else "")
                      + f" — {verification}: {', '.join(evidence)}")
        del c["rssi_samples"]
        del c["is_hidden"]
        candidates.append(c)

    return candidates


@require_confirmation
def authorize_device():
    data = request.get_json(silent=True) or {}
    bssid = (data.get('bssid') or '').upper()
    if not bssid or not _valid_mac(bssid):
        return json_error("Invalid or missing MAC address", 400)

    with state.lock:
        device_known = bssid in state.device_history or bssid.lower() in state.device_history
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

        siblings = _discover_hardware_siblings(bssid)
        auto_authorized, needs_review = [], []
        if auto_siblings and siblings:
            for sib in siblings:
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
        siblings, auto_authorized, needs_review = [], [], []

    resp = {"bssid": bssid, "authorized": authorized}
    if auto_authorized:
        resp["auto_authorized_siblings"] = auto_authorized
    if needs_review:
        resp["needs_review_siblings"] = needs_review
    if siblings:
        resp["discovered_siblings"] = siblings
    return jsonify(resp)


@require_confirmation
def bulk_authorize_devices():
    """Authorize or deauthorize multiple devices at once."""
    data = request.get_json(silent=True) or {}
    bssids = data.get('bssids', [])
    if not bssids or not isinstance(bssids, list):
        return json_error("bssids array required", 400)

    authorized = data.get('authorized', True)
    auto_siblings = data.get('auto_authorize_siblings', True)
    results, all_auto_authorized = [], []

    for raw_bssid in bssids:
        if not _valid_mac(raw_bssid):
            continue
        bssid = raw_bssid.upper()
        if authorized:
            state.write_queue.put(("authorize", {
                "bssid": bssid, "vendor": get_vendor(bssid),
                "ssid": data.get('ssid', ''),
            }))
            with state.lock:
                state.authorized_devices.add(bssid)

            if auto_siblings:
                for sib in (_discover_hardware_siblings(bssid) or []):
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

    try:
        from engines.audit_log import audit_log
        from web.routes_ops_auth import _current_operator
        action = "BULK_AUTHORIZE" if authorized else "BULK_DEAUTHORIZE"
        audit_log.log("OPERATOR", action, operator=_current_operator(), target=",".join(results[:10]), details=f"{len(results)} devices")
    except Exception:
        pass

    resp = {"authorized": authorized, "count": len(results), "bssids": results}
    if all_auto_authorized:
        resp["auto_authorized_siblings"] = all_auto_authorized
    return jsonify(resp)


def save_mission_log():
    data = request.get_json(silent=True) or {}
    note = data.get('note', '').strip()
    if not note:
        return json_error("note required", 400)

    state.write_queue.put(("mission", note))
    note_id = uuid.uuid4().hex[:UUID_HEX_TRUNCATE]
    state.write_queue.put(("note_create", {
        "id": note_id, "timestamp": datetime.now(),
        "operator": _current_operator(),
        "note": note,
        "mission": state.active_mission.name if state.active_mission else '',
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
    """Full data reset — clears all collected data, alerts, trained models."""
    from database import reset_all_data
    cleared = reset_all_data()
    return json_ok({"cleared_tables": len(cleared), "tables": cleared})


@require_confirmation
@require_live_mode
def toggle_countermeasures():
    with state.lock:
        state.countermeasures_active = not state.countermeasures_active
        active = state.countermeasures_active
    return jsonify({"active": active})


def register_actions_routes(app):
    """Register action routes."""
    routes = [
        ('/api/authorize', 'authorize_device', authorize_device, ['POST']),
        ('/api/authorize/bulk', 'bulk_authorize_devices', bulk_authorize_devices, ['POST']),
        ('/api/mission_log', 'save_mission_log', save_mission_log, ['POST']),
        ('/api/cleanup', 'cleanup', cleanup, ['POST']),
        ('/api/system/reset', 'system_reset', system_reset, ['POST']),
        ('/api/countermeasures/toggle', 'toggle_countermeasures', toggle_countermeasures, ['POST']),
    ]
    for path, name, func, methods in routes:
        app.add_url_rule(path, name, func, methods=methods)

"""
Aegis-6 Operations — Device detail, names, discovery, mesh, and detection metrics routes.
"""
import time
import statistics
import logging
from flask import jsonify, request

from state import state
from database import db_read
from oui import resolve_vendor
from engines.risk_scoring import score_all_devices
from web.validators import _valid_mac
from web.middleware import require_confirmation, get_json_body
from web.responses import json_error

logger = logging.getLogger(__name__)

# Constants
SIGNAL_HISTORY_DISPLAY_LIMIT = 50
BEACON_HISTORY_DISPLAY_LIMIT = 100
BEACON_INTERVAL_SAMPLES_LIMIT = 30
SOFTWARE_AP_JITTER_THRESHOLD = 2.0
MAX_PROBES_PER_DEVICE = 20
MAX_SSIDS_PER_DEVICE = 20
MAX_DEVICE_NAME_LENGTH = 128
MAX_FIRST_BEACON_SIGNAL = -100
MIN_BEACON_SAMPLES_FOR_JITTER = 3
MIN_INTERVALS_FOR_STDEV = 2
BROADCAST_RATE_WINDOW_60S = 60
MAC_OUI_LENGTH = 8
MAC_OUI6_LENGTH = 6
DEVICE_ALERTS_QUERY_LIMIT = 100

# Bandit detection OUI prefixes
PWNAGOTCHI_OUI_PREFIXES = ('DEADBE', 'DAD00D')
WIFI_PINEAPPLE_OUI_PREFIXES = ('00C0CA', '1CBFCE')
FLIPPER_ZERO_OUI_PREFIXES = (
    'ACDD6F', 'DC5475', '240AC4', '3CE90E', 'BCDDC2',
    '7CDFA1', 'A4CF12', 'ECFABC', 'C8F09E', 'CC50E3'
)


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


def register_device_routes(app):
    """Register device detail, names, discovery, mesh, and detection routes."""
    app.add_url_rule('/api/device/<bssid>/detail', 'api_device_detail', api_device_detail)
    app.add_url_rule('/api/device_names', 'api_device_names', api_device_names, methods=['GET'])
    app.add_url_rule('/api/device_names', 'api_set_device_name', api_set_device_name, methods=['POST'])
    app.add_url_rule('/api/scan/discovery', 'trigger_discovery_scan', trigger_discovery_scan, methods=['POST'])
    app.add_url_rule('/api/scan/discovery/status', 'discovery_scan_status', discovery_scan_status, methods=['GET'])
    app.add_url_rule('/api/mesh/status', 'mesh_detection_status', mesh_detection_status, methods=['GET'])
    app.add_url_rule('/api/detection/metrics', 'api_detection_metrics', api_detection_metrics)
    app.add_url_rule('/api/detection/feedback', 'api_detection_feedback', api_detection_feedback, methods=['POST'])

"""Device routes: detail, names, discovery, mesh detection, metrics."""
import time, statistics, logging
from flask import jsonify, request

from state import state
from database import db_read
from oui import resolve_vendor
from engines.risk_scoring import score_all_devices
from web.validators import _valid_mac
from web.middleware import require_confirmation, get_json_body
from web.responses import json_error
from web.route_constants import MAX_DEVICE_NAME_LENGTH

logger = logging.getLogger(__name__)

SIGNAL_HISTORY_DISPLAY_LIMIT = 50
BEACON_HISTORY_DISPLAY_LIMIT = 100
BEACON_INTERVAL_SAMPLES_LIMIT = 30
SOFTWARE_AP_JITTER_THRESHOLD = 2.0
MAX_PROBES_PER_DEVICE, MAX_SSIDS_PER_DEVICE = 20, 20
BEACON_SAMPLES_MIN, MIN_INTERVALS_FOR_STDEV = 3, 2
BROADCAST_RATE_WINDOW_60S, DEVICE_ALERTS_QUERY_LIMIT = 60, 100
MAC_OUI6_LENGTH = 6

PWNAGOTCHI_OUI = ('DEADBE', 'DAD00D')
WIFI_PINEAPPLE_OUI = ('00C0CA', '1CBFCE')
FLIPPER_ZERO_OUI = ('ACDD6F', 'DC5475', '240AC4', '3CE90E', 'BCDDC2', '7CDFA1', 'A4CF12', 'ECFABC', 'C8F09E', 'CC50E3')


def _detect_bandit_type(mac: str, ssid: str) -> dict | None:
    """Detect if device is known attack tool."""
    oui6 = mac.replace(':', '').replace('-', '')[:MAC_OUI6_LENGTH]
    ssid_lower = ssid.lower()

    if oui6 in PWNAGOTCHI_OUI or 'pwn' in ssid_lower:
        return {"type": "pwnagotchi", "confidence": 0.9}
    elif oui6 in WIFI_PINEAPPLE_OUI:
        return {"type": "wifi_pineapple", "confidence": 0.9}
    elif oui6 in FLIPPER_ZERO_OUI:
        return {"type": "flipper_zero", "confidence": 0.5}
    return None


def _build_device_detail(mac, device_data):
    """Build complete device detail dict."""
    result = {"bssid": mac}

    if device_data:
        sigs = list(getattr(device_data, 'signal_history', []))
        result.update({
            "vendor": resolve_vendor(getattr(device_data, 'vendor', ''), mac),
            "last_ssid": getattr(device_data, 'last_ssid', '') or '',
            "security": getattr(device_data, 'security', 'OPEN') or 'OPEN',
            "he_capable": getattr(device_data, 'he_capable', False),
            "device_type": getattr(device_data, 'device_type', 'WIFI'),
            "channel": (list(device_data.channels_seen)[-1] if getattr(device_data, 'channels_seen', None) else 0),
            "signal_dbm": sigs[-1] if sigs else -100,
        })
    else:
        result.update({
            "vendor": resolve_vendor('', mac),
            "last_ssid": '',
            "security": 'OPEN',
            "he_capable": False,
            "device_type": 'WIFI',
            "channel": 0,
            "signal_dbm": -100,
        })

    result["custom_name"] = getattr(state, 'custom_device_names', {}).get(mac, '')

    all_scores = score_all_devices()
    result["risk"] = next((s for s in all_scores if s["bssid"].upper() == mac), None)

    try:
        alerts = db_read(
            "SELECT timestamp, anomaly_type, severity, details FROM alerts WHERE bssid = ? ORDER BY timestamp DESC LIMIT ?",
            [mac, DEVICE_ALERTS_QUERY_LIMIT]
        )
        result["alerts"] = [{"timestamp": str(r[0]), "anomaly_type": r[1], "severity": r[2], "details": r[3]} for r in alerts]
    except (OSError, IOError):
        logger.warning(f"Could not fetch alerts for {mac}")
        result["alerts"] = []
    except (ValueError, KeyError, TypeError) as e:
        logger.error(f"Unexpected error fetching alerts for {mac}: {e}", exc_info=True)
        result["alerts"] = []

    with state.lock.read():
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
            "broadcast_rate_60s": sum(1 for t in state.ap_broadcast_rate.get(mac, []) if time.time() - t < BROADCAST_RATE_WINDOW_60S),
        }

        baseline = state.active_baseline
        if baseline and mac in (baseline.get('device_profiles', {}) if isinstance(baseline, dict) else getattr(baseline, 'device_profiles', {})):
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
            if len(beacon_times) >= BEACON_SAMPLES_MIN:
                intervals = [beacon_times[i+1] - beacon_times[i] for i in range(len(beacon_times)-1)]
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

            result["bandit"] = _detect_bandit_type(mac, getattr(device_data, 'last_ssid', '') or '')

            # Signal track analysis (clusters, histogram, multi-track)
            try:
                from signal_analysis.signal_tracks import analyze_signal_tracks
                sigs_for_tracks = list(device_data.signal_history)
                if len(sigs_for_tracks) >= 3:
                    result["signal_tracks"] = analyze_signal_tracks(sigs_for_tracks)
                else:
                    result["signal_tracks"] = None
            except Exception:
                result["signal_tracks"] = None

            # Clock skew data
            skew = state.clock_skew_cache.get(mac)
            if isinstance(skew, dict):
                result["clock_skew"] = {
                    "ppm": round(skew.get("ppm", 0), 3),
                    "r_squared": round(skew.get("r_squared", 0), 4),
                    "jitter_us": round(skew.get("jitter_us", 0), 1),
                    "sample_count": skew.get("sample_count", 0),
                }
            else:
                result["clock_skew"] = None

            # Frame count and first/last seen
            result["frame_count"] = getattr(device_data, 'frame_count', 0) or len(device_data.signal_history)
            result["first_seen"] = getattr(device_data, 'first_seen', None)
            result["last_seen"] = getattr(device_data, 'last_seen', None)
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
        logger.warning(f"Could not fetch deauth stats for {mac}")
        result["deauth_stats"] = None
    except (ImportError, ModuleNotFoundError, AttributeError) as e:
        logger.error(f"Unexpected error fetching deauth stats for {mac}: {e}", exc_info=True)
        result["deauth_stats"] = None

    try:
        engine = getattr(state, 'cross_protocol_engine', None)
        result["cross_protocol"] = (engine.get_cluster(mac) if engine and hasattr(engine, 'get_cluster') else None)
    except (OSError, IOError):
        logger.warning(f"Could not fetch cross-protocol cluster for {mac}")
        result["cross_protocol"] = None
    except (AttributeError, TypeError) as e:
        logger.error(f"Unexpected error fetching cross-protocol data for {mac}: {e}", exc_info=True)
        result["cross_protocol"] = None

    # ML profiler data
    ml_engine = getattr(state, 'ml_profiler_engine', None)
    if ml_engine and hasattr(ml_engine, 'get_device_profile'):
        result["ml_profile"] = ml_engine.get_device_profile(mac)
    else:
        result["ml_profile"] = None

    # Brand classification
    try:
        from analysis.device_brand import get_device_brand
        brand_info = get_device_brand(mac)
        if brand_info and brand_info.get("brand"):
            result["device_brand"] = {
                "brand": brand_info["brand"],
                "confidence": round(brand_info["brand_confidence"], 2),
                "chipset": brand_info.get("chipset"),
                "signals": brand_info.get("signals", []),
                "estimated": True,  # best-effort; may be wrong for randomized MACs / rogue devices
            }
        else:
            result["device_brand"] = None
    except Exception:
        result["device_brand"] = None

    return result


def api_device_detail(bssid):
    if not _valid_mac(bssid):
        return json_error("Invalid MAC address format", 400)
    bssid_upper = bssid.upper()
    bssid_lower = bssid.lower()

    with state.lock.read():
        dev = state.device_history.get(bssid_upper) or state.device_history.get(bssid_lower) or state.device_history.get(bssid)

    return jsonify(_build_device_detail(bssid_upper, dev))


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
    with state.lock.read():
        hidden_he_count = sum(
            1 for b in state.hidden_ssid_map
            if state.device_history.get(b) and getattr(state.device_history.get(b), 'he_capable', False)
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
    """Record operator feedback on alert accuracy."""
    from engines.detection_metrics import detection_metrics
    data = request.get_json(silent=True) or {}
    rule_id = data.get("rule_id", "")
    bssid = data.get("bssid", "")
    verdict = data.get("verdict", "")

    if not rule_id or not verdict:
        return json_error("rule_id and verdict required", 400)
    if verdict not in ("tp", "fp", "fn"):
        return json_error("verdict must be tp, fp, or fn", 400)

    from web.routes_ops_auth import _current_operator
    detection_metrics.record_feedback(rule_id, bssid, verdict, _current_operator())
    return jsonify({"ok": True, "metrics": detection_metrics.get_rule_metrics(rule_id)})


def register_device_routes(app):
    """Register device routes."""
    routes = [
        ('/api/device/<bssid>/detail', 'api_device_detail', api_device_detail, ['GET']),
        ('/api/device_names', 'api_device_names', api_device_names, ['GET']),
        ('/api/device_names', 'api_set_device_name', api_set_device_name, ['POST']),
        ('/api/scan/discovery', 'trigger_discovery_scan', trigger_discovery_scan, ['POST']),
        ('/api/scan/discovery/status', 'discovery_scan_status', discovery_scan_status, ['GET']),
        ('/api/mesh/status', 'mesh_detection_status', mesh_detection_status, ['GET']),
        ('/api/detection/metrics', 'api_detection_metrics', api_detection_metrics, ['GET']),
        ('/api/detection/feedback', 'api_detection_feedback', api_detection_feedback, ['POST']),
    ]
    for path, name, func, methods in routes:
        app.add_url_rule(path, name, func, methods=methods)

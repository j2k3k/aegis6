"""
Aegis-6 Engine Routes — autoencoder, adversarial, RSN, deauth baseline,
cross-protocol, attack chains, probe intel, BLE clusters, channels, zones,
hunt mode, identity, alert lifecycle.
"""
import time
import logging
from flask import jsonify, request

from config import CONFIG
from state import state
from web.validators import _valid_mac, _clamp_int, _valid_iface, _safe_int, _sanitize_error

logger = logging.getLogger("aegis6.routes.engines")


# ── Autoencoder ────────────────────────────────────────────────────────────


def api_autoencoder_status():
    if not state.autoencoder_engine:
        return jsonify({"trained": False, "error": "Engine not initialized"})
    return jsonify(state.autoencoder_engine.get_statistics())


def api_autoencoder_train():
    if not state.autoencoder_engine:
        return jsonify({"error": "Engine not initialized"}), 503
    result = state.autoencoder_engine.train()
    if "error" in result:
        return jsonify(result), 400
    state.set_service_status("Autoencoder", {"status": "running", "reason": ""})
    return jsonify(result)


def api_autoencoder_collect():
    if not state.autoencoder_engine:
        return jsonify({"error": "Engine not initialized"}), 503
    data = request.get_json() or {}
    action = data.get("action", "start")
    if action == "start":
        state.autoencoder_engine.start_collection()
        return jsonify({"status": "collecting"})
    elif action == "stop":
        return jsonify({"status": "stopped", "samples": len(state.autoencoder_engine._training_data)})
    return jsonify({"error": "Invalid action"}), 400


def api_autoencoder_info():
    if not state.autoencoder_engine:
        return jsonify({"error": "Engine not initialized"}), 503
    return jsonify(state.autoencoder_engine.get_model_info())


# ── Adversarial Detection ───────────────────────────────────────────────────


def api_adversarial_detections():
    if not state.adversarial_detector:
        return jsonify([])
    return jsonify(state.adversarial_detector.get_detections())


def api_adversarial_stats():
    if not state.adversarial_detector:
        return jsonify({"tracked_devices": 0, "detections": 0})
    return jsonify(state.adversarial_detector.get_statistics())


# ── RSN Deep Comparison ─────────────────────────────────────────────────────


def api_rsn_fingerprint(bssid):
    if not _valid_mac(bssid):
        return jsonify({"error": "Invalid MAC address format"}), 400
    if not state.rsn_compare_engine:
        return jsonify({"error": "Engine not initialized"}), 503
    fp = state.rsn_compare_engine.get_fingerprint(bssid)
    if not fp:
        return jsonify({"error": "No RSN data for this BSSID"}), 404
    return jsonify(fp)


def api_rsn_changes(bssid):
    if not _valid_mac(bssid):
        return jsonify({"error": "Invalid MAC address format"}), 400
    if not state.rsn_compare_engine:
        return jsonify([])
    return jsonify(state.rsn_compare_engine.get_changes(bssid))


def api_rsn_all_changes():
    if not state.rsn_compare_engine:
        return jsonify({})
    return jsonify(state.rsn_compare_engine.get_all_changes())


def api_rsn_stats():
    if not state.rsn_compare_engine:
        return jsonify({"tracked_bssids": 0})
    return jsonify(state.rsn_compare_engine.get_statistics())


# ── Deauth Baseline ─────────────────────────────────────────────────────────


def api_deauth_baselines():
    if not state.deauth_baseline:
        return jsonify({"tracked_sources": 0, "baselines": {}})
    return jsonify(state.deauth_baseline.get_statistics())


def api_deauth_stats(mac):
    if not _valid_mac(mac):
        return jsonify({"error": "Invalid MAC address format"}), 400
    from analysis import get_deauth_statistics
    return jsonify(get_deauth_statistics(mac))


def api_deauth_top_sources():
    n = request.args.get('n', 10, type=int)
    from analysis import get_deauth_statistics
    sources = []
    with state.lock:
        all_srcs = list(state.deauth_source_tracker.keys())
    for src in all_srcs:
        stats = get_deauth_statistics(src)
        if stats["total"] > 0:
            stats["mac"] = src
            sources.append(stats)
    sources.sort(key=lambda x: x["total"], reverse=True)
    return jsonify(sources[:n])


# ── Cross-Protocol ─────────────────────────────────────────────────────────


def api_cross_protocol_links():
    if not state.cross_protocol_engine:
        return jsonify([])
    min_conf = request.args.get('min_confidence', 0.0, type=float)
    return jsonify(state.cross_protocol_engine.get_links(min_conf))


def api_cross_protocol_cluster(mac):
    if not _valid_mac(mac):
        return jsonify({"error": "Invalid MAC address format"}), 400
    if not state.cross_protocol_engine:
        return jsonify({"error": "Engine not available"}), 503
    result = state.cross_protocol_engine.get_device_cluster(mac)
    if not result:
        return jsonify({"error": "No cluster found"}), 404
    return jsonify(result)


# ── Attack Chains ───────────────────────────────────────────────────────────


def api_attack_chains():
    if not state.attack_chain_engine:
        return jsonify([])
    n = request.args.get('n', 20, type=int)
    return jsonify(state.attack_chain_engine.get_recent_chains(n))


def api_attack_chains_stats():
    if not state.attack_chain_engine:
        return jsonify({"templates": 0, "active_chains": 0, "completed_total": 0})
    return jsonify(state.attack_chain_engine.get_statistics())


# ── Probe Intelligence ──────────────────────────────────────────────────────


def api_probe_intel_profile(mac):
    if not _valid_mac(mac):
        return jsonify({"error": "Invalid MAC address format"}), 400
    if not state.probe_intel_engine:
        return jsonify({"error": "Engine not available"}), 503
    profile = state.probe_intel_engine.get_profile(mac)
    if not profile:
        return jsonify({"error": "No profile found"}), 404
    return jsonify(profile)


def api_probe_intel_clusters():
    if not state.probe_intel_engine:
        return jsonify([])
    return jsonify(state.probe_intel_engine.get_clusters())


def api_probe_intel_rotations():
    if not state.probe_intel_engine:
        return jsonify([])
    return jsonify(state.probe_intel_engine.get_rotation_links())


def api_probe_intel_network(ssid):
    if not state.probe_intel_engine:
        return jsonify({"error": "Engine not available"}), 503
    return jsonify(state.probe_intel_engine.get_network_intel(ssid))


# ── BLE Clustering ──────────────────────────────────────────────────────────


def api_ble_clusters():
    if not state.ble_cluster_engine:
        return jsonify([])
    return jsonify(state.ble_cluster_engine.get_clusters())


def api_ble_cluster_for_mac(mac):
    if not _valid_mac(mac):
        return jsonify({"error": "Invalid MAC address format"}), 400
    if not state.ble_cluster_engine:
        return jsonify({"error": "Engine not available"}), 503
    result = state.ble_cluster_engine.get_cluster_for_mac(mac)
    if not result:
        return jsonify({"error": "No cluster found"}), 404
    return jsonify(result)


def api_ble_cluster_stats():
    if not state.ble_cluster_engine:
        return jsonify({"active_fingerprints": 0, "clusters": 0})
    return jsonify(state.ble_cluster_engine.get_statistics())


# ── Channels (MAB) ──────────────────────────────────────────────────────────


def api_channel_stats():
    sched = getattr(state, 'channel_scheduler', None)
    if not sched:
        return jsonify({"error": "Channel scheduler not available"}), 503
    return jsonify(sched.get_stats())


def api_channel_reset():
    sched = getattr(state, 'channel_scheduler', None)
    if not sched:
        return jsonify({"error": "Channel scheduler not available"}), 503
    sched.reset()
    return jsonify({"status": "reset"})


def api_channel_priority():
    sched = getattr(state, 'channel_scheduler', None)
    if not sched:
        return jsonify({"error": "Channel scheduler not available"}), 503
    n = _clamp_int(request.args.get('n', 10), 1, 100, 10)
    return jsonify(sched.get_priority_channels(n))


# ── Zones & Geofences ───────────────────────────────────────────────────────


def api_zone_summary():
    ze = getattr(state, 'zone_engine', None)
    if not ze:
        return jsonify({"error": "Zone engine not available"}), 503
    return jsonify(ze.get_zone_summary())


def api_geofences_list():
    ze = getattr(state, 'zone_engine', None)
    if not ze:
        return jsonify({"error": "Zone engine not available"}), 503
    return jsonify(ze.get_geofences())


def api_geofences_add():
    ze = getattr(state, 'zone_engine', None)
    if not ze:
        return jsonify({"error": "Zone engine not available"}), 503
    data = request.get_json()
    if not data or 'name' not in data or 'zone' not in data or 'policy' not in data:
        return jsonify({"error": "JSON body with name, zone, policy required"}), 400
    try:
        from zone_engine import Geofence, Zone
        zone = Zone(data['zone'])
        fence = Geofence(
            fence_id=data.get('fence_id', f"fence-{int(time.time())}"),
            name=data['name'], zone=zone, policy=data['policy'],
            authorized_identities=set(data.get('authorized_identities', [])),
        )
        ze.add_geofence(fence)
        return jsonify(fence.to_dict())
    except ValueError:
        return jsonify({"error": "Invalid geofence parameters"}), 400


def api_geofences_remove(fence_id):
    ze = getattr(state, 'zone_engine', None)
    if not ze:
        return jsonify({"error": "Zone engine not available"}), 503
    if ze.remove_geofence(fence_id):
        return jsonify({"status": "removed"})
    return jsonify({"error": "Geofence not found"}), 404


# ── Hunt Mode ───────────────────────────────────────────────────────────────


def api_hunt_start():
    hm = getattr(state, 'hunt_mode', None)
    if not hm:
        return jsonify({"error": "Hunt mode not available"}), 503
    data = request.get_json()
    if not data or 'mac' not in data:
        return jsonify({"error": "JSON body with 'mac' required"}), 400
    mac = data['mac'].strip().lower()
    if not _valid_mac(mac):
        return jsonify({"error": "Invalid MAC address format"}), 400
    channel = _clamp_int(data.get('channel', 0), 0, 233, 0)
    device_type = data.get('device_type', 'WIFI')
    if device_type not in ('WIFI', 'BLE'):
        device_type = 'WIFI'
    from hunt_mode import HuntTarget, lock_channel
    target = HuntTarget(
        mac=mac, channel=channel, device_type=device_type,
        ssid=str(data.get('ssid', ''))[:64],
        vendor=str(data.get('vendor', ''))[:64],
        identity_id=data.get('identity_id'),
        reason=str(data.get('reason', ''))[:128],
    )
    if target.channel and target.device_type == 'WIFI':
        iface = CONFIG.get("wifi_interface", "wlan1mon")
        if _valid_iface(iface):
            lock_channel(iface, target.channel)
    result = hm.start_hunt(target, enable_audio=bool(data.get('audio', True)))
    return jsonify(result)


def api_hunt_stop():
    hm = getattr(state, 'hunt_mode', None)
    if not hm:
        return jsonify({"error": "Hunt mode not available"}), 503
    return jsonify(hm.stop_hunt())


def api_hunt_status():
    hm = getattr(state, 'hunt_mode', None)
    if not hm:
        return jsonify({"error": "Hunt mode not available"}), 503
    return jsonify(hm.get_telemetry_dict())


def api_hunt_bearing_start():
    hm = getattr(state, 'hunt_mode', None)
    if not hm or not hm.active:
        return jsonify({"error": "No active hunt"}), 400
    data = request.get_json() or {}
    return jsonify(hm.start_bearing_scan(data.get('antenna_mode', 'omni')))


def api_hunt_bearing_sample():
    hm = getattr(state, 'hunt_mode', None)
    if not hm or not hm.active:
        return jsonify({"error": "No active hunt"}), 400
    data = request.get_json()
    if not data or 'angle' not in data:
        return jsonify({"error": "JSON body with 'angle' required"}), 400
    try:
        angle = float(data['angle']) % 360
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid angle"}), 400
    hm.feed_bearing_sample(angle)
    return jsonify({"status": "ok"})


def api_hunt_bearing_stop():
    hm = getattr(state, 'hunt_mode', None)
    if not hm:
        return jsonify({"error": "No active hunt"}), 400
    return jsonify(hm.stop_bearing_scan())


def api_hunt_heatmap():
    hm = getattr(state, 'hunt_mode', None)
    if not hm:
        return jsonify([])
    return jsonify(hm._heatmap.get_trail())


# ── Identity ────────────────────────────────────────────────────────────────


def api_identities():
    engine = getattr(state, 'identity_engine', None)
    if not engine:
        return jsonify({"error": "Identity engine not available"}), 503
    limit = _clamp_int(request.args.get('limit', 50), 1, 200, 50)
    offset = _clamp_int(request.args.get('offset', 0), 0, 100000, 0)
    identities = engine.get_all_identities()
    identities.sort(key=lambda i: i.last_seen, reverse=True)
    page = identities[offset:offset + limit]
    return jsonify({
        "total": len(identities), "offset": offset, "limit": limit,
        "identities": [engine.to_dict(i) for i in page],
    })


def api_identity_detail(identity_id):
    engine = getattr(state, 'identity_engine', None)
    if not engine:
        return jsonify({"error": "Identity engine not available"}), 503
    ident = engine.get_identity_by_id(identity_id)
    if not ident:
        return jsonify({"error": "Identity not found"}), 404
    return jsonify(engine.to_dict(ident))


def api_identity_authorize(identity_id):
    engine = getattr(state, 'identity_engine', None)
    if not engine:
        return jsonify({"error": "Identity engine not available"}), 503
    data = request.get_json()
    if not data or 'status' not in data:
        return jsonify({"error": "JSON body with 'status' required"}), 400
    try:
        engine.set_authorization(identity_id, data['status'])
        return jsonify({"status": "ok"})
    except ValueError:
        return jsonify({"error": "Invalid authorization status"}), 400


def api_identity_tag(identity_id):
    engine = getattr(state, 'identity_engine', None)
    if not engine:
        return jsonify({"error": "Identity engine not available"}), 503
    data = request.get_json()
    if not data:
        return jsonify({"error": "JSON body required"}), 400
    if 'add' in data:
        engine.add_tag(identity_id, data['add'])
    if 'remove' in data:
        engine.remove_tag(identity_id, data['remove'])
    return jsonify({"status": "ok"})


def api_identity_merge(identity_id):
    engine = getattr(state, 'identity_engine', None)
    if not engine:
        return jsonify({"error": "Identity engine not available"}), 503
    data = request.get_json()
    if not data or 'target_id' not in data:
        return jsonify({"error": "JSON body with 'target_id' required"}), 400
    result = engine.merge_identities(identity_id, data['target_id'])
    if result:
        return jsonify(engine.to_dict(result))
    return jsonify({"error": "One or both identities not found"}), 404


# ── Alert Lifecycle ────────────────────────────────────────────────────────


def api_live_alerts():
    lm = getattr(state, 'alert_lifecycle', None)
    if not lm:
        return jsonify({"error": "Alert lifecycle not available"}), 503
    return jsonify(lm.get_active_alerts())


def api_live_alert_detail(alert_id):
    lm = getattr(state, 'alert_lifecycle', None)
    if not lm:
        return jsonify({"error": "Alert lifecycle not available"}), 503
    alert = lm.get_alert(alert_id)
    if not alert:
        return jsonify({"error": "Alert not found"}), 404
    return jsonify(alert)


def api_resolve_alert(alert_id):
    lm = getattr(state, 'alert_lifecycle', None)
    if not lm:
        return jsonify({"error": "Alert lifecycle not available"}), 503
    data = request.get_json() or {}
    lm.resolve(alert_id, data.get("resolution", "operator_resolved"))
    return jsonify({"status": "resolved"})


def api_alerts_for_identity(identity_id):
    lm = getattr(state, 'alert_lifecycle', None)
    if not lm:
        return jsonify({"error": "Alert lifecycle not available"}), 503
    return jsonify(lm.get_alerts_for_identity(identity_id))


def api_lifecycle_stats():
    lm = getattr(state, 'alert_lifecycle', None)
    if not lm:
        return jsonify({"error": "Alert lifecycle not available"}), 503
    return jsonify(lm.get_stats())


# ── Combined Engine Status ──────────────────────────────────────────────────


def api_engines_status():
    engines = {}
    if state.cross_protocol_engine:
        engines["cross_protocol"] = state.cross_protocol_engine.get_statistics()
    if state.attack_chain_engine:
        engines["attack_chains"] = state.attack_chain_engine.get_statistics()
    if state.probe_intel_engine:
        engines["probe_intel"] = state.probe_intel_engine.get_statistics()
    if state.ble_cluster_engine:
        engines["ble_cluster"] = state.ble_cluster_engine.get_statistics()
    if state.autoencoder_engine:
        engines["autoencoder"] = state.autoencoder_engine.get_statistics()
    if state.adversarial_detector:
        engines["adversarial"] = state.adversarial_detector.get_statistics()
    if state.rsn_compare_engine:
        engines["rsn_compare"] = state.rsn_compare_engine.get_statistics()
    if state.deauth_baseline:
        engines["deauth_baseline"] = state.deauth_baseline.get_statistics()
    if state.behavioral_engine:
        engines["behavioral"] = {"status": "running"}
    if state.identity_engine:
        engines["identity"] = {"status": "running"}
    return jsonify(engines)


# ── Route Registration ──────────────────────────────────────────────────────


def register_engine_routes(app):
    """All advanced detection engine API endpoints."""
    app.add_url_rule('/api/autoencoder/status', 'api_autoencoder_status', api_autoencoder_status)
    app.add_url_rule('/api/autoencoder/train', 'api_autoencoder_train', api_autoencoder_train, methods=['POST'])
    app.add_url_rule('/api/autoencoder/collect', 'api_autoencoder_collect', api_autoencoder_collect, methods=['POST'])
    app.add_url_rule('/api/autoencoder/info', 'api_autoencoder_info', api_autoencoder_info)
    app.add_url_rule('/api/adversarial/detections', 'api_adversarial_detections', api_adversarial_detections)
    app.add_url_rule('/api/adversarial/stats', 'api_adversarial_stats', api_adversarial_stats)
    app.add_url_rule('/api/rsn/<bssid>', 'api_rsn_fingerprint', api_rsn_fingerprint)
    app.add_url_rule('/api/rsn/<bssid>/changes', 'api_rsn_changes', api_rsn_changes)
    app.add_url_rule('/api/rsn/all_changes', 'api_rsn_all_changes', api_rsn_all_changes)
    app.add_url_rule('/api/rsn/stats', 'api_rsn_stats', api_rsn_stats)
    app.add_url_rule('/api/deauth/baselines', 'api_deauth_baselines', api_deauth_baselines)
    app.add_url_rule('/api/deauth/stats/<mac>', 'api_deauth_stats', api_deauth_stats)
    app.add_url_rule('/api/deauth/top_sources', 'api_deauth_top_sources', api_deauth_top_sources)
    app.add_url_rule('/api/cross_protocol/links', 'api_cross_protocol_links', api_cross_protocol_links)
    app.add_url_rule('/api/cross_protocol/cluster/<mac>', 'api_cross_protocol_cluster', api_cross_protocol_cluster)
    app.add_url_rule('/api/attack_chains', 'api_attack_chains', api_attack_chains)
    app.add_url_rule('/api/attack_chains/stats', 'api_attack_chains_stats', api_attack_chains_stats)
    app.add_url_rule('/api/probe_intel/profile/<mac>', 'api_probe_intel_profile', api_probe_intel_profile)
    app.add_url_rule('/api/probe_intel/clusters', 'api_probe_intel_clusters', api_probe_intel_clusters)
    app.add_url_rule('/api/probe_intel/rotations', 'api_probe_intel_rotations', api_probe_intel_rotations)
    app.add_url_rule('/api/probe_intel/network/<ssid>', 'api_probe_intel_network', api_probe_intel_network)
    app.add_url_rule('/api/ble_clusters', 'api_ble_clusters', api_ble_clusters)
    app.add_url_rule('/api/ble_clusters/mac/<mac>', 'api_ble_cluster_for_mac', api_ble_cluster_for_mac)
    app.add_url_rule('/api/ble_clusters/stats', 'api_ble_cluster_stats', api_ble_cluster_stats)
    app.add_url_rule('/api/channels/stats', 'api_channel_stats', api_channel_stats)
    app.add_url_rule('/api/channels/reset', 'api_channel_reset', api_channel_reset, methods=['POST'])
    app.add_url_rule('/api/channels/priority', 'api_channel_priority', api_channel_priority)
    app.add_url_rule('/api/zones/summary', 'api_zone_summary', api_zone_summary)
    app.add_url_rule('/api/zones/geofences', 'api_geofences_list', api_geofences_list, methods=['GET'])
    app.add_url_rule('/api/zones/geofences', 'api_geofences_add', api_geofences_add, methods=['POST'])
    app.add_url_rule('/api/zones/geofences/<fence_id>', 'api_geofences_remove', api_geofences_remove, methods=['DELETE'])
    app.add_url_rule('/api/hunt/start', 'api_hunt_start', api_hunt_start, methods=['POST'])
    app.add_url_rule('/api/hunt/stop', 'api_hunt_stop', api_hunt_stop, methods=['POST'])
    app.add_url_rule('/api/hunt/status', 'api_hunt_status', api_hunt_status)
    app.add_url_rule('/api/hunt/bearing/start', 'api_hunt_bearing_start', api_hunt_bearing_start, methods=['POST'])
    app.add_url_rule('/api/hunt/bearing/sample', 'api_hunt_bearing_sample', api_hunt_bearing_sample, methods=['POST'])
    app.add_url_rule('/api/hunt/bearing/stop', 'api_hunt_bearing_stop', api_hunt_bearing_stop, methods=['POST'])
    app.add_url_rule('/api/hunt/heatmap', 'api_hunt_heatmap', api_hunt_heatmap)
    app.add_url_rule('/api/identities', 'api_identities', api_identities)
    app.add_url_rule('/api/identities/<identity_id>', 'api_identity_detail', api_identity_detail)
    app.add_url_rule('/api/identities/<identity_id>/authorize', 'api_identity_authorize', api_identity_authorize, methods=['PUT'])
    app.add_url_rule('/api/identities/<identity_id>/tag', 'api_identity_tag', api_identity_tag, methods=['PUT'])
    app.add_url_rule('/api/identities/<identity_id>/merge', 'api_identity_merge', api_identity_merge, methods=['POST'])
    app.add_url_rule('/api/alerts/live', 'api_live_alerts', api_live_alerts)
    app.add_url_rule('/api/alerts/live/<alert_id>', 'api_live_alert_detail', api_live_alert_detail)
    app.add_url_rule('/api/alerts/live/<alert_id>/resolve', 'api_resolve_alert', api_resolve_alert, methods=['POST'])
    app.add_url_rule('/api/alerts/identity/<identity_id>', 'api_alerts_for_identity', api_alerts_for_identity)
    app.add_url_rule('/api/alerts/lifecycle/stats', 'api_lifecycle_stats', api_lifecycle_stats)
    app.add_url_rule('/api/engines/status', 'api_engines_status', api_engines_status)

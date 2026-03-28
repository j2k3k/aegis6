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
from web.validators import _valid_mac, _clamp_int, _valid_iface, _is_valid_channel, require_live_mode
from web.middleware import require_engine, require_bridge, get_json_body

logger = logging.getLogger(__name__)


# ── Autoencoder ────────────────────────────────────────────────────────────


@require_engine('autoencoder_engine', fallback={"trained": False, "error": "Engine not initialized"})
def api_autoencoder_status(engine):
    return jsonify(engine.get_statistics())


@require_engine('autoencoder_engine')
def api_autoencoder_train(engine):
    result = engine.train()
    if "error" in result:
        return jsonify(result), 400
    state.set_service_status("Autoencoder", {"status": "running", "reason": ""})
    return jsonify(result)


@require_engine('autoencoder_engine')
def api_autoencoder_collect(engine):
    data = get_json_body()
    action = data.get("action", "start")
    if action == "start":
        engine.start_collection()
        return jsonify({})
    elif action == "stop":
        return jsonify({"samples": len(engine._training_data)})
    return jsonify({"error": "Invalid action"}), 400


@require_engine('autoencoder_engine')
def api_autoencoder_info(engine):
    return jsonify(engine.get_model_info())


# ── Adversarial Detection ───────────────────────────────────────────────────


@require_engine('adversarial_detector', fallback=[])
def api_adversarial_detections(engine):
    return jsonify(engine.get_detections())


@require_engine('adversarial_detector', fallback={"tracked_devices": 0, "detections": 0})
def api_adversarial_stats(engine):
    return jsonify(engine.get_statistics())


# ── RSN Deep Comparison ─────────────────────────────────────────────────────


@require_engine('rsn_compare_engine')
def api_rsn_fingerprint(engine, bssid):
    if not _valid_mac(bssid):
        return jsonify({"error": "Invalid MAC address format"}), 400
    fp = engine.get_fingerprint(bssid)
    if not fp:
        return jsonify({"error": "No RSN data for this BSSID"}), 404
    return jsonify(fp)


@require_engine('rsn_compare_engine', fallback=[])
def api_rsn_changes(engine, bssid):
    if not _valid_mac(bssid):
        return jsonify({"error": "Invalid MAC address format"}), 400
    return jsonify(engine.get_changes(bssid))


@require_engine('rsn_compare_engine', fallback={})
def api_rsn_all_changes(engine):
    return jsonify(engine.get_all_changes())


@require_engine('rsn_compare_engine', fallback={"tracked_bssids": 0})
def api_rsn_stats(engine):
    return jsonify(engine.get_statistics())


# ── Deauth Baseline ─────────────────────────────────────────────────────────


@require_engine('deauth_baseline', fallback={"tracked_sources": 0, "baselines": {}})
def api_deauth_baselines(engine):
    return jsonify(engine.get_statistics())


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
        all_srcs = list(getattr(state, 'deauth_source_tracker', {}).keys())
    for src in all_srcs:
        stats = get_deauth_statistics(src)
        if stats["total"] > 0:
            stats["mac"] = src
            sources.append(stats)
    sources.sort(key=lambda x: x["total"], reverse=True)
    return jsonify(sources[:n])


# ── Cross-Protocol ─────────────────────────────────────────────────────────


@require_engine('cross_protocol_engine', fallback=[])
def api_cross_protocol_links(engine):
    min_conf = request.args.get('min_confidence', 0.0, type=float)
    return jsonify(engine.get_links(min_conf))


@require_engine('cross_protocol_engine')
def api_cross_protocol_cluster(engine, mac):
    if not _valid_mac(mac):
        return jsonify({"error": "Invalid MAC address format"}), 400
    result = engine.get_device_cluster(mac)
    if not result:
        return jsonify({"error": "No cluster found"}), 404
    return jsonify(result)


# ── Attack Chains ───────────────────────────────────────────────────────────


@require_engine('attack_chain_engine', fallback=[])
def api_attack_chains(engine):
    n = request.args.get('n', 20, type=int)
    return jsonify(engine.get_recent_chains(n))


@require_engine('attack_chain_engine', fallback={"templates": 0, "active_chains": 0, "completed_total": 0})
def api_attack_chains_stats(engine):
    return jsonify(engine.get_statistics())


# ── Probe Intelligence ──────────────────────────────────────────────────────


@require_engine('probe_intel_engine')
def api_probe_intel_profile(engine, mac):
    if not _valid_mac(mac):
        return jsonify({"error": "Invalid MAC address format"}), 400
    profile = engine.get_profile(mac)
    if not profile:
        return jsonify({"error": "No profile found"}), 404
    return jsonify(profile)


@require_engine('probe_intel_engine', fallback=[])
def api_probe_intel_clusters(engine):
    return jsonify(engine.get_clusters())


@require_engine('probe_intel_engine', fallback=[])
def api_probe_intel_rotations(engine):
    return jsonify(engine.get_rotation_links())


@require_engine('probe_intel_engine')
def api_probe_intel_network(engine, ssid):
    return jsonify(engine.get_network_intel(ssid))


# ── BLE Clustering ──────────────────────────────────────────────────────────


@require_engine('ble_cluster_engine', fallback=[])
def api_ble_clusters(engine):
    return jsonify(engine.get_clusters())


@require_engine('ble_cluster_engine')
def api_ble_cluster_for_mac(engine, mac):
    if not _valid_mac(mac):
        return jsonify({"error": "Invalid MAC address format"}), 400
    result = engine.get_cluster_for_mac(mac)
    if not result:
        return jsonify({"error": "No cluster found"}), 404
    return jsonify(result)


@require_engine('ble_cluster_engine', fallback={"active_fingerprints": 0, "clusters": 0})
def api_ble_cluster_stats(engine):
    return jsonify(engine.get_statistics())


# ── Channels (MAB) ──────────────────────────────────────────────────────────


@require_engine('channel_scheduler')
def api_channel_stats(engine):
    return jsonify(engine.get_stats())


@require_engine('channel_scheduler')
def api_channel_reset(engine):
    engine.reset()
    return jsonify({})


@require_engine('channel_scheduler')
def api_channel_priority(engine):
    n = _clamp_int(request.args.get('n', 10), 1, 100, 10)
    return jsonify(engine.get_priority_channels(n))


# ── Zones & Geofences ───────────────────────────────────────────────────────


@require_engine('zone_engine')
def api_zone_summary(engine):
    return jsonify(engine.get_zone_summary())


@require_engine('zone_engine')
def api_geofences_list(engine):
    return jsonify(engine.get_geofences())


@require_engine('zone_engine')
def api_geofences_add(engine):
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
        engine.add_geofence(fence)
        return jsonify(fence.to_dict())
    except ValueError:
        return jsonify({"error": "Invalid geofence parameters"}), 400


@require_engine('zone_engine')
def api_geofences_remove(engine, fence_id):
    if not engine.remove_geofence(fence_id):
        return jsonify({"error": "Geofence not found"}), 404
    return jsonify({})


# ── Hunt Mode ───────────────────────────────────────────────────────────────


@require_live_mode
@require_engine('hunt_mode')
def api_hunt_start(engine):
    data = request.get_json()
    if not data or 'mac' not in data:
        return jsonify({"error": "JSON body with 'mac' required"}), 400
    mac = data['mac'].strip().lower()
    if not _valid_mac(mac):
        return jsonify({"error": "Invalid MAC address format"}), 400
    # Validate channel: 0=auto, 1-14 (2.4GHz), 32-177 (5GHz), 1-233 (6GHz)
    channel = _clamp_int(data.get('channel', 0), 0, 233, 0)
    if not _is_valid_channel(channel):
        return jsonify({"error": f"Invalid channel {channel}. Valid: 0 (auto), 1-14 (2.4GHz), 32-177 (5GHz), 1-233 (6GHz)"}), 400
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
    result = engine.start_hunt(target, enable_audio=bool(data.get('audio', True)))
    return jsonify(result)


@require_live_mode
@require_engine('hunt_mode')
def api_hunt_stop(engine):
    return jsonify(engine.stop_hunt())


@require_live_mode
@require_engine('hunt_mode')
def api_hunt_status(engine):
    return jsonify(engine.get_telemetry_dict())


@require_live_mode
def api_hunt_bearing_start():
    hm = getattr(state, 'hunt_mode', None)
    if not hm or not hm.active:
        return jsonify({"error": "No active hunt"}), 400
    data = get_json_body()
    return jsonify(hm.start_bearing_scan(data.get('antenna_mode', 'omni')))


@require_live_mode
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
    return jsonify({})


@require_live_mode
def api_hunt_bearing_stop():
    hm = getattr(state, 'hunt_mode', None)
    if not hm:
        return jsonify({"error": "No active hunt"}), 400
    return jsonify(hm.stop_bearing_scan())


@require_live_mode
@require_engine('hunt_mode', fallback=[])
def api_hunt_heatmap(engine):
    return jsonify(engine._heatmap.get_trail())


# ── Identity ────────────────────────────────────────────────────────────────


@require_engine('identity_engine')
def api_identities(engine):
    limit = _clamp_int(request.args.get('limit', 50), 1, 200, 50)
    offset = _clamp_int(request.args.get('offset', 0), 0, 100000, 0)
    identities = engine.get_all_identities()
    identities.sort(key=lambda i: i.last_seen, reverse=True)
    page = identities[offset:offset + limit]
    return jsonify({
        "total": len(identities), "offset": offset, "limit": limit,
        "identities": [engine.to_dict(i) for i in page],
    })


@require_engine('identity_engine')
def api_identity_detail(engine, identity_id):
    ident = engine.get_identity_by_id(identity_id)
    if not ident:
        return jsonify({"error": "Identity not found"}), 404
    return jsonify(engine.to_dict(ident))


@require_engine('identity_engine')
def api_identity_authorize(engine, identity_id):
    data = request.get_json()
    if not data or 'status' not in data:
        return jsonify({"error": "JSON body with 'status' required"}), 400
    try:
        engine.set_authorization(identity_id, data['status'])
        return jsonify({})
    except ValueError:
        return jsonify({"error": "Invalid authorization status"}), 400


@require_engine('identity_engine')
def api_identity_tag(engine, identity_id):
    data = request.get_json()
    if not data:
        return jsonify({"error": "JSON body required"}), 400
    if 'add' in data:
        engine.add_tag(identity_id, data['add'])
    if 'remove' in data:
        engine.remove_tag(identity_id, data['remove'])
    return jsonify({})


@require_engine('identity_engine')
def api_identity_merge(engine, identity_id):
    data = request.get_json()
    if not data or 'target_id' not in data:
        return jsonify({"error": "JSON body with 'target_id' required"}), 400
    result = engine.merge_identities(identity_id, data['target_id'])
    if result:
        return jsonify(engine.to_dict(result))
    return jsonify({"error": "One or both identities not found"}), 404


# ── Alert Lifecycle ────────────────────────────────────────────────────────


@require_engine('alert_lifecycle')
def api_live_alerts(engine):
    return jsonify(engine.get_active_alerts())


@require_engine('alert_lifecycle')
def api_live_alert_detail(engine, alert_id):
    alert = engine.get_alert(alert_id)
    if not alert:
        return jsonify({"error": "Alert not found"}), 404
    return jsonify(alert)


@require_engine('alert_lifecycle')
def api_resolve_alert(engine, alert_id):
    data = get_json_body()
    engine.resolve(alert_id, data.get("resolution", "operator_resolved"))
    return jsonify({})


@require_engine('alert_lifecycle')
def api_alerts_for_identity(engine, identity_id):
    return jsonify(engine.get_alerts_for_identity(identity_id))


@require_engine('alert_lifecycle')
def api_lifecycle_stats(engine):
    return jsonify(engine.get_stats())


# ── Combined Engine Status ──────────────────────────────────────────────────


def api_engines_status():
    engines = {}
    _ENGINE_MAP = [
        ("cross_protocol", "cross_protocol_engine"),
        ("attack_chains", "attack_chain_engine"),
        ("probe_intel", "probe_intel_engine"),
        ("ble_cluster", "ble_cluster_engine"),
        ("autoencoder", "autoencoder_engine"),
        ("adversarial", "adversarial_detector"),
        ("rsn_compare", "rsn_compare_engine"),
        ("deauth_baseline", "deauth_baseline"),
    ]
    for label, attr in _ENGINE_MAP:
        eng = getattr(state, attr, None)
        if eng:
            engines[label] = eng.get_statistics()
    if state.behavioral_engine:
        engines["behavioral"] = {"status": "running"}
    if state.identity_engine:
        engines["identity"] = {"status": "running"}
    return jsonify(engines)


# ── Mesh Clusters ──────────────────────────────────────────────────────────


def api_mesh_clusters():
    """Return all detected mesh clusters with classification and RSSI spatial data."""
    from detection.mesh import check_rssi_spatial_consistency

    with state.lock:
        clusters = getattr(state, 'mesh_clusters', {})
        cluster_ids = list(clusters.keys())
        result = []
        for cid, cluster in clusters.items():
            result.append({
                "cluster_id": cid,
                "ssid": cluster.get("ssid", ""),
                "oui": cluster.get("oui", ""),
                "vendor": cluster.get("vendor"),
                "node_count": cluster.get("node_count", 0),
                "bssids": list(cluster.get("bssids", set())),
                "classification": cluster.get("classification", "unknown"),
                "is_802_11s": cluster.get("is_802_11s", False),
                "is_easymesh": cluster.get("is_easymesh", False),
                "unique_hashes": cluster.get("unique_hashes", 0),
                "last_updated": cluster.get("last_updated", 0),
            })

    # Enrich with RSSI spatial consistency (outside state.lock)
    for entry in result:
        rssi_data = check_rssi_spatial_consistency(entry["cluster_id"])
        if rssi_data:
            entry["rssi_spatial"] = {
                "mean_rssi": rssi_data["mean_rssi"],
                "std_rssi": rssi_data["std_rssi"],
                "spread": rssi_data["spread"],
                "co_located": rssi_data["co_located"],
            }

    return jsonify(result)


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
    app.add_url_rule('/api/mesh_clusters', 'api_mesh_clusters', api_mesh_clusters)

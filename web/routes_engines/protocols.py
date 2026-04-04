"""
Engine routes: cross-protocol correlation, attack chains, probe intelligence, BLE clustering.
"""
import logging
from flask import jsonify, request

from web.validators import _valid_mac
from web.middleware import require_engine
from web.responses import json_error

logger = logging.getLogger(__name__)


# ── Cross-Protocol ─────────────────────────────────────────────────────────


@require_engine('cross_protocol_engine', fallback=[])
def api_cross_protocol_links(engine):
    min_conf = request.args.get('min_confidence', 0.0, type=float)
    return jsonify(engine.get_links(min_conf))


@require_engine('cross_protocol_engine')
def api_cross_protocol_cluster(engine, mac):
    if not _valid_mac(mac):
        return json_error("Invalid MAC address format", 400)
    result = engine.get_device_cluster(mac)
    if not result:
        return json_error("No cluster found", 404)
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
        return json_error("Invalid MAC address format", 400)
    profile = engine.get_profile(mac)
    if not profile:
        return json_error("No profile found", 404)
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
        return json_error("Invalid MAC address format", 400)
    result = engine.get_cluster_for_mac(mac)
    if not result:
        return json_error("No cluster found", 404)
    return jsonify(result)


@require_engine('ble_cluster_engine', fallback={"active_fingerprints": 0, "clusters": 0})
def api_ble_cluster_stats(engine):
    return jsonify(engine.get_statistics())


def register_protocol_routes(app):
    # Cross-protocol
    app.add_url_rule('/api/cross_protocol/links', 'api_cross_protocol_links', api_cross_protocol_links)
    app.add_url_rule('/api/cross_protocol/cluster/<mac>', 'api_cross_protocol_cluster', api_cross_protocol_cluster)
    # Attack chains
    app.add_url_rule('/api/attack_chains', 'api_attack_chains', api_attack_chains)
    app.add_url_rule('/api/attack_chains/stats', 'api_attack_chains_stats', api_attack_chains_stats)
    # Probe intel
    app.add_url_rule('/api/probe_intel/profile/<mac>', 'api_probe_intel_profile', api_probe_intel_profile)
    app.add_url_rule('/api/probe_intel/clusters', 'api_probe_intel_clusters', api_probe_intel_clusters)
    app.add_url_rule('/api/probe_intel/rotations', 'api_probe_intel_rotations', api_probe_intel_rotations)
    app.add_url_rule('/api/probe_intel/network/<ssid>', 'api_probe_intel_network', api_probe_intel_network)
    # BLE clusters
    app.add_url_rule('/api/ble_clusters', 'api_ble_clusters', api_ble_clusters)
    app.add_url_rule('/api/ble_clusters/mac/<mac>', 'api_ble_cluster_for_mac', api_ble_cluster_for_mac)
    app.add_url_rule('/api/ble_clusters/stats', 'api_ble_cluster_stats', api_ble_cluster_stats)

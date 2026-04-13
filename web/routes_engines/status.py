"""
Engine routes: combined engine status, mesh clusters, credential leak detection.
"""
import logging
from flask import jsonify

from state import state
from web.middleware import require_engine

logger = logging.getLogger(__name__)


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
        ("ml_profiler", "ml_profiler_engine"),
    ]
    for label, attr in _ENGINE_MAP:
        eng = getattr(state, attr, None)
        if eng:
            engines[label] = eng.get_statistics()
    if state.behavioral_engine:
        engines["behavioral"] = {"status": "running"}
    if state.identity_engine:
        engines["identity"] = {"status": "running"}

    # Include memory pressure info
    memory_info = state.check_memory_pressure()
    engines["memory"] = {
        "status": memory_info["status"],
        "warnings": memory_info["warnings"],
        "total_tracked_objects": memory_info["total_tracked_objects"],
    }

    return jsonify(engines)


# ── Mesh Clusters ──────────────────────────────────────────────────────────


def api_mesh_clusters():
    """Return all detected mesh clusters with classification and RSSI spatial data."""
    from detection.mesh import check_rssi_spatial_consistency

    with state.lock.read():
        clusters = getattr(state, 'mesh_clusters', {})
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


# ── Credential Leak Detection ──────────────────────────────────────────────


@require_engine('credential_leak_engine', fallback={"networks_tracked": 0, "networks_leaked": 0})
def api_credential_leak_stats(engine):
    """Credential leak engine statistics."""
    return jsonify(engine.get_statistics())


@require_engine('credential_leak_engine', fallback=[])
def api_credential_leak_networks(engine):
    """List networks with known-compromised credentials."""
    return jsonify(engine.get_leaked_networks())


# ── Spectrum Anomaly Detection ──────────────────────────────────────────

def api_spectrum():
    """Get spectrum health report."""
    from engines.spectrum_anomaly import spectrum_analyzer
    return jsonify(spectrum_analyzer.get_spectrum_report())


def register_status_routes(app):
    app.add_url_rule('/api/engines/status', 'api_engines_status', api_engines_status)
    app.add_url_rule('/api/mesh_clusters', 'api_mesh_clusters', api_mesh_clusters)
    app.add_url_rule('/api/credential_leak/stats', 'api_credential_leak_stats', api_credential_leak_stats)
    app.add_url_rule('/api/credential_leak/networks', 'api_credential_leak_networks', api_credential_leak_networks)
    app.add_url_rule('/api/spectrum', 'api_spectrum', api_spectrum)

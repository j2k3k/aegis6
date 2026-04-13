"""
Engine routes: autoencoder, adversarial detection, RSN deep comparison, deauth baseline.
"""
import logging
from typing import Any
from flask import jsonify, request

from state import state
from web.validators import _valid_mac
from web.middleware import require_engine, get_json_body, require_confirmation
from web.responses import json_ok, json_error
from web.route_constants import SUSPICIOUS_DEAUTH_CODES
from web.routes_engines._constants import (
    DEAUTH_TOP_SOURCES_DEFAULT, DEAUTH_SOURCES_ANALYZE_MAX,
    DEAUTH_SOURCES_DISPLAY_MAX,
)

logger = logging.getLogger(__name__)


# ── Autoencoder ────────────────────────────────────────────────────────────


@require_engine('autoencoder_engine', fallback={"trained": False, "error": "Engine not initialized"})
def api_autoencoder_status(engine):
    return jsonify(engine.get_statistics())


@require_confirmation
@require_engine('autoencoder_engine')
def api_autoencoder_train(engine):
    result = engine.train()
    if "error" in result:
        return jsonify(result), 400
    state.set_service_status("Autoencoder", {"status": "running", "reason": ""})
    return jsonify(result)


@require_confirmation
@require_engine('autoencoder_engine')
def api_autoencoder_collect(engine):
    data = get_json_body()
    action = data.get("action", "start")
    if action == "start":
        engine.start_collection()
        return json_ok()
    elif action == "stop":
        with engine._lock:
            engine._collecting = False
        return jsonify({"samples": len(engine._training_data), "collecting": False})
    return json_error("Invalid action", 400)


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
        return json_error("Invalid MAC address format", 400)
    fp = engine.get_fingerprint(bssid)
    if not fp:
        return json_error("No RSN data for this BSSID", 404)
    return jsonify(fp)


@require_engine('rsn_compare_engine', fallback=[])
def api_rsn_changes(engine, bssid):
    if not _valid_mac(bssid):
        return json_error("Invalid MAC address format", 400)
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
        return json_error("Invalid MAC address format", 400)
    from analysis import get_deauth_statistics
    return jsonify(get_deauth_statistics(mac))


def api_deauth_top_sources():
    n = request.args.get('n', DEAUTH_TOP_SOURCES_DEFAULT, type=int)
    from analysis import get_deauth_statistics
    sources = []
    with state.lock.read():
        all_srcs = list(getattr(state, 'deauth_source_tracker', {}).keys())
    for src in all_srcs:
        stats = get_deauth_statistics(src)
        if stats["total"] > 0:
            stats["mac"] = src
            sources.append(stats)
    sources.sort(key=lambda x: x["total"], reverse=True)
    return jsonify(sources[:n])


def api_disconnect_stats():
    """Combined disconnect analytics: baselines, reason codes, top sources."""
    engine = getattr(state, 'deauth_baseline', None)
    data: dict[str, Any] = {
        "baselines": {},
        "reason_codes": {"per_source": {}, "global_distribution": {}, "suspicious_codes": SUSPICIOUS_DEAUTH_CODES, "code_names": {}},
        "top_sources": [],
        "tracked_sources": 0,
    }
    if engine:
        stats = engine.get_statistics()
        if stats:
            data["baselines"] = stats.get("baselines", {})
            data["reason_codes"] = stats.get("reason_codes", data["reason_codes"])
            data["tracked_sources"] = stats.get("tracked_sources", 0)

    # Top sources by recent rate
    from analysis import get_deauth_statistics
    with state.lock.read():
        all_srcs = list(getattr(state, 'deauth_source_tracker', {}).keys())
    sources = []
    for src in all_srcs[:DEAUTH_SOURCES_ANALYZE_MAX]:
        s = get_deauth_statistics(src)
        if s["total"] > 0:
            s["mac"] = src
            baseline = data["baselines"].get(src.upper(), {})
            s["baseline_mean"] = baseline.get("mean", 0)
            s["baseline_std"] = baseline.get("std", 0)
            sources.append(s)
    sources.sort(key=lambda x: x["rate_1m"], reverse=True)
    data["top_sources"] = sources[:DEAUTH_SOURCES_DISPLAY_MAX]
    return jsonify(data)


def register_detection_routes(app):
    # Autoencoder
    app.add_url_rule('/api/autoencoder/status', 'api_autoencoder_status', api_autoencoder_status)
    app.add_url_rule('/api/autoencoder/train', 'api_autoencoder_train', api_autoencoder_train, methods=['POST'])
    app.add_url_rule('/api/autoencoder/collect', 'api_autoencoder_collect', api_autoencoder_collect, methods=['POST'])
    app.add_url_rule('/api/autoencoder/info', 'api_autoencoder_info', api_autoencoder_info)
    # Adversarial
    app.add_url_rule('/api/adversarial/detections', 'api_adversarial_detections', api_adversarial_detections)
    app.add_url_rule('/api/adversarial/stats', 'api_adversarial_stats', api_adversarial_stats)
    # RSN
    app.add_url_rule('/api/rsn/<bssid>', 'api_rsn_fingerprint', api_rsn_fingerprint)
    app.add_url_rule('/api/rsn/<bssid>/changes', 'api_rsn_changes', api_rsn_changes)
    app.add_url_rule('/api/rsn/all_changes', 'api_rsn_all_changes', api_rsn_all_changes)
    app.add_url_rule('/api/rsn/stats', 'api_rsn_stats', api_rsn_stats)
    # Deauth
    app.add_url_rule('/api/deauth/baselines', 'api_deauth_baselines', api_deauth_baselines)
    app.add_url_rule('/api/deauth/stats/<mac>', 'api_deauth_stats', api_deauth_stats)
    app.add_url_rule('/api/deauth/top_sources', 'api_deauth_top_sources', api_deauth_top_sources)
    app.add_url_rule('/api/deauth/disconnect_stats', 'api_disconnect_stats', api_disconnect_stats)

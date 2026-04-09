"""
Aegis-6 Operations — AirSnitch state and tracking routes.
Covers gateways, MAC-to-BSSID mapping, sequence tracking, mesh detection, and broadcast rates.
"""
import time
import logging
from flask import jsonify, request

from config import CONFIG
from state import state
from web.responses import json_page

logger = logging.getLogger(__name__)

# Constants
RECENT_ACTIVITY_WINDOW_10S = 10
RECENT_ACTIVITY_WINDOW_60S = 60
BROADCAST_RATE_WINDOW_60S = 60
MAX_PAGINATION_LIMIT = 1000
MAX_PAGINATION_OFFSET = 100000


def api_airsnitch_gateways():
    with state.lock.read():
        return jsonify({
            "auto_detected": list(getattr(state, 'known_gateways', set())),
            "configured": CONFIG.get("known_gateway_macs", []),
        })


def api_airsnitch_mac_bssid():
    with state.lock.read():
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

    with state.lock.read():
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
    with state.lock.read():
        beacons = [{"bssid": b, **info} for b, info in state.mesh_beacons.items()]
        actions = {mac: list(cats) for mac, cats in state.mesh_action_sources.items()}
    return jsonify({"mesh_beacons": beacons, "mesh_action_sources": actions})


def api_airsnitch_broadcast():
    now = time.time()
    with state.lock.read():
        rates = {}
        for bssid, history in state.ap_broadcast_rate.items():
            recent_10s = sum(1 for t in history if now - t < RECENT_ACTIVITY_WINDOW_10S)
            recent_60s = sum(1 for t in history if now - t < RECENT_ACTIVITY_WINDOW_60S)
            if recent_60s > 0:
                rates[bssid] = {"frames_10s": recent_10s, "frames_60s": recent_60s}
    return jsonify(rates)


def register_airsnitch_routes(app):
    """Register AirSnitch routes."""
    app.add_url_rule('/api/airsnitch/gateways', 'api_airsnitch_gateways', api_airsnitch_gateways)
    app.add_url_rule('/api/airsnitch/mac_bssid_map', 'api_airsnitch_mac_bssid', api_airsnitch_mac_bssid)
    app.add_url_rule('/api/airsnitch/seq_tracker', 'api_airsnitch_seq_tracker', api_airsnitch_seq_tracker)
    app.add_url_rule('/api/airsnitch/mesh', 'api_airsnitch_mesh', api_airsnitch_mesh)
    app.add_url_rule('/api/airsnitch/broadcast_rates', 'api_airsnitch_broadcast', api_airsnitch_broadcast)

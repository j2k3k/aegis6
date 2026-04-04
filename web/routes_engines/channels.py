"""
Engine routes: MAB channel scheduler, channel state analysis, signal tracks.
"""
import logging
from flask import jsonify, request

from state import state
from web.validators import _valid_mac, _clamp_int
from web.middleware import require_engine, require_confirmation
from web.responses import json_ok, json_error

logger = logging.getLogger(__name__)


def _get_or_create_channel_analyzer():
    """Thread-safe on-demand creation of the channel analyzer singleton."""
    analyzer = getattr(state, 'channel_analyzer', None)
    if analyzer:
        return analyzer
    with state.lock:
        # Double-check under lock
        analyzer = getattr(state, 'channel_analyzer', None)
        if analyzer:
            return analyzer
        from engines.channel_analysis import ChannelAnalyzer
        analyzer = ChannelAnalyzer()
        state.channel_analyzer = analyzer
        analyzer.learn_expected_from_baseline()
        return analyzer


# ── Channels (MAB) ──────────────────────────────────────────────────────────


@require_engine('channel_scheduler')
def api_channel_stats(engine):
    return jsonify(engine.get_stats())


@require_confirmation
@require_engine('channel_scheduler')
def api_channel_reset(engine):
    engine.reset()
    return json_ok()


@require_engine('channel_scheduler')
def api_channel_priority(engine):
    n = _clamp_int(request.args.get('n', 10), 1, 100, 10)
    return jsonify(engine.get_priority_channels(n))


def api_channel_state():
    """Full channel state analysis — utilization, congestion, DFS, unexpected channels."""
    return jsonify(_get_or_create_channel_analyzer().compute_state())


def api_channel_timeline(mac):
    """Per-device channel hopping timeline."""
    if not _valid_mac(mac):
        return json_error("Invalid MAC address format", 400)
    return jsonify(_get_or_create_channel_analyzer().get_device_channel_timeline(mac))


def api_channel_expected():
    """Get/set expected channels per SSID."""
    if request.method == 'GET':
        analyzer = getattr(state, 'channel_analyzer', None)
        if not analyzer:
            return json_ok()
        return jsonify(analyzer.get_expected_channels())
    else:
        # POST requires confirmation header
        if request.headers.get('X-Confirm', '').lower() != 'yes':
            return json_error("Confirmation required — set X-Confirm: yes header", 403)
        data = request.get_json(silent=True) or {}
        ssid = data.get('ssid', '').strip()
        channels = data.get('channels', [])
        if not ssid:
            return json_error("ssid required", 400)
        analyzer = _get_or_create_channel_analyzer()
        analyzer.set_expected_channels(ssid, set(channels))
        return jsonify({"status": "ok", "ssid": ssid, "channels": sorted(channels)})


# ── Multi-Signal Track Detection (Sprint 4) ────────────────────────────────


def api_signal_tracks(mac):
    """Get signal track analysis for a specific device."""
    if not _valid_mac(mac):
        return json_error("Invalid MAC address format", 400)
    mac = mac.upper()
    dev = state.device_history.get(mac)
    if not dev:
        return json_error("Device not found", 404)
    from signal_analysis.signal_tracks import analyze_signal_tracks
    return jsonify(analyze_signal_tracks(list(dev.signal_history)))


def api_multi_track_devices():
    """List all devices with multi-signal-track anomalies."""
    from signal_analysis.signal_tracks import get_multi_track_devices
    return jsonify(get_multi_track_devices())


def register_channel_routes(app):
    # MAB scheduler
    app.add_url_rule('/api/channels/stats', 'api_channel_stats', api_channel_stats)
    app.add_url_rule('/api/channels/reset', 'api_channel_reset', api_channel_reset, methods=['POST'])
    app.add_url_rule('/api/channels/priority', 'api_channel_priority', api_channel_priority)
    # Channel state analysis
    app.add_url_rule('/api/channels/state', 'api_channel_state', api_channel_state)
    app.add_url_rule('/api/channels/timeline/<mac>', 'api_channel_timeline', api_channel_timeline)
    app.add_url_rule('/api/channels/expected', 'api_channel_expected', api_channel_expected, methods=['GET', 'POST'])
    # Signal tracks
    app.add_url_rule('/api/signal_tracks/<mac>', 'api_signal_tracks', api_signal_tracks)
    app.add_url_rule('/api/signal_tracks/multi', 'api_multi_track_devices', api_multi_track_devices)

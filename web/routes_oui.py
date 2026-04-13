"""
Aegis-6 OUI Routes — vendor database, muting, classification, tags, SSID muting.

Endpoints:
  - OUI database: download, status, reload, search, muting, unmuting
  - OUI classification: stats, classify, tags, tag_set, tag_remove
  - SSID muting: muted list, mute, unmute
"""
import os
from datetime import datetime
from flask import jsonify, request

from config import CONFIG
from state import state
from analysis import normalize_oui_prefix
from web.responses import json_error, json_status
from web.middleware import require_confirmation
from web.validators import _valid_ssid
from web.route_constants import (
    MIN_OUI_SEARCH_LENGTH,
    MAX_OUI_SEARCH_LENGTH,
    MAX_OUI_SEARCH_RESULTS,
    OUI_PREFIX_MIN_LENGTH,
)


# ── OUI Database Management ────────────────────────────────────

@require_confirmation
def api_oui_download():
    from system_control import download_oui_database
    ok, msg = download_oui_database()
    return json_status("ok" if ok else "error", 200 if ok else 400, message=msg)


def api_oui_status():
    path = CONFIG["oui_path"]
    if os.path.exists(path):
        stat = os.stat(path)
        return jsonify({
            "found": True,
            "size_kb": round(stat.st_size / 1024, 1),
            "size_bytes": stat.st_size,
            "modified": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M"),
            "last_updated": datetime.fromtimestamp(stat.st_mtime).isoformat(),
            "loaded": len(state.oui_db),
            "entries": len(state.oui_db),
        })
    return jsonify({"found": False, "loaded": 0, "entries": 0})


@require_confirmation
def api_oui_reload():
    from oui import load_oui_database
    try:
        load_oui_database()
        return json_status("ok", message=f"Loaded {len(state.oui_db)} vendors")
    except Exception as e:
        return json_error("OUI reload failed", 500, exc=e)


def api_oui_search():
    q = request.args.get('q', '').strip().upper()
    if len(q) < MIN_OUI_SEARCH_LENGTH:
        return jsonify([])
    if len(q) > MAX_OUI_SEARCH_LENGTH:
        return json_error(f"Search query too long (max {MAX_OUI_SEARCH_LENGTH} chars)", 400)
    with state.lock.read():
        snapshot = list(state.oui_db.items())
    results = []
    for prefix, vendor in snapshot:
        if q in prefix or q in vendor.upper():
            results.append({"prefix": prefix, "vendor": vendor})
            if len(results) >= MAX_OUI_SEARCH_RESULTS:
                break
    return jsonify(results)


# ── OUI Muting ────────────────────────────────────────────────

def api_oui_muted():
    with state.lock.read():
        return jsonify(sorted(state.muted_ouis))


@require_confirmation
def api_oui_mute():
    data = request.get_json(silent=True) or {}
    prefix = normalize_oui_prefix(data.get('prefix', ''))
    if len(prefix) < OUI_PREFIX_MIN_LENGTH:
        return json_error("OUI prefix must be 6 hex chars", 400)
    with state.lock:
        state.muted_ouis.add(prefix)
        count = len(state.muted_ouis)
    return json_status("muted", prefix=prefix, count=count)


@require_confirmation
def api_oui_unmute():
    data = request.get_json(silent=True) or {}
    prefix = normalize_oui_prefix(data.get('prefix', ''))
    with state.lock:
        state.muted_ouis.discard(prefix)
    return json_status("unmuted", prefix=prefix)


# ── OUI Classification ─────────────────────────────────────────

def api_oui_stats():
    """Return OUI/vendor statistics: distribution, class breakdown, tags, new vendors."""
    from oui import get_oui_stats
    return jsonify(get_oui_stats())


def api_oui_classify(mac):
    """Classify a single device by MAC address."""
    from oui import classify_device, get_vendor
    vendor = get_vendor(mac)
    dev = state.get_device(mac)
    cls_info = classify_device(mac, vendor, dev)
    cls_info["vendor"] = vendor
    cls_info["mac"] = mac
    return jsonify(cls_info)


# ── OUI Tags ───────────────────────────────────────────────────

def api_oui_tags():
    """Return all custom OUI tags."""
    from oui import get_all_oui_tags
    return jsonify(get_all_oui_tags())


@require_confirmation
def api_oui_tag_set():
    """Set a custom tag on an OUI prefix."""
    from oui import set_oui_tag
    data = request.get_json(silent=True) or {}
    prefix = normalize_oui_prefix(data.get('prefix', ''))
    tag = data.get('tag', '').strip()
    note = data.get('note', '').strip()
    if not prefix:
        return json_error("prefix required", 400)
    if tag not in ("trusted", "suspicious", "banned"):
        return json_error("tag must be trusted, suspicious, or banned", 400)
    set_oui_tag(prefix, tag, note)
    return json_status("tagged", prefix=prefix, tag=tag)


@require_confirmation
def api_oui_tag_remove():
    """Remove a custom tag from an OUI prefix."""
    from oui import remove_oui_tag
    data = request.get_json(silent=True) or {}
    prefix = normalize_oui_prefix(data.get('prefix', ''))
    if not prefix:
        return json_error("prefix required", 400)
    remove_oui_tag(prefix)
    return json_status("removed", prefix=prefix)


# ── SSID Muting ────────────────────────────────────────────────

def api_ssid_muted():
    with state.lock.read():
        return jsonify(sorted(state.muted_ssids))


@require_confirmation
def api_ssid_mute():
    data = request.get_json(silent=True) or {}
    ssid = data.get('ssid', '').strip()
    if not ssid:
        return json_error("ssid required", 400)
    if not _valid_ssid(ssid):
        return json_error("Invalid SSID (1-32 UTF-8 chars, no control chars)", 400)
    authorized_count = 0
    with state.lock:
        state.muted_ssids.add(ssid)
        tracked_bssids = state.muted_ssid_authorized_bssids.setdefault(ssid, set())
        bssid_set = state.ssid_bssid_map.get(ssid, set())
        for bssid, _sec in bssid_set:
            if bssid not in state.authorized_devices:
                state.authorized_devices.add(bssid)
                tracked_bssids.add(bssid)
                authorized_count += 1
        muted_count = len(state.muted_ssids)
    return json_status("muted", ssid=ssid, muted_count=muted_count, authorized_bssids=authorized_count)


@require_confirmation
def api_ssid_unmute():
    data = request.get_json(silent=True) or {}
    ssid = data.get('ssid', '').strip()
    if not ssid:
        return json_error("ssid required", 400)
    if not _valid_ssid(ssid):
        return json_error("Invalid SSID (1-32 UTF-8 chars, no control chars)", 400)
    with state.lock:
        tracked_bssids = state.muted_ssid_authorized_bssids.pop(ssid, set())
        state.muted_ssids.discard(ssid)
        still_muted = set()
        for bssids in state.muted_ssid_authorized_bssids.values():
            still_muted.update(bssids)
        removed_bssids = 0
        for bssid in tracked_bssids:
            if bssid not in still_muted and bssid in state.authorized_devices:
                state.authorized_devices.discard(bssid)
                removed_bssids += 1
    return json_status("unmuted", ssid=ssid, removed_bssids=removed_bssids)


# ── Route Registration ─────────────────────────────────────────

def register_oui_routes(app):
    """Register all OUI route handlers with the Flask app."""
    app.add_url_rule('/api/system/oui/download', 'api_oui_download', api_oui_download, methods=['POST'])
    app.add_url_rule('/api/system/oui/status', 'api_oui_status', api_oui_status)
    app.add_url_rule('/api/system/oui/reload', 'api_oui_reload', api_oui_reload, methods=['POST'])
    app.add_url_rule('/api/oui/search', 'api_oui_search', api_oui_search)
    app.add_url_rule('/api/oui/muted', 'api_oui_muted', api_oui_muted, methods=['GET'])
    app.add_url_rule('/api/oui/mute', 'api_oui_mute', api_oui_mute, methods=['POST'])
    app.add_url_rule('/api/oui/unmute', 'api_oui_unmute', api_oui_unmute, methods=['POST'])
    app.add_url_rule('/api/ssid/muted', 'api_ssid_muted', api_ssid_muted, methods=['GET'])
    app.add_url_rule('/api/ssid/mute', 'api_ssid_mute', api_ssid_mute, methods=['POST'])
    app.add_url_rule('/api/ssid/unmute', 'api_ssid_unmute', api_ssid_unmute, methods=['POST'])
    app.add_url_rule('/api/oui/stats', 'api_oui_stats', api_oui_stats)
    app.add_url_rule('/api/oui/classify/<mac>', 'api_oui_classify', api_oui_classify)
    app.add_url_rule('/api/oui/tags', 'api_oui_tags', api_oui_tags, methods=['GET'])
    app.add_url_rule('/api/oui/tag', 'api_oui_tag_set', api_oui_tag_set, methods=['POST'])
    app.add_url_rule('/api/oui/tag/remove', 'api_oui_tag_remove', api_oui_tag_remove, methods=['POST'])

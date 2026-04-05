"""
Aegis-6 Sensor Routes — PCAP operations, exports, monitored networks, channel survey.

Endpoints:
  - PCAP replay: upload, list, delete, start, stop, status
  - Exports: CSV, alerts, PCAP file
  - Event management: clear events
  - Monitored networks: list, add, remove, update, discover, status
  - Channel survey: RF environment analysis
  - GPS data export
"""
import csv
import io
import logging
import os
import time
from datetime import datetime
from flask import jsonify, request, send_file

from config import CONFIG, typed_config
from state import state
from database import db_read
from web.responses import json_ok, json_error, json_status
from web.validators import _clamp_int
from web.middleware import require_confirmation
from web.route_constants import (
    PCAP_LIST_MAX_FILES, PCAP_SNIFF_THRESHOLD, PCAP_SNIFF_MAX_PACKETS,
    DEFAULT_EXPORT_LIMIT, MAX_EXPORT_LIMIT,
    WIFI_2G_CHANNEL_MAX, WIFI_5G_CHANNEL_MAX,
)

logger = logging.getLogger(__name__)

import threading as _threading
_pcap_upload_lock = _threading.Lock()  # Serialize uploads to prevent quota TOCTOU


# ── PCAP Upload & List ─────────────────────────────────────────

def api_pcap_upload():
    """Accept a PCAP file upload for replay mode.
    Limits total file count to prevent inode/disk exhaustion."""
    from werkzeug.utils import secure_filename
    tc = typed_config()

    if 'file' not in request.files:
        return json_error("No file in request", 400)
    f = request.files['file']
    if not f.filename:
        return json_error("Empty filename", 400)

    # Cap total uploads to prevent inode and disk exhaustion
    upload_dir = os.path.abspath(tc.storage.pcap_upload_dir)
    max_files = CONFIG.get("pcap_max_files", 100)
    quota_bytes = CONFIG.get("pcap_upload_quota_gb", 10) * 1024 * 1024 * 1024
    upload_size = None
    try:
        stream = f.stream
        pos = stream.tell()
        stream.seek(0, os.SEEK_END)
        upload_size = stream.tell()
        stream.seek(pos, os.SEEK_SET)
    except Exception:
        # If size probing fails, fall back to the bytes already on disk check.
        upload_size = None

    # Sanitize filename first (werkzeug handles unicode, path separators, dot-files)
    safe_name = secure_filename(f.filename)
    if not safe_name:
        return json_error("Invalid filename", 400)

    # Validate extension on the sanitized name
    name_lower = safe_name.lower()
    if not any(name_lower.endswith(ext) for ext in ('.pcap', '.pcapng', '.cap')):
        return json_error("File must be .pcap, .pcapng, or .cap", 400)

    # Serialize quota check + file save to prevent TOCTOU race
    with _pcap_upload_lock:
        if os.path.isdir(upload_dir):
            existing_count = 0
            existing_bytes = 0
            for n in os.listdir(upload_dir):
                if n.lower().endswith(('.pcap', '.pcapng', '.cap')):
                    existing_count += 1
                    try:
                        existing_bytes += os.path.getsize(os.path.join(upload_dir, n))
                    except OSError as e:
                        logger.debug(f"Failed to get size of PCAP file {n}: {e}")
            if existing_count >= max_files:
                return json_error(f"Upload limit reached ({max_files} files). Delete old captures first.", 400)
            if existing_bytes >= quota_bytes:
                used_gb = round(existing_bytes / (1024 ** 3), 1)
                quota_gb = CONFIG.get("pcap_upload_quota_gb", 10)
                return json_error(f"Storage quota reached ({used_gb}/{quota_gb} GB). Delete old captures first.", 400)
            if upload_size is not None and existing_bytes + upload_size > quota_bytes:
                used_gb = round(existing_bytes / (1024 ** 3), 1)
                quota_gb = CONFIG.get("pcap_upload_quota_gb", 10)
                return json_error(
                    f"Upload would exceed storage quota ({used_gb}/{quota_gb} GB used). Delete old captures first.",
                    400,
                )

        os.makedirs(upload_dir, exist_ok=True)

        # Avoid overwriting existing files
        dest = os.path.join(upload_dir, safe_name)
        if os.path.exists(dest):
            base, ext = os.path.splitext(safe_name)
            safe_name = f"{base}_{int(time.time())}{ext}"
            dest = os.path.join(upload_dir, safe_name)

        f.save(dest)

    size_kb = round(os.path.getsize(dest) / 1024, 1)
    logger.info(f"PCAP uploaded: {safe_name} ({size_kb} KB)")

    # Sniff first N packets to detect traffic type (WiFi vs Ethernet-only)
    traffic_info = _sniff_pcap_traffic_type(dest)

    # Return only the filename — never expose absolute server paths
    return jsonify({
        "status": "ok",
        "filename": safe_name,
        "size_kb": size_kb,
        **traffic_info,
    })


def api_pcap_list():
    """List uploaded PCAP files in the upload directory.
    Caps at 200 files to prevent DoS via directory flooding.
    """
    tc = typed_config()
    upload_dir = os.path.abspath(tc.storage.pcap_upload_dir)
    if not os.path.isdir(upload_dir):
        return jsonify({"files": []})
    VALID_EXT = ('.pcap', '.pcapng', '.cap')
    files = []
    for name in sorted(os.listdir(upload_dir)):
        if not name.lower().endswith(VALID_EXT):
            continue
        path = os.path.join(upload_dir, name)
        if not os.path.isfile(path):
            continue
        traffic_info = _sniff_pcap_traffic_type(path) if len(files) < PCAP_SNIFF_THRESHOLD else {}
        files.append({
            "filename": name,
            "size_kb": round(os.path.getsize(path) / 1024, 1),
            **traffic_info,
        })
        if len(files) >= PCAP_LIST_MAX_FILES:
            break
    return jsonify({"files": files, "truncated": len(files) >= PCAP_LIST_MAX_FILES})


@require_confirmation
def api_pcap_delete():
    """Delete one or all uploaded PCAP files."""
    from werkzeug.utils import secure_filename
    tc = typed_config()
    data = request.get_json(silent=True) or {}
    upload_dir = os.path.abspath(tc.storage.pcap_upload_dir)

    # Delete all
    if data.get("all"):
        if not os.path.isdir(upload_dir):
            return json_status("ok", deleted=0)
        VALID_EXT = ('.pcap', '.pcapng', '.cap')
        count = 0
        failed = []
        for name in os.listdir(upload_dir):
            if name.lower().endswith(VALID_EXT):
                path = os.path.join(upload_dir, name)
                if os.path.isfile(path):
                    try:
                        os.remove(path)
                        count += 1
                    except PermissionError:
                        failed.append(name)
                        logger.warning(f"Cannot delete {name} — file is locked by another process")
        logger.info(f"Deleted {count} uploaded PCAPs, {len(failed)} locked")
        if failed:
            return jsonify({"status": "partial", "deleted": count,
                            "failed": failed,
                            "error": f"{len(failed)} file(s) locked by another process"}), 207
        return json_status("ok", deleted=count)

    # Delete single file
    filename = data.get("filename", "")
    if not filename:
        return json_error("No filename specified", 400)
    safe = secure_filename(filename)
    if not safe:
        return json_error("Invalid filename", 400)
    path = os.path.join(upload_dir, safe)
    real = os.path.normcase(os.path.realpath(path))
    upload_norm = os.path.normcase(upload_dir + os.sep)
    if not real.startswith(upload_norm):
        return json_error("File not in upload directory", 403)
    if not os.path.isfile(path):
        return json_error("File not found", 404)
    try:
        os.remove(path)
    except PermissionError:
        logger.warning(f"Cannot delete {safe} — file is locked by another process")
        return json_error(f"File '{safe}' is locked by another process. Try again after stopping replay.", 409)
    logger.info(f"Deleted uploaded PCAP: {safe}")
    return json_status("ok", filename=safe)


def _sniff_pcap_traffic_type(path: str, max_packets: int = PCAP_SNIFF_MAX_PACKETS) -> dict:
    """Scan first N packets of a PCAP to classify traffic type.

    Returns dict with:
      has_wifi: bool   — True if any 802.11 (Dot11) frames found
      has_ethernet: bool — True if Ethernet/IP frames found
      packets_sampled: int
      wifi_frames: int
      warning: str | None — human-readable warning if no WiFi frames
    """
    try:
        from scapy.all import PcapReader, Dot11
    except ImportError:
        return {"has_wifi": None, "has_ethernet": None, "warning": None, "packets_sampled": 0, "wifi_frames": 0}

    wifi_count = 0
    eth_count = 0
    sampled = 0
    try:
        reader = PcapReader(path)
        for pkt in reader:
            sampled += 1
            if pkt.haslayer(Dot11):
                wifi_count += 1
            else:
                eth_count += 1
            if sampled >= max_packets:
                break
        reader.close()
    except Exception as e:
        logger.warning(f"PCAP sniff failed for {path}: {e}")
        return {"has_wifi": None, "has_ethernet": None, "warning": None, "packets_sampled": 0, "wifi_frames": 0}

    has_wifi = wifi_count > 0
    has_eth = eth_count > 0
    warning = None
    if sampled > 0 and not has_wifi:
        warning = f"No 802.11 WiFi frames detected in first {sampled} packets. This appears to be Ethernet/IP traffic — Aegis won't generate devices or alerts from it."

    return {
        "has_wifi": has_wifi,
        "has_ethernet": has_eth,
        "packets_sampled": sampled,
        "wifi_frames": wifi_count,
        "warning": warning,
    }


def _resolve_pcap_path(filename: str):
    """Resolve and security-check a PCAP filename. Returns (path, error_response)."""
    from werkzeug.utils import secure_filename as _sf
    tc = typed_config()
    upload_dir = os.path.abspath(tc.storage.pcap_upload_dir)
    pcap_dir = os.path.abspath(tc.storage.pcap_dir)

    safe = _sf(filename)
    if not safe:
        return None, (json_error("Invalid filename", 400))
    allowed_candidates = []
    for root_real in (upload_dir, pcap_dir):
        candidate = os.path.join(root_real, safe)
        real_path = os.path.realpath(candidate)
        real_norm = os.path.normcase(real_path)
        root_path = os.path.realpath(root_real)
        root_norm = os.path.normcase(root_path + os.sep)
        if not real_norm.startswith(root_norm):
            continue
        allowed_candidates.append(real_path)
        if os.path.exists(real_path):
            return real_path, None

    if allowed_candidates:
        return allowed_candidates[0], None

    logger.warning(f"PCAP path containment failed: {filename}")
    return None, (json_error("PCAP must be in uploads or captures directory", 403))


# ── PCAP Replay ────────────────────────────────────────────────

@require_confirmation
def api_pcap_replay_start():
    """Start replaying an uploaded PCAP file (single or queue of files)."""
    from engines.pcap_replay import replay_engine

    data = request.get_json(silent=True) or {}

    # Support both single filename and list of filenames
    filenames = data.get("filenames") or []
    if not filenames:
        # Backwards compat: single filename field
        single = data.get("filename", "")
        if single:
            filenames = [single]
    if not filenames:
        return json_error("No PCAP filename(s) specified", 400)

    # Resolve all paths
    resolved_paths = []
    for fn in filenames:
        path, err = _resolve_pcap_path(fn)
        if err:
            return err
        if not os.path.isfile(path):
            return json_error(f"File not found: {fn}", 404)
        resolved_paths.append(path)

    speed = float(data.get("speed", CONFIG.get("pcap_replay_speed", 0)))
    loop = bool(data.get("loop", CONFIG.get("pcap_replay_loop", False)))

    ok, msg = replay_engine.start_queue(resolved_paths, speed=speed, loop=loop)
    return json_status("ok" if ok else "error", 200 if ok else 400, message=msg)


@require_confirmation
def api_pcap_replay_stop():
    """Stop the current PCAP replay."""
    from engines.pcap_replay import replay_engine
    ok, msg = replay_engine.stop()
    return json_status("ok" if ok else "error", 200 if ok else 400, message=msg)


def api_pcap_replay_status():
    """Get current replay progress."""
    from engines.pcap_replay import replay_engine
    return jsonify(replay_engine.get_status())


# ── Export Routes ──────────────────────────────────────────────

def _send_csv_download(filename: str, cols: list[str], rows: list[tuple]):
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(cols)
    writer.writerows(rows)
    payload = io.BytesIO(output.getvalue().encode("utf-8"))
    payload.seek(0)
    return send_file(
        payload,
        as_attachment=True,
        download_name=filename,
        mimetype="text/csv; charset=utf-8",
    )


def _normalize_export_timestamp(value):
    """Normalize DB timestamp values for JSON exports."""
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value)).isoformat()
        except (OverflowError, OSError, ValueError):
            return str(value)

    text = str(value).strip()
    if not text:
        return None

    try:
        return datetime.fromisoformat(text).isoformat()
    except ValueError as e:
        logger.debug(f"Failed to parse ISO format datetime: {e}")

    try:
        return datetime.fromtimestamp(float(text)).isoformat()
    except (ValueError, TypeError, OverflowError, OSError):
        return text


def export_csv_route():
    try:
        cols = [
            "timestamp", "bssid", "ssid", "vendor", "signal_dbm", "dist_ft",
            "jitter_ms", "entropy", "anomaly_type", "lat", "lon", "channel",
            "frequency", "frame_type", "he_capable", "security", "device_type",
            "mfp_capable", "is_randomized_mac",
        ]
        limit = _clamp_int(request.args.get('limit', DEFAULT_EXPORT_LIMIT), 1, MAX_EXPORT_LIMIT, DEFAULT_EXPORT_LIMIT)
        rows = db_read(f"SELECT {','.join(cols)} FROM signals ORDER BY timestamp DESC LIMIT ?", [limit])
        if not rows:
            return json_error("No signal data yet", 404)
    except (OSError, IOError, ValueError, KeyError) as e:
        return json_error("Database query failed", 500, exc=e)

    filename = f"export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    return _send_csv_download(filename, cols, rows)


def export_pcap():
    tc = typed_config()
    pcap_dir = os.path.realpath(os.path.abspath(tc.storage.pcap_dir))
    if os.path.exists(pcap_dir):
        pcaps = sorted(
            [f for f in os.listdir(pcap_dir) if f.endswith('.pcap')],
            reverse=True
        )
        if pcaps:
            safe_pcap = os.path.basename(pcaps[0])
            pcap_path = os.path.join(pcap_dir, safe_pcap)
            canonical = os.path.realpath(pcap_path)
            if not canonical.startswith(pcap_dir + os.sep) and canonical != pcap_dir:
                return json_error("Invalid path", 403)
            if not os.path.isfile(canonical) or os.path.islink(pcap_path):
                return json_error("PCAP not accessible", 404)
            return send_file(canonical, as_attachment=True)
    return json_error("No captures available", 404)


def export_alerts():
    """Export alerts as CSV or JSON. Supports time-range filtering for post-replay tuning."""
    fmt = request.args.get('format', 'csv').lower()
    limit = _clamp_int(request.args.get('limit', DEFAULT_EXPORT_LIMIT), 1, MAX_EXPORT_LIMIT, DEFAULT_EXPORT_LIMIT)

    # Optional time range filter (unix timestamps)
    after = request.args.get('after')    # e.g. replay start_time
    before = request.args.get('before')  # e.g. replay finish_time

    cols = ["timestamp", "bssid", "anomaly_type", "severity", "details"]
    where_clauses = []
    params = []
    try:
        if after:
            where_clauses.append("timestamp >= ?")
            params.append(float(after))
        if before:
            where_clauses.append("timestamp <= ?")
            params.append(float(before))
    except (ValueError, TypeError):
        return json_error("after/before must be numeric timestamps", 400)

    where_sql = f" WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
    query = f"SELECT {','.join(cols)} FROM alerts{where_sql} ORDER BY timestamp DESC LIMIT ?"
    params.append(limit)

    try:
        rows = db_read(query, params)
        if not rows:
            return json_error("No alerts found", 404)
    except (OSError, IOError, ValueError, KeyError) as e:
        return json_error("Database query failed", 500, exc=e)

    if fmt == 'json':
        data = [dict(zip(cols, r, strict=True)) for r in rows]
        for d in data:
            d["timestamp"] = _normalize_export_timestamp(d.get("timestamp"))
        return jsonify({"count": len(data), "alerts": data})

    # CSV download
    filename = f"alerts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    return _send_csv_download(filename, cols, rows)


@require_confirmation
def api_clear_events():
    """Clear all alerts, signals, and in-memory event state. Used when resetting PCAP replay."""
    from database import get_read_connection, _safe_table
    # Clear DB tables synchronously (read connections are read-write on Windows)
    try:
        con = get_read_connection()
        for table in ("alerts", "signals", "chain_detections", "rule_hits",
                      "adversarial_detections", "rsn_changes"):
            try:
                con.execute(f"DELETE FROM {_safe_table(table)}")
            except (OSError, IOError, ValueError) as e:
                logger.debug(f"Could not clear table {table}: {e}", exc_info=True)  # table may not exist
        logger.info("Cleared event tables from DB")
    except (OSError, IOError, ValueError) as e:
        logger.warning(f"DB clear failed (will retry via queue): {e}")
        # Fallback to async queue
        state.write_queue.put(("clear_events", {
            "tables": ["alerts", "signals", "chain_detections", "rule_hits",
                        "adversarial_detections", "rsn_changes"]
        }))
    # Clear in-memory state immediately
    with state.lock:
        state.device_history.clear()
        state.ble_devices.clear()
        state.probe_tracker.clear()
        state.deauth_tracker.clear()
    state.recent_alerts.clear()
    state._alert_cooldowns.clear()
    # Drain the alert queue so pending alerts don't get re-inserted
    while not state.alert_queue.empty():
        try:
            state.alert_queue.get_nowait()
        except Exception:
            # Queue.Empty is the expected exception, safe to ignore
            logger.debug("Alert queue drained", exc_info=False)
            break
    logger.info("Cleared in-memory event state")
    # Also clear tile cache if requested (or if full reset)
    if request.args.get("clear_tiles") == "1":
        try:
            from tile_cache import clear_cache
            clear_cache()
            logger.info("Cleared tile cache")
        except (ImportError, ModuleNotFoundError, OSError, IOError) as e:
            logger.debug(f"Tile cache clear failed: {e}")
    return json_ok()


# ── Monitored Networks ─────────────────────────────────────────

def api_monitored_networks():
    """List all monitored networks."""
    from monitored_networks import get_all_networks
    return jsonify(get_all_networks())


@require_confirmation
def api_monitored_network_add():
    """Add or update a monitored network definition."""
    from monitored_networks import add_network
    data = request.get_json(silent=True) or {}
    result = add_network(data)
    if "error" in result:
        return json_error(result["error"], 400)
    return jsonify(result)


@require_confirmation
def api_monitored_network_remove():
    """Remove a monitored network."""
    from monitored_networks import remove_network
    data = request.get_json(silent=True) or {}
    ssid = data.get("ssid", "")
    if not ssid:
        return json_error("ssid required", 400)
    remove_network(ssid)
    return json_status("removed", ssid=ssid)


@require_confirmation
def api_monitored_network_update():
    """Partial update to a monitored network."""
    from monitored_networks import update_network
    data = request.get_json(silent=True) or {}
    ssid = data.pop("ssid", "")
    if not ssid:
        return json_error("ssid required", 400)
    result = update_network(ssid, data)
    if not result:
        return json_error("Network not found", 404)
    return jsonify(result)


def api_monitored_network_discover():
    """Auto-discover networks from current scan state."""
    from monitored_networks import discover_networks
    return jsonify(discover_networks())


def api_monitored_network_status():
    """Get compliance status of all monitored networks."""
    from monitored_networks import get_network_status
    return jsonify(get_network_status())


# ── Channel Survey ─────────────────────────────────────────────

def _channel_to_band(ch: int) -> str:
    """Map WiFi channel number to band label."""
    if ch <= WIFI_2G_CHANNEL_MAX:
        return "2.4GHz"
    elif ch <= WIFI_5G_CHANNEL_MAX:
        return "5GHz"
    return "6GHz"


def api_infra_channel_survey():
    """Return channel usage from all currently known devices for the setup wizard.
    Useful for helping the operator understand their RF environment before scanning."""
    channel_data = {}  # channel → {count, ssids, bands}

    with state.lock:
        devices = dict(state.device_history)

    for _bssid, dev in devices.items():
        channels = list(getattr(dev, 'channels', set()) or set())
        ssid = getattr(dev, 'last_ssid', '') or ''
        for ch in channels:
            if ch not in channel_data:
                channel_data[ch] = {"count": 0, "ssids": set()}
            channel_data[ch]["count"] += 1
            if ssid and ssid != '<HIDDEN>':
                channel_data[ch]["ssids"].add(ssid)

    # Build response with band labels
    result = []
    for ch, info in sorted(channel_data.items()):
        result.append({
            "channel": ch,
            "band": _channel_to_band(ch),
            "ap_count": info["count"],
            "ssids": sorted(info["ssids"])[:5],
        })

    # Current configured channels
    configured = {
        "channels_2g": CONFIG.get("channels_2g", [1, 6, 11]),
        "channels_5g": CONFIG.get("channels_5g", []),
        "channels_6g": CONFIG.get("channels_6g", []),
        "enable_6g": CONFIG.get("enable_6g", False),
    }

    return jsonify({
        "channels": result,
        "total_channels_active": len(result),
        "configured": configured,
    })


# ── PCAP Search & Metadata ────────────────────────────────────

def api_pcap_search():
    """Search indexed PCAP captures by metadata."""
    from engines.pcap_indexer import pcap_indexer
    results = pcap_indexer.search(
        bssid=request.args.get("bssid", ""),
        ssid=request.args.get("ssid", ""),
        alert_type=request.args.get("alert_type", ""),
        channel=int(request.args.get("channel", 0)),
        capture_type=request.args.get("type", ""),
        limit=int(request.args.get("limit", 50)),
    )
    stats = pcap_indexer.get_stats()
    return jsonify({"captures": results, "stats": stats})


# ── Route Registration ─────────────────────────────────────────

def register_sensor_routes(app):
    """Register all sensor route handlers with the Flask app."""
    # PCAP Upload, List, Delete
    app.add_url_rule('/api/pcap/upload', 'api_pcap_upload', api_pcap_upload, methods=['POST'])
    app.add_url_rule('/api/pcap/list', 'api_pcap_list', api_pcap_list)
    app.add_url_rule('/api/pcap/delete', 'api_pcap_delete', api_pcap_delete, methods=['POST'])
    app.add_url_rule('/api/pcap/search', 'api_pcap_search', api_pcap_search)
    # PCAP Replay
    app.add_url_rule('/api/pcap/replay/start', 'api_pcap_replay_start', api_pcap_replay_start, methods=['POST'])
    app.add_url_rule('/api/pcap/replay/stop', 'api_pcap_replay_stop', api_pcap_replay_stop, methods=['POST'])
    app.add_url_rule('/api/pcap/replay/status', 'api_pcap_replay_status', api_pcap_replay_status)
    # Exports
    app.add_url_rule('/api/export/csv', 'export_csv_route', export_csv_route)
    app.add_url_rule('/api/export/alerts', 'export_alerts', export_alerts)
    app.add_url_rule('/api/export/pcap', 'export_pcap', export_pcap)
    # Event Management
    app.add_url_rule('/api/events/clear', 'api_clear_events', api_clear_events, methods=['POST'])
    # Monitored Networks
    app.add_url_rule('/api/networks/monitored', 'api_monitored_networks', api_monitored_networks)
    app.add_url_rule('/api/networks/monitored/add', 'api_monitored_network_add', api_monitored_network_add, methods=['POST'])
    app.add_url_rule('/api/networks/monitored/remove', 'api_monitored_network_remove', api_monitored_network_remove, methods=['POST'])
    app.add_url_rule('/api/networks/monitored/update', 'api_monitored_network_update', api_monitored_network_update, methods=['POST'])
    app.add_url_rule('/api/networks/monitored/discover', 'api_monitored_network_discover', api_monitored_network_discover)
    app.add_url_rule('/api/networks/monitored/status', 'api_monitored_network_status', api_monitored_network_status)
    # Channel Survey
    app.add_url_rule('/api/infrastructure/channels', 'api_infra_channel_survey', api_infra_channel_survey)

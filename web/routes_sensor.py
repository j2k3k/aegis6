"""Aegis-6 Sensor Routes — PCAP operations, exports, monitored networks, channel survey."""
import csv, io, logging, os, time, threading
from datetime import datetime
from flask import jsonify, request, send_file
from config import CONFIG, typed_config
from state import state
from database import db_read
from web.responses import json_ok, json_error, json_status
from web.validators import _clamp_int
from web.middleware import require_confirmation
from web.route_constants import (PCAP_LIST_MAX_FILES, PCAP_SNIFF_THRESHOLD, PCAP_SNIFF_MAX_PACKETS, DEFAULT_EXPORT_LIMIT, MAX_EXPORT_LIMIT, WIFI_2G_CHANNEL_MAX, WIFI_5G_CHANNEL_MAX)

logger = logging.getLogger(__name__)
_pcap_upload_lock = threading.Lock()

# ── PCAP Upload & List ────────────────────────────────

def api_pcap_upload():
    from werkzeug.utils import secure_filename
    tc = typed_config()
    if 'file' not in request.files: return json_error("No file in request", 400)
    f = request.files['file']
    if not f.filename: return json_error("Empty filename", 400)
    upload_dir = os.path.abspath(tc.storage.pcap_upload_dir)
    max_files, quota_bytes = CONFIG.get("pcap_max_files", 100), CONFIG.get("pcap_upload_quota_gb", 10) * 1024 * 1024 * 1024
    upload_size = None
    try:
        stream = f.stream
        pos = stream.tell()
        stream.seek(0, os.SEEK_END)
        upload_size = stream.tell()
        stream.seek(pos, os.SEEK_SET)
    except Exception:
        upload_size = None
    safe_name = secure_filename(f.filename)
    if not safe_name: return json_error("Invalid filename", 400)
    if not any((name_lower := safe_name.lower()).endswith(ext) for ext in ('.pcap', '.pcapng', '.cap')):
        return json_error("File must be .pcap, .pcapng, or .cap", 400)
    with _pcap_upload_lock:
        if os.path.isdir(upload_dir):
            existing_count, existing_bytes = 0, 0
            for n in os.listdir(upload_dir):
                if n.lower().endswith(('.pcap', '.pcapng', '.cap')):
                    existing_count += 1
                    try:
                        existing_bytes += os.path.getsize(os.path.join(upload_dir, n))
                    except OSError as e:
                        logger.debug(f"Size check: {e}")
            if existing_count >= max_files: return json_error(f"Upload limit reached ({max_files} files)", 400)
            if existing_bytes >= quota_bytes:
                used_gb = round(existing_bytes / (1024 ** 3), 1)
                return json_error(f"Quota reached ({used_gb}/{CONFIG.get('pcap_upload_quota_gb', 10)} GB)", 400)
            if upload_size and existing_bytes + upload_size > quota_bytes:
                used_gb = round(existing_bytes / (1024 ** 3), 1)
                return json_error(f"Upload would exceed quota ({used_gb}/{CONFIG.get('pcap_upload_quota_gb', 10)} GB)", 400)
        os.makedirs(upload_dir, exist_ok=True)
        dest = os.path.join(upload_dir, safe_name)
        if os.path.exists(dest):
            base, ext = os.path.splitext(safe_name)
            safe_name = f"{base}_{int(time.time())}{ext}"
            dest = os.path.join(upload_dir, safe_name)
        f.save(dest)
    size_kb = round(os.path.getsize(dest) / 1024, 1)
    logger.info(f"PCAP uploaded: {safe_name} ({size_kb} KB)")
    traffic_info = _sniff_pcap_traffic_type(dest)
    return jsonify({"status": "ok", "filename": safe_name, "size_kb": size_kb, **traffic_info})

def api_pcap_list():
    tc = typed_config()
    upload_dir = os.path.abspath(tc.storage.pcap_upload_dir)
    if not os.path.isdir(upload_dir): return jsonify({"files": []})
    VALID_EXT = ('.pcap', '.pcapng', '.cap')
    files = []
    for name in sorted(os.listdir(upload_dir)):
        if not name.lower().endswith(VALID_EXT): continue
        path = os.path.join(upload_dir, name)
        if not os.path.isfile(path): continue
        traffic_info = _sniff_pcap_traffic_type(path) if len(files) < PCAP_SNIFF_THRESHOLD else {}
        files.append({"filename": name, "size_kb": round(os.path.getsize(path) / 1024, 1), **traffic_info})
        if len(files) >= PCAP_LIST_MAX_FILES: break
    return jsonify({"files": files, "truncated": len(files) >= PCAP_LIST_MAX_FILES})

@require_confirmation
def api_pcap_delete():
    from werkzeug.utils import secure_filename
    tc = typed_config()
    data, upload_dir = request.get_json(silent=True) or {}, os.path.abspath(tc.storage.pcap_upload_dir)
    if data.get("all"):
        if not os.path.isdir(upload_dir): return json_status("ok", deleted=0)
        VALID_EXT, count, failed = ('.pcap', '.pcapng', '.cap'), 0, []
        for name in os.listdir(upload_dir):
            if name.lower().endswith(VALID_EXT):
                path = os.path.join(upload_dir, name)
                if os.path.isfile(path):
                    try:
                        os.remove(path)
                        count += 1
                    except PermissionError:
                        failed.append(name)
                        logger.warning(f"Cannot delete {name} — locked")
        logger.info(f"Deleted {count} PCAPs, {len(failed)} locked")
        if failed: return jsonify({"status": "partial", "deleted": count, "failed": failed, "error": f"{len(failed)} file(s) locked"}), 207
        return json_status("ok", deleted=count)
    filename = data.get("filename", "")
    if not filename: return json_error("No filename", 400)
    safe = secure_filename(filename)
    if not safe: return json_error("Invalid filename", 400)
    path, real = os.path.join(upload_dir, safe), os.path.normcase(os.path.realpath(os.path.join(upload_dir, safe)))
    upload_norm = os.path.normcase(upload_dir + os.sep)
    if not real.startswith(upload_norm): return json_error("File not in upload directory", 403)
    if not os.path.isfile(path): return json_error("File not found", 404)
    try:
        os.remove(path)
    except PermissionError:
        logger.warning(f"Cannot delete {safe} — locked")
        return json_error(f"File locked. Stop replay and retry.", 409)
    logger.info(f"Deleted PCAP: {safe}")
    return json_status("ok", filename=safe)

def _sniff_pcap_traffic_type(path: str, max_packets: int = PCAP_SNIFF_MAX_PACKETS) -> dict:
    try:
        from scapy.all import PcapReader, Dot11
    except ImportError:
        return {"has_wifi": None, "has_ethernet": None, "warning": None, "packets_sampled": 0, "wifi_frames": 0}
    wifi_count, eth_count, sampled = 0, 0, 0
    try:
        reader = PcapReader(path)
        for pkt in reader:
            sampled += 1
            if pkt.haslayer(Dot11): wifi_count += 1
            else: eth_count += 1
            if sampled >= max_packets: break
        reader.close()
    except Exception as e:
        logger.warning(f"PCAP sniff failed: {e}")
        return {"has_wifi": None, "has_ethernet": None, "warning": None, "packets_sampled": 0, "wifi_frames": 0}
    has_wifi, has_eth = wifi_count > 0, eth_count > 0
    warning = None
    if sampled > 0 and not has_wifi: warning = f"No 802.11 frames in first {sampled} packets — Ethernet/IP traffic won't generate alerts"
    return {"has_wifi": has_wifi, "has_ethernet": has_eth, "packets_sampled": sampled, "wifi_frames": wifi_count, "warning": warning}

def _resolve_pcap_path(filename: str):
    from werkzeug.utils import secure_filename as _sf
    tc = typed_config()
    upload_dir, pcap_dir = os.path.abspath(tc.storage.pcap_upload_dir), os.path.abspath(tc.storage.pcap_dir)
    safe = _sf(filename)
    if not safe: return None, json_error("Invalid filename", 400)
    allowed_candidates = []
    for root_real in (upload_dir, pcap_dir):
        candidate = os.path.join(root_real, safe)
        real_path, real_norm = os.path.realpath(candidate), os.path.normcase(os.path.realpath(candidate))
        root_path, root_norm = os.path.realpath(root_real), os.path.normcase(os.path.realpath(root_real) + os.sep)
        if not real_norm.startswith(root_norm): continue
        allowed_candidates.append(real_path)
        if os.path.exists(real_path): return real_path, None
    if allowed_candidates: return allowed_candidates[0], None
    logger.warning(f"PCAP path containment failed: {filename}")
    return None, json_error("PCAP must be in uploads/captures", 403)

# ── PCAP Replay ───────────────────────────────────────

@require_confirmation
def api_pcap_replay_start():
    from engines.pcap_replay import replay_engine
    data = request.get_json(silent=True) or {}
    filenames = data.get("filenames") or []
    if not filenames:
        single = data.get("filename", "")
        if single: filenames = [single]
    if not filenames: return json_error("No PCAP filename(s)", 400)
    resolved_paths = []
    for fn in filenames:
        path, err = _resolve_pcap_path(fn)
        if err: return err
        if not os.path.isfile(path): return json_error(f"File not found: {fn}", 404)
        resolved_paths.append(path)
    speed, loop = float(data.get("speed", CONFIG.get("pcap_replay_speed", 0))), bool(data.get("loop", CONFIG.get("pcap_replay_loop", False)))
    ok, msg = replay_engine.start_queue(resolved_paths, speed=speed, loop=loop)
    return json_status("ok" if ok else "error", 200 if ok else 400, message=msg)

@require_confirmation
def api_pcap_replay_stop():
    from engines.pcap_replay import replay_engine
    ok, msg = replay_engine.stop()
    return json_status("ok" if ok else "error", 200 if ok else 400, message=msg)

def api_pcap_replay_status():
    from engines.pcap_replay import replay_engine
    return jsonify(replay_engine.get_status())

# ── Export Routes ─────────────────────────────────────

def _send_csv_download(filename: str, cols: list, rows: list):
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(cols)
    writer.writerows(rows)
    payload = io.BytesIO(output.getvalue().encode("utf-8"))
    payload.seek(0)
    return send_file(payload, as_attachment=True, download_name=filename, mimetype="text/csv; charset=utf-8")

def _normalize_export_timestamp(value):
    if value in (None, ""): return None
    if isinstance(value, datetime): return value.isoformat()
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value)).isoformat()
        except (OverflowError, OSError, ValueError):
            return str(value)
    text = str(value).strip()
    if not text: return None
    try:
        return datetime.fromisoformat(text).isoformat()
    except ValueError:
        pass
    try:
        return datetime.fromtimestamp(float(text)).isoformat()
    except (ValueError, TypeError, OverflowError, OSError):
        return text

def export_csv_route():
    try:
        cols = ["timestamp", "bssid", "ssid", "vendor", "signal_dbm", "dist_ft", "jitter_ms", "entropy", "anomaly_type", "lat", "lon", "channel", "frequency", "frame_type", "he_capable", "security", "device_type", "mfp_capable", "is_randomized_mac"]
        limit = _clamp_int(request.args.get('limit', DEFAULT_EXPORT_LIMIT), 1, MAX_EXPORT_LIMIT, DEFAULT_EXPORT_LIMIT)
        rows = db_read(f"SELECT {','.join(cols)} FROM signals ORDER BY timestamp DESC LIMIT ?", [limit])
        if not rows: return json_error("No signal data", 404)
    except (OSError, IOError, ValueError, KeyError) as e:
        return json_error("Database query failed", 500, exc=e)
    filename = f"export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    return _send_csv_download(filename, cols, rows)

def export_pcap():
    tc = typed_config()
    pcap_dir = os.path.realpath(os.path.abspath(tc.storage.pcap_dir))
    if os.path.exists(pcap_dir):
        pcaps = sorted([f for f in os.listdir(pcap_dir) if f.endswith('.pcap')], reverse=True)
        if pcaps:
            safe_pcap, pcap_path = os.path.basename(pcaps[0]), os.path.join(pcap_dir, pcaps[0])
            canonical = os.path.realpath(pcap_path)
            if (not canonical.startswith(pcap_dir + os.sep) and canonical != pcap_dir) or not os.path.isfile(canonical) or os.path.islink(pcap_path):
                return json_error("PCAP not accessible", 404)
            return send_file(canonical, as_attachment=True)
    return json_error("No captures available", 404)

def export_alerts():
    fmt = request.args.get('format', 'csv').lower()
    limit = _clamp_int(request.args.get('limit', DEFAULT_EXPORT_LIMIT), 1, MAX_EXPORT_LIMIT, DEFAULT_EXPORT_LIMIT)
    after, before = request.args.get('after'), request.args.get('before')
    cols = ["timestamp", "bssid", "anomaly_type", "severity", "details"]
    where_clauses, params = [], []
    try:
        if after: where_clauses.append("timestamp >= ?"); params.append(float(after))
        if before: where_clauses.append("timestamp <= ?"); params.append(float(before))
    except (ValueError, TypeError):
        return json_error("after/before must be numeric", 400)
    where_sql = f" WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
    query, params = f"SELECT {','.join(cols)} FROM alerts{where_sql} ORDER BY timestamp DESC LIMIT ?", params + [limit]
    try:
        rows = db_read(query, params)
        if not rows: return json_error("No alerts found", 404)
    except (OSError, IOError, ValueError, KeyError) as e:
        return json_error("Database query failed", 500, exc=e)
    if fmt == 'json':
        data = [dict(zip(cols, r, strict=True)) for r in rows]
        for d in data: d["timestamp"] = _normalize_export_timestamp(d.get("timestamp"))
        return jsonify({"count": len(data), "alerts": data})
    filename = f"alerts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    return _send_csv_download(filename, cols, rows)

@require_confirmation
def api_clear_events():
    from database import get_read_connection, _safe_table
    try:
        con = get_read_connection()
        for table in ("alerts", "signals", "chain_detections", "rule_hits", "adversarial_detections", "rsn_changes"):
            try:
                con.execute(f"DELETE FROM {_safe_table(table)}")
            except (OSError, IOError, ValueError) as e:
                logger.debug(f"Could not clear {table}: {e}")
        logger.info("Cleared event tables")
    except (OSError, IOError, ValueError) as e:
        logger.warning(f"DB clear failed: {e}")
        state.write_queue.put(("clear_events", {"tables": ["alerts", "signals", "chain_detections", "rule_hits", "adversarial_detections", "rsn_changes"]}))
    with state.lock:
        state.device_history.clear()
        state.ble_devices.clear()
        state.probe_tracker.clear()
        state.deauth_tracker.clear()
    state.recent_alerts.clear()
    state._alert_cooldowns.clear()
    while not state.alert_queue.empty():
        try:
            state.alert_queue.get_nowait()
        except Exception:
            logger.debug("Alert queue drained")
            break
    logger.info("Cleared in-memory state")
    if request.args.get("clear_tiles") == "1":
        try:
            from tile_cache import clear_cache
            clear_cache()
            logger.info("Cleared tile cache")
        except (ImportError, ModuleNotFoundError, OSError, IOError) as e:
            logger.debug(f"Tile cache clear: {e}")
    return json_ok()

# ── Monitored Networks ────────────────────────────────

def api_monitored_networks():
    from monitored_networks import get_all_networks
    return jsonify(get_all_networks())

@require_confirmation
def api_monitored_network_add():
    from monitored_networks import add_network
    data = request.get_json(silent=True) or {}
    result = add_network(data)
    if "error" in result: return json_error(result["error"], 400)
    return jsonify(result)

@require_confirmation
def api_monitored_network_remove():
    from monitored_networks import remove_network
    data = request.get_json(silent=True) or {}
    ssid = data.get("ssid", "")
    if not ssid: return json_error("ssid required", 400)
    remove_network(ssid)
    return json_status("removed", ssid=ssid)

@require_confirmation
def api_monitored_network_update():
    from monitored_networks import update_network
    data = request.get_json(silent=True) or {}
    ssid = data.pop("ssid", "")
    if not ssid: return json_error("ssid required", 400)
    result = update_network(ssid, data)
    if not result: return json_error("Network not found", 404)
    return jsonify(result)

def api_monitored_network_discover():
    from monitored_networks import discover_networks
    return jsonify(discover_networks())

def api_monitored_network_status():
    from monitored_networks import get_network_status
    return jsonify(get_network_status())

# ── Channel Survey ────────────────────────────────────

def _channel_to_band(ch: int) -> str:
    return "2.4GHz" if ch <= WIFI_2G_CHANNEL_MAX else "5GHz" if ch <= WIFI_5G_CHANNEL_MAX else "6GHz"

def api_infra_channel_survey():
    channel_data = {}
    with state.lock:
        devices = dict(state.device_history)
    for _bssid, dev in devices.items():
        channels, ssid = list(getattr(dev, 'channels', set()) or set()), getattr(dev, 'last_ssid', '') or ''
        for ch in channels:
            if ch not in channel_data: channel_data[ch] = {"count": 0, "ssids": set()}
            channel_data[ch]["count"] += 1
            if ssid and ssid != '<HIDDEN>': channel_data[ch]["ssids"].add(ssid)
    result = [{"channel": ch, "band": _channel_to_band(ch), "ap_count": info["count"], "ssids": sorted(info["ssids"])[:5]} for ch, info in sorted(channel_data.items())]
    configured = {"channels_2g": CONFIG.get("channels_2g", [1, 6, 11]), "channels_5g": CONFIG.get("channels_5g", []), "channels_6g": CONFIG.get("channels_6g", []), "enable_6g": CONFIG.get("enable_6g", False)}
    return jsonify({"channels": result, "total_channels_active": len(result), "configured": configured})

# ── PCAP Search & Metadata ────────────────────────────

def api_pcap_search():
    from engines.pcap_indexer import pcap_indexer
    results = pcap_indexer.search(bssid=request.args.get("bssid", ""), ssid=request.args.get("ssid", ""), alert_type=request.args.get("alert_type", ""), channel=int(request.args.get("channel", 0)), capture_type=request.args.get("type", ""), limit=int(request.args.get("limit", 50)))
    stats = pcap_indexer.get_stats()
    return jsonify({"captures": results, "stats": stats})

# ── Route Registration ────────────────────────────────

def register_sensor_routes(app):
    app.add_url_rule('/api/pcap/upload', 'api_pcap_upload', api_pcap_upload, methods=['POST'])
    app.add_url_rule('/api/pcap/list', 'api_pcap_list', api_pcap_list)
    app.add_url_rule('/api/pcap/delete', 'api_pcap_delete', api_pcap_delete, methods=['POST'])
    app.add_url_rule('/api/pcap/search', 'api_pcap_search', api_pcap_search)
    app.add_url_rule('/api/pcap/replay/start', 'api_pcap_replay_start', api_pcap_replay_start, methods=['POST'])
    app.add_url_rule('/api/pcap/replay/stop', 'api_pcap_replay_stop', api_pcap_replay_stop, methods=['POST'])
    app.add_url_rule('/api/pcap/replay/status', 'api_pcap_replay_status', api_pcap_replay_status)
    app.add_url_rule('/api/export/csv', 'export_csv_route', export_csv_route)
    app.add_url_rule('/api/export/alerts', 'export_alerts', export_alerts)
    app.add_url_rule('/api/export/pcap', 'export_pcap', export_pcap)
    app.add_url_rule('/api/events/clear', 'api_clear_events', api_clear_events, methods=['POST'])
    app.add_url_rule('/api/networks/monitored', 'api_monitored_networks', api_monitored_networks)
    app.add_url_rule('/api/networks/monitored/add', 'api_monitored_network_add', api_monitored_network_add, methods=['POST'])
    app.add_url_rule('/api/networks/monitored/remove', 'api_monitored_network_remove', api_monitored_network_remove, methods=['POST'])
    app.add_url_rule('/api/networks/monitored/update', 'api_monitored_network_update', api_monitored_network_update, methods=['POST'])
    app.add_url_rule('/api/networks/monitored/discover', 'api_monitored_network_discover', api_monitored_network_discover)
    app.add_url_rule('/api/networks/monitored/status', 'api_monitored_network_status', api_monitored_network_status)
    app.add_url_rule('/api/infrastructure/channels', 'api_infra_channel_survey', api_infra_channel_survey)

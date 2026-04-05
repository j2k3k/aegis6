"""
Engine routes: bearing/direction finding, zones/geofences, hunt mode,
trilateration, sensor positions.
"""
import time
import logging
from flask import jsonify, request

from config import CONFIG, typed_config
from state import state
from web.validators import _valid_mac, _clamp_int, _valid_iface, _is_valid_channel, require_live_mode
from web.middleware import require_engine, get_json_body, require_confirmation
from web.responses import json_ok, json_error
from web.route_constants import (
    MAX_SSID_LENGTH, MAX_REASON_LENGTH, WIFI_6G_CHANNEL_MAX,
    LAT_MIN, LAT_MAX, LON_MIN, LON_MAX,
)

logger = logging.getLogger(__name__)


# ── Direction Finding / Bearing (Sprint 3) ─────────────────────────────────


def api_device_bearing(mac):
    """Get bearing data for a specific device."""
    mac = mac.upper()
    dev = state.device_history.get(mac)
    if not dev:
        return json_error("Device not found", 404)
    return jsonify({
        "bssid": mac,
        "bearing_deg": getattr(dev, "bearing_deg", None),
        "bearing_confidence": getattr(dev, "bearing_confidence", 0.0),
        "bearing_method": getattr(dev, "bearing_method", ""),
        "bearing_timestamp": getattr(dev, "bearing_timestamp", 0.0),
        "estimated_pos": getattr(dev, "estimated_pos", None),
        "position_accuracy_m": getattr(dev, "position_accuracy_m", 0.0),
    })


def api_bearing_devices():
    """List all devices with bearing data."""
    results = []
    for mac, dev in state.device_history.items():
        bearing = getattr(dev, "bearing_deg", None)
        if bearing is not None:
            results.append({
                "bssid": mac,
                "vendor": getattr(dev, "vendor", "Unknown"),
                "bearing_deg": bearing,
                "bearing_confidence": getattr(dev, "bearing_confidence", 0.0),
                "bearing_method": getattr(dev, "bearing_method", ""),
                "bearing_timestamp": getattr(dev, "bearing_timestamp", 0.0),
                "signal_dbm": list(dev.signal_history)[-1] if dev.signal_history else -100,
            })
    results.sort(key=lambda x: x["bearing_timestamp"], reverse=True)
    return jsonify(results)


# ── Zones & Geofences ───────────────────────────────────────────────────────


@require_engine('zone_engine')
def api_zone_summary(engine):
    return jsonify(engine.get_zone_summary())


@require_engine('zone_engine')
def api_geofences_list(engine):
    return jsonify(engine.get_geofences())


@require_confirmation
@require_engine('zone_engine')
def api_geofences_add(engine):
    data = get_json_body()
    if not data or 'name' not in data or 'zone' not in data or 'policy' not in data:
        return json_error("JSON body with name, zone, policy required", 400)
    try:
        from engines.zone_engine import Geofence, Zone
        zone = Zone(data['zone'])
        fence = Geofence(
            fence_id=data.get('fence_id', f"fence-{int(time.time())}"),
            name=data['name'], zone=zone, policy=data['policy'],
            authorized_identities=set(data.get('authorized_identities', [])),
        )
        engine.add_geofence(fence)
        return jsonify(fence.to_dict())
    except ValueError:
        return json_error("Invalid geofence parameters", 400)


@require_confirmation
@require_engine('zone_engine')
def api_geofences_remove(engine, fence_id):
    if not engine.remove_geofence(fence_id):
        return json_error("Geofence not found", 404)
    return json_ok()


# ── Hunt Mode ───────────────────────────────────────────────────────────────


@require_confirmation
@require_live_mode
@require_engine('hunt_mode')
def api_hunt_start(engine):
    tc = typed_config()
    data = get_json_body()
    if not data or 'mac' not in data:
        return json_error("JSON body with 'mac' required", 400)
    mac = data['mac'].strip().lower()
    if not _valid_mac(mac):
        return json_error("Invalid MAC address format", 400)
    # Validate channel: 0=auto, 1-14 (2.4GHz), 32-177 (5GHz), 1-233 (6GHz)
    channel = _clamp_int(data.get('channel', 0), 0, WIFI_6G_CHANNEL_MAX, 0)
    if not _is_valid_channel(channel):
        return json_error(f"Invalid channel {channel}. Valid: 0 (auto), 1-14 (2.4GHz), 32-177 (5GHz), 1-233 (6GHz)", 400)
    device_type = data.get('device_type', 'WIFI')
    if device_type not in ('WIFI', 'BLE'):
        device_type = 'WIFI'
    antenna_mode = 'directional' if str(data.get('antenna_mode', 'omni')).strip().lower() == 'directional' else 'omni'
    from engines.hunt_mode import HuntTarget, lock_channel
    # Look up vendor from OUI database if not provided
    vendor = str(data.get('vendor', ''))[:MAX_SSID_LENGTH]
    if not vendor:
        try:
            oui_prefix = mac.upper()[:8]
            vendor = state.oui_db.get(oui_prefix, '')
        except Exception:
            vendor = ''
    # Fall back to device_history for SSID + vendor if not provided
    ssid = str(data.get('ssid', ''))[:MAX_SSID_LENGTH]
    if not ssid or not vendor:
        with state.lock:
            dev = state.device_history.get(mac)
            if dev:
                if not ssid:
                    ssid = str(getattr(dev, 'ssid', '') or dev.get('ssid', '') if isinstance(dev, dict) else '')[:MAX_SSID_LENGTH]
                if not vendor:
                    vendor = str(getattr(dev, 'vendor', '') or dev.get('vendor', '') if isinstance(dev, dict) else '')[:MAX_SSID_LENGTH]
    target = HuntTarget(
        mac=mac, channel=channel, device_type=device_type,
        ssid=ssid,
        vendor=vendor,
        antenna_mode=antenna_mode,
        identity_id=data.get('identity_id'),
        reason=str(data.get('reason', ''))[:MAX_REASON_LENGTH],
    )
    result = engine.start_hunt(target, enable_audio=bool(data.get('audio', True)))
    if result.get("status") != "started":
        status_code = 409 if result.get("error") else 400
        return jsonify(result), status_code
    if target.channel and target.device_type == 'WIFI':
        iface = tc.wifi.interface
        if _valid_iface(iface):
            lock_channel(iface, target.channel)
    return jsonify(result)


@require_confirmation
@require_live_mode
@require_engine('hunt_mode')
def api_hunt_stop(engine):
    return jsonify(engine.stop_hunt())


@require_live_mode
@require_engine('hunt_mode')
def api_hunt_status(engine):
    return jsonify(engine.get_telemetry_dict())


@require_confirmation
@require_live_mode
def api_hunt_bearing_start():
    hm = getattr(state, 'hunt_mode', None)
    if not hm or not hm.active:
        return json_error("No active hunt", 400)
    data = get_json_body()
    return jsonify(hm.start_bearing_scan(data.get('antenna_mode', 'omni')))


@require_confirmation
@require_live_mode
def api_hunt_bearing_sample():
    hm = getattr(state, 'hunt_mode', None)
    if not hm or not hm.active:
        return json_error("No active hunt", 400)
    data = get_json_body()
    if not data or 'angle' not in data:
        return json_error("JSON body with 'angle' required", 400)
    try:
        angle = float(data['angle']) % 360
    except (TypeError, ValueError):
        return json_error("Invalid angle", 400)
    hm.feed_bearing_sample(angle)
    return json_ok()


@require_confirmation
@require_live_mode
def api_hunt_bearing_stop():
    hm = getattr(state, 'hunt_mode', None)
    if not hm or not hm.active:
        return json_error("No active hunt", 400)
    result = hm.stop_bearing_scan()
    if result.get("error"):
        return jsonify(result), 400

    # Sprint 3: Persist bearing to DeviceState
    if result.get("bearing_deg") is not None:
        import time as _time
        target_mac = hm._target.mac if hm._target else None
        if target_mac:
            dev = state.device_history.get(target_mac) or state.device_history.get(target_mac.upper())
            if dev:
                dev.bearing_deg = result["bearing_deg"]
                dev.bearing_confidence = result.get("confidence", 0.0)
                dev.bearing_method = result.get("method", "")
                dev.bearing_timestamp = _time.time()

            # Sprint 9: Record observation for trilateration
            try:
                from engines.trilateration import record_bearing
                record_bearing(
                    target_mac,
                    result["bearing_deg"],
                    result.get("confidence", 0.0),
                    sensor_id="default",
                )
            except (ImportError, ModuleNotFoundError, KeyError) as e:
                logger.debug(f"Trilateration record error: {e}")

    return jsonify(result)


@require_live_mode
@require_engine('hunt_mode', fallback=[])
def api_hunt_heatmap(engine):
    return jsonify(engine._heatmap.get_trail())


# ── Bearing Lock (Sprint 9 Phase C) ─────────────────────────────────────────

@require_confirmation
def api_hunt_bearing_lock_start():
    hm = getattr(state, 'hunt_mode', None)
    if not hm or not hm.active:
        return json_error("No active hunt", 400)
    result = hm.start_bearing_lock()
    if result.get("error"):
        return jsonify(result), 400
    return jsonify(result)


@require_confirmation
def api_hunt_bearing_lock_stop():
    hm = getattr(state, 'hunt_mode', None)
    if not hm or not hm.active:
        return json_error("No active hunt", 400)
    return jsonify(hm.stop_bearing_lock())


def api_hunt_bearing_lock_state():
    hm = getattr(state, 'hunt_mode', None)
    if not hm:
        return jsonify({"active": False})
    return jsonify(hm.get_bearing_lock_state())


# ── Trilateration & Sensor Positions (Sprint 9) ─────────────────────────────

def api_sensor_positions():
    """List all registered sensor positions."""
    from engines.trilateration import get_sensors
    return jsonify(get_sensors())


@require_confirmation
def api_sensor_register():
    """Register or update a sensor adapter position."""
    data = get_json_body()
    if not data or 'lat' not in data or 'lon' not in data:
        return json_error("lat and lon required", 400)
    try:
        lat = float(data['lat'])
        lon = float(data['lon'])
        alt = float(data.get('alt', 0))
    except (ValueError, TypeError):
        return json_error("lat, lon, alt must be numeric", 400)
    if not (LAT_MIN <= lat <= LAT_MAX) or not (LON_MIN <= lon <= LON_MAX):
        return json_error(f"lat must be [{LAT_MIN},{LAT_MAX}], lon must be [{LON_MIN},{LON_MAX}]", 400)
    from engines.trilateration import register_sensor
    adapter_id = data.get('adapter_id', 'default')
    register_sensor(adapter_id, lat, lon, alt, data.get('label', ''))
    return jsonify({"status": "ok", "adapter_id": adapter_id})


@require_confirmation
def api_sensor_remove():
    """Remove a sensor position."""
    data = get_json_body()
    if not data or 'adapter_id' not in data:
        return json_error("adapter_id required", 400)
    from engines.trilateration import remove_sensor
    remove_sensor(data['adapter_id'])
    return jsonify({"status": "ok"})


def api_trilaterate(mac):
    """Compute or retrieve trilaterated position for a device."""
    if not _valid_mac(mac):
        return json_error("Invalid MAC", 400)
    from engines.trilateration import compute_trilateration
    result = compute_trilateration(mac)
    if result:
        return jsonify(result)
    return json_error("Insufficient bearing data for trilateration", 404)


def api_trilaterated_devices():
    """List all devices with estimated positions."""
    from engines.trilateration import get_trilaterated_devices
    return jsonify(get_trilaterated_devices())


def api_bearing_observations(mac):
    """Get bearing observations for a device."""
    if not _valid_mac(mac):
        return json_error("Invalid MAC", 400)
    from engines.trilateration import get_observations
    return jsonify(get_observations(mac))


def register_spatial_routes(app):
    # Bearing / direction finding
    app.add_url_rule('/api/bearing/<mac>', 'api_device_bearing', api_device_bearing)
    app.add_url_rule('/api/bearing/devices', 'api_bearing_devices', api_bearing_devices)
    # Zones / geofences
    app.add_url_rule('/api/zones/summary', 'api_zone_summary', api_zone_summary)
    app.add_url_rule('/api/zones/geofences', 'api_geofences_list', api_geofences_list, methods=['GET'])
    app.add_url_rule('/api/zones/geofences', 'api_geofences_add', api_geofences_add, methods=['POST'])
    app.add_url_rule('/api/zones/geofences/<fence_id>', 'api_geofences_remove', api_geofences_remove, methods=['DELETE'])
    # Hunt mode
    app.add_url_rule('/api/hunt/start', 'api_hunt_start', api_hunt_start, methods=['POST'])
    app.add_url_rule('/api/hunt/stop', 'api_hunt_stop', api_hunt_stop, methods=['POST'])
    app.add_url_rule('/api/hunt/status', 'api_hunt_status', api_hunt_status)
    app.add_url_rule('/api/hunt/bearing/start', 'api_hunt_bearing_start', api_hunt_bearing_start, methods=['POST'])
    app.add_url_rule('/api/hunt/bearing/sample', 'api_hunt_bearing_sample', api_hunt_bearing_sample, methods=['POST'])
    app.add_url_rule('/api/hunt/bearing/stop', 'api_hunt_bearing_stop', api_hunt_bearing_stop, methods=['POST'])
    app.add_url_rule('/api/hunt/heatmap', 'api_hunt_heatmap', api_hunt_heatmap)
    app.add_url_rule('/api/hunt/bearing/lock/start', 'api_hunt_bearing_lock_start', api_hunt_bearing_lock_start, methods=['POST'])
    app.add_url_rule('/api/hunt/bearing/lock/stop', 'api_hunt_bearing_lock_stop', api_hunt_bearing_lock_stop, methods=['POST'])
    app.add_url_rule('/api/hunt/bearing/lock/state', 'api_hunt_bearing_lock_state', api_hunt_bearing_lock_state)
    # Trilateration / sensors
    app.add_url_rule('/api/sensors', 'api_sensor_positions', api_sensor_positions)
    app.add_url_rule('/api/sensors/register', 'api_sensor_register', api_sensor_register, methods=['POST'])
    app.add_url_rule('/api/sensors/remove', 'api_sensor_remove', api_sensor_remove, methods=['POST'])
    app.add_url_rule('/api/trilaterate/<mac>', 'api_trilaterate', api_trilaterate)
    app.add_url_rule('/api/trilaterate/devices', 'api_trilaterated_devices', api_trilaterated_devices)
    app.add_url_rule('/api/trilaterate/observations/<mac>', 'api_bearing_observations', api_bearing_observations)

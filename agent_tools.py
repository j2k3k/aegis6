"""
Aegis-6 Agent Tool Registry
Typed tool definitions + executor functions that query live state and database.
The agent's reasoning loop calls these to investigate the RF environment.

Each tool is a pure function: (params) -> structured dict.  No LLM calls here.
"""

import json
import time
import logging
import statistics
from typing import Any, Dict, List

from state import state
from database import db_read
from oui import get_vendor, is_randomized_mac

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
#  Tool Schema Definitions (fed to the LLM so it knows what's available)
# ═══════════════════════════════════════════════════════════════════

TOOL_SCHEMAS: List[Dict[str, Any]] = [
    {
        "name": "query_devices",
        "description": (
            "Search live WiFi devices. Returns BSSID, SSID, vendor, signal, "
            "security, channel, authorized status, HE/MFP capability, and age. "
            "Use this to inspect the current RF environment."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "bssid": {"type": "string", "description": "Exact or prefix BSSID match"},
                "ssid": {"type": "string", "description": "SSID substring match"},
                "vendor": {"type": "string", "description": "Vendor name substring"},
                "channel": {"type": "integer", "description": "WiFi channel number"},
                "authorized": {"type": "boolean", "description": "Filter by authorized status"},
                "min_signal": {"type": "integer", "description": "Minimum signal dBm"},
                "last_seen_minutes": {"type": "integer", "description": "Only devices seen in last N minutes"},
                "limit": {"type": "integer", "description": "Max results (default 25)"},
            },
        },
    },
    {
        "name": "query_alerts",
        "description": (
            "Search recent alerts/detections. Returns alert type, severity, "
            "BSSID, details, and timestamp. Use to understand what threats "
            "have been detected."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "bssid": {"type": "string", "description": "Filter by BSSID"},
                "alert_type": {"type": "string", "description": "e.g. EVIL_TWIN, DEAUTH_FLOOD, KARMA_ATTACK"},
                "severity": {"type": "string", "description": "LOW, MEDIUM, HIGH, or CRITICAL"},
                "last_minutes": {"type": "integer", "description": "Time window (default 60)"},
                "limit": {"type": "integer", "description": "Max results (default 30)"},
            },
        },
    },
    {
        "name": "query_device_detail",
        "description": (
            "Deep inspection of a single device: signal history, beacon jitter, "
            "SN anomalies, RSSI jumps, deauth stats, channels seen, probed SSIDs, "
            "cross-protocol links, and bandit (attack tool) detection."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "bssid": {"type": "string", "description": "Device BSSID (required)"},
            },
            "required": ["bssid"],
        },
    },
    {
        "name": "query_ble_devices",
        "description": (
            "Search BLE devices. Returns MAC, name, vendor, RSSI, distance, "
            "RPA status, resolved identity, and btrpa management status."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "BLE device name substring"},
                "resolved_only": {"type": "boolean", "description": "Only show RPA-resolved devices"},
                "max_distance": {"type": "number", "description": "Max distance in meters"},
                "limit": {"type": "integer", "description": "Max results (default 25)"},
            },
        },
    },
    {
        "name": "query_airsnitch",
        "description": (
            "Get AirSnitch layer-2 attack indicators for a specific device: "
            "sequence number anomalies, RSSI jumps, multi-BSSID usage, "
            "broadcast rates. High SN anomalies + RSSI jumps = likely two "
            "physical transmitters sharing one MAC (evil twin evidence)."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "bssid": {"type": "string", "description": "Device BSSID (required)"},
            },
            "required": ["bssid"],
        },
    },
    {
        "name": "query_mesh_clusters",
        "description": (
            "Get detected mesh network clusters with RSSI spatial consistency. "
            "Shows which BSSIDs are clustered, whether they appear co-located, "
            "and SN monotonicity violations per cluster."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "cluster_id": {"type": "string", "description": "Specific cluster ID (optional)"},
            },
        },
    },
    {
        "name": "query_chains",
        "description": (
            "Get timing-correlated exfiltration chain detections. "
            "Chains are groups of devices with correlated burst traffic timing."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "min_score": {"type": "number", "description": "Min correlation score 0-1 (default 0.5)"},
            },
        },
    },
    {
        "name": "suggest_whitelist",
        "description": (
            "Analyze devices and suggest which ones are safe to authorize/whitelist. "
            "Evaluates vendor reputation, signal stability, security posture, "
            "time on network, and absence of alerts. Returns ranked suggestions "
            "with confidence and reasoning. Use this to help the operator reduce "
            "noise from known-good infrastructure."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "min_age_minutes": {"type": "integer", "description": "Min time on network (default 10)"},
                "max_suggestions": {"type": "integer", "description": "Max devices to suggest (default 10)"},
            },
        },
    },
    {
        "name": "authorize_device",
        "description": (
            "Add a device to the authorized/whitelist. Only call this when the "
            "operator explicitly confirms they want to whitelist a device. "
            "Never auto-authorize without operator approval."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "bssid": {"type": "string", "description": "Device BSSID to authorize (required)"},
                "reason": {"type": "string", "description": "Why this device is being authorized"},
            },
            "required": ["bssid"],
        },
    },
    {
        "name": "query_environment_summary",
        "description": (
            "Get a high-level summary of the current RF environment: total device "
            "counts, authorized vs unauthorized, active alerts by severity, "
            "active mission info, and service health. Good starting point for "
            "situational awareness."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "query_hunt_telemetry",
        "description": (
            "Get current hunt mode status and telemetry. When a hunt is active, "
            "returns target MAC/SSID/vendor, RSSI (raw + Kalman-filtered), trend "
            "(warmer/colder/stable), proximity zone, velocity, duration, sample rate, "
            "peak RSSI, bearing data, and state machine status. When no hunt is active, "
            "returns {active: false}. Use this to provide real-time commentary and "
            "suggest next moves during an active hunt."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "submit_finding",
        "description": (
            "Record an agent finding as an alert visible to the operator. "
            "Only use when you have concrete evidence of something noteworthy. "
            "Include specific BSSIDs, signal values, and timestamps as evidence."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "summary": {"type": "string", "description": "One-line finding"},
                "severity": {"type": "string", "description": "LOW, MEDIUM, HIGH, or CRITICAL"},
                "devices": {"type": "array", "items": {"type": "string"}, "description": "BSSIDs involved"},
                "evidence": {"type": "string", "description": "Specific data points supporting this finding"},
                "recommendation": {"type": "string", "description": "Suggested operator action"},
            },
            "required": ["summary", "severity", "evidence"],
        },
    },
]


# ═══════════════════════════════════════════════════════════════════
#  Tool Executor Functions
# ═══════════════════════════════════════════════════════════════════

def _exec_query_devices(params: dict) -> dict:
    bssid_filter = (params.get("bssid") or "").upper()
    ssid_filter = (params.get("ssid") or "").lower()
    vendor_filter = (params.get("vendor") or "").lower()
    channel_filter = params.get("channel")
    auth_filter = params.get("authorized")
    min_signal = params.get("min_signal")
    last_minutes = params.get("last_seen_minutes", 0)
    limit = min(params.get("limit", 25), 100)

    now = time.time()
    cutoff = now - (last_minutes * 60) if last_minutes else 0

    # Snapshot raw data under read lock — no string formatting or vendor lookups here
    # OPTIMIZATION: Uses RWLock read mode for concurrent reader access (high-frequency query)
    snapshots = []
    with state.rw_lock.read():
        auth_set = set(state.authorized_devices)
        for bssid, dev in state.device_history.items():
            if bssid.startswith("deauth_"):
                continue
            if bssid_filter and not bssid.startswith(bssid_filter):
                continue

            ssid = ""
            if hasattr(dev, 'last_ssid') and dev.last_ssid:
                ssid = dev.last_ssid
            elif dev.ssids_probed:
                ssid = next(iter(dev.ssids_probed), "")

            if ssid_filter and ssid_filter not in ssid.lower():
                continue
            if vendor_filter and vendor_filter not in (dev.vendor or "").lower():
                continue
            if channel_filter and getattr(dev, 'channel', 0) != channel_filter:
                continue

            is_auth = bssid in auth_set
            if auth_filter is not None and is_auth != auth_filter:
                continue

            sig = list(dev.signal_history)[-1] if dev.signal_history else -100
            if min_signal is not None and sig < min_signal:
                continue

            last_seen = getattr(dev, 'last_seen', dev.first_seen)
            if cutoff and last_seen < cutoff:
                continue

            snapshots.append((
                bssid, ssid, dev.vendor, sig,
                getattr(dev, 'channel', 0), dev.security,
                dev.he_capable, dev.mfp_capable, is_auth,
                dev.first_seen, last_seen,
            ))
            if len(snapshots) >= limit:
                break

    # Build response dicts outside lock (vendor lookups may be slow)
    results = []
    for (bssid, ssid, vendor, sig, channel, security,
         he, mfp, is_auth, first_seen, last_seen) in snapshots:
        results.append({
            "bssid": bssid,
            "ssid": ssid or "(hidden)",
            "vendor": vendor or get_vendor(bssid),
            "signal_dbm": sig,
            "channel": channel,
            "security": security,
            "he_capable": he,
            "mfp_capable": mfp,
            "authorized": is_auth,
            "age_sec": round(now - first_seen),
            "last_seen_sec_ago": round(now - last_seen),
        })

    results.sort(key=lambda d: d["last_seen_sec_ago"])
    return {"devices": results, "total_matched": len(results)}


def _exec_query_alerts(params: dict) -> dict:
    bssid_filter = params.get("bssid", "")
    type_filter = params.get("alert_type", "")
    sev_filter = params.get("severity", "")
    last_minutes = params.get("last_minutes", 60)
    limit = min(params.get("limit", 30), 200)
    cutoff = time.time() - (last_minutes * 60)

    conditions = ["timestamp > ?"]
    args = [cutoff]

    if bssid_filter:
        conditions.append("bssid = ?")
        args.append(bssid_filter)
    if type_filter:
        conditions.append("anomaly_type = ?")
        args.append(type_filter)
    if sev_filter:
        conditions.append("severity = ?")
        args.append(sev_filter)

    where = " AND ".join(conditions)
    rows = db_read(
        f"SELECT timestamp, bssid, anomaly_type, severity, details "
        f"FROM alerts WHERE {where} ORDER BY timestamp DESC LIMIT ?",
        args + [limit]
    )

    alerts = [{
        "timestamp": str(r[0]),
        "bssid": r[1],
        "type": r[2],
        "severity": r[3],
        "details": r[4],
    } for r in rows]

    return {"alerts": alerts, "count": len(alerts)}


def _exec_query_device_detail(params: dict) -> dict:
    bssid = (params.get("bssid") or "").upper()
    if not bssid:
        return {"error": "bssid is required"}

    result = {"bssid": bssid}
    now = time.time()

    # OPTIMIZATION: Uses RWLock read mode for single device detail query
    with state.rw_lock.read():
        dev = state.device_history.get(bssid)
        if not dev:
            return {"error": f"Device {bssid} not found"}

        ssid = ""
        if hasattr(dev, 'last_ssid') and dev.last_ssid:
            ssid = dev.last_ssid
        elif dev.ssids_probed:
            ssid = next(iter(dev.ssids_probed), "")

        sig_hist = list(dev.signal_history)[-20:]
        result.update({
            "ssid": ssid or "(hidden)",
            "vendor": dev.vendor or get_vendor(bssid),
            "signal_dbm": sig_hist[-1] if sig_hist else -100,
            "signal_history": sig_hist,
            "signal_std": round(statistics.stdev(sig_hist), 1) if len(sig_hist) > 1 else 0,
            "channel": getattr(dev, 'channel', 0),
            "channels_seen": list(dev.channels_seen),
            "security": dev.security,
            "he_capable": dev.he_capable,
            "mfp_capable": dev.mfp_capable,
            "authorized": bssid in state.authorized_devices,
            "first_seen": dev.first_seen,
            "age_sec": round(now - dev.first_seen),
            "ssids_probed": list(dev.ssids_probed)[:15],
        })

        # Beacon jitter
        beacon_times = list(getattr(dev, 'beacon_timestamps', []))[-100:]
        if len(beacon_times) >= 3:
            intervals = [beacon_times[i+1] - beacon_times[i]
                         for i in range(len(beacon_times)-1)]
            mean_int = statistics.mean(intervals) * 1000
            std_int = statistics.stdev(intervals) * 1000 if len(intervals) > 1 else 0
            result["beacon_jitter"] = {
                "mean_ms": round(mean_int, 2),
                "std_ms": round(std_int, 2),
                "is_software_ap": std_int > 2.0,
                "samples": len(intervals),
            }

        # AirSnitch indicators
        tracker = state.mac_seq_tracker.get(bssid, {})
        result["airsnitch"] = {
            "sn_anomalies": tracker.get("anomalies", 0),
            "rssi_jumps": tracker.get("rssi_jumps", 0),
            "multi_bssid": list(state.mac_bssid_map.get(bssid, set())),
        }

        # Bandit detection
        oui6 = bssid.replace(':', '').replace('-', '')[:6].upper()
        ssid_lower = ssid.lower()
        if oui6 in ('DEADBE', 'DAD00D') or 'pwn' in ssid_lower:
            result["bandit"] = {"type": "pwnagotchi", "confidence": 0.9}
        elif oui6 in ('00C0CA', '1CBFCE'):
            result["bandit"] = {"type": "wifi_pineapple", "confidence": 0.9}
        elif oui6 in ('ACDD6F', 'DC5475', '240AC4', '3CE90E', 'BCDDC2',
                       '7CDFA1', 'A4CF12', 'ECFABC', 'C8F09E', 'CC50E3'):
            result["bandit"] = {"type": "flipper_zero", "confidence": 0.5}

    # Alerts for this device
    rows = db_read(
        "SELECT timestamp, anomaly_type, severity, details "
        "FROM alerts WHERE bssid = ? ORDER BY timestamp DESC LIMIT 10",
        [bssid]
    )
    result["recent_alerts"] = [{
        "timestamp": str(r[0]), "type": r[1],
        "severity": r[2], "details": r[3],
    } for r in rows]

    return result


def _exec_query_ble_devices(params: dict) -> dict:
    name_filter = (params.get("name") or "").lower()
    resolved_only = params.get("resolved_only", False)
    max_distance = params.get("max_distance")
    limit = min(params.get("limit", 25), 100)
    now = time.time()

    # Snapshot under read lock
    # OPTIMIZATION: Uses RWLock read mode for concurrent reader access (high-frequency query)
    snapshots = []
    with state.rw_lock.read():
        for mac, d in state.ble_devices.items():
            if name_filter and name_filter not in (d.name or "").lower():
                continue
            if resolved_only and not d.resolved_identity:
                continue
            dist = getattr(d, 'distance_m', 0.0)
            if max_distance is not None and dist > max_distance:
                continue

            snapshots.append((
                mac, d.name or "", d.vendor or "", d.rssi, dist,
                d.is_rpa, d.resolved_identity or None,
                getattr(d, 'btrpa_managed', False),
                getattr(d, 'last_seen', now),
            ))
            if len(snapshots) >= limit:
                break

    # Build response dicts outside lock
    results = [{
        "mac": mac, "name": name, "vendor": vendor, "rssi": rssi,
        "distance_m": dist, "is_rpa": is_rpa,
        "resolved_identity": resolved, "btrpa_managed": managed,
        "last_seen_sec_ago": round(now - last_seen),
    } for (mac, name, vendor, rssi, dist, is_rpa,
           resolved, managed, last_seen) in snapshots]

    return {"devices": results, "count": len(results)}


def _exec_query_airsnitch(params: dict) -> dict:
    bssid = (params.get("bssid") or "").upper()
    if not bssid:
        return {"error": "bssid is required"}

    now = time.time()
    # OPTIMIZATION: Uses RWLock read mode for AirSnitch query
    with state.rw_lock.read():
        tracker = state.mac_seq_tracker.get(bssid, {})
        multi_bssid = list(state.mac_bssid_map.get(bssid, set()))
        broadcast_60s = sum(
            1 for t in state.ap_broadcast_rate.get(bssid, [])
            if now - t < 60
        )

    # SN monotonicity from detection module
    try:
        from detection.airsnitch import check_sn_monotonicity
        sn_violations, sn_transitions = check_sn_monotonicity(bssid)
    except Exception:
        sn_violations, sn_transitions = 0, 0

    return {
        "bssid": bssid,
        "sn_anomalies": tracker.get("anomalies", 0),
        "rssi_jumps": tracker.get("rssi_jumps", 0),
        "sn_backward_jumps": sn_violations,
        "sn_transitions_checked": sn_transitions,
        "multi_bssid_macs": multi_bssid,
        "broadcast_frames_60s": broadcast_60s,
        "assessment": (
            "HIGH RISK: Multiple SN anomalies + RSSI jumps suggest two physical "
            "transmitters sharing this MAC (evil twin evidence)"
            if tracker.get("anomalies", 0) > 2 and tracker.get("rssi_jumps", 0) > 2
            else "Normal" if tracker.get("anomalies", 0) == 0
            else "Elevated: Some anomalies detected, worth monitoring"
        ),
    }


def _exec_query_mesh_clusters(params: dict) -> dict:
    cluster_id = params.get("cluster_id")

    # OPTIMIZATION: Uses RWLock read mode for mesh cluster query
    with state.rw_lock.read():
        clusters_raw = getattr(state, 'mesh_clusters', {})
        if cluster_id:
            cluster = clusters_raw.get(cluster_id)
            if not cluster:
                return {"error": f"Cluster {cluster_id} not found"}
            clusters = {cluster_id: cluster}
        else:
            clusters = dict(clusters_raw)

    result = []
    for cid, cluster in clusters.items():
        bssids = list(cluster.get("bssids", set()))
        entry = {
            "cluster_id": cid,
            "bssids": bssids,
            "node_count": len(bssids),
        }
        try:
            from detection.mesh import check_rssi_spatial_consistency
            rssi_data = check_rssi_spatial_consistency(cid)
            if rssi_data:
                entry["rssi_spatial"] = {
                    "spread": rssi_data["spread"],
                    "co_located": rssi_data["co_located"],
                    "mean_rssi": rssi_data["mean_rssi"],
                }
        except Exception:
            pass
        result.append(entry)

    return {"clusters": result, "count": len(result)}


def _exec_query_chains(params: dict) -> dict:
    min_score = params.get("min_score", 0.5)
    chains = []

    if state.correlation_engine:
        try:
            raw = state.correlation_engine.get_chains()
            for c in (raw or []):
                score = c.get("score", 0)
                if score >= min_score:
                    chains.append(c)
        except Exception:
            pass

    return {"chains": chains, "count": len(chains)}


def _exec_suggest_whitelist(params: dict) -> dict:
    """Analyze devices and suggest whitelist candidates."""
    min_age = params.get("min_age_minutes", 10) * 60
    max_suggestions = min(params.get("max_suggestions", 10), 30)
    now = time.time()

    # Snapshot raw data under lock
    raw_candidates = []
    with state.lock:
        auth_set = set(state.authorized_devices)
        total_unauth = sum(
            1 for b in state.device_history
            if b not in auth_set and not b.startswith("deauth_")
        )
        for bssid, dev in state.device_history.items():
            if bssid.startswith("deauth_"):
                continue
            if bssid in auth_set:
                continue

            age = now - dev.first_seen
            if age < min_age:
                continue

            ssid = ""
            if hasattr(dev, 'last_ssid') and dev.last_ssid:
                ssid = dev.last_ssid
            elif dev.ssids_probed:
                ssid = next(iter(dev.ssids_probed), "")

            sig_hist = list(dev.signal_history)[-20:]
            tracker = state.mac_seq_tracker.get(bssid, {})

            raw_candidates.append((
                bssid, ssid, dev.vendor, sig_hist,
                dev.security or "", dev.mfp_capable, age,
                tracker.get("anomalies", 0), tracker.get("rssi_jumps", 0),
            ))

    # Score candidates outside lock
    candidates = []
    for (bssid, ssid, dev_vendor, sig_hist, sec,
         mfp, age, sn_anom, rssi_jumps) in raw_candidates:

        sig_std = statistics.stdev(sig_hist) if len(sig_hist) > 1 else 999
        vendor = dev_vendor or get_vendor(bssid)
        randomized = is_randomized_mac(bssid)

        score = 0.0
        reasons = []

        if vendor and vendor != "Unknown" and not randomized:
            score += 25
            reasons.append(f"Known vendor: {vendor}")
        elif randomized:
            score -= 30
            reasons.append("Randomized MAC (likely transient)")

        if sig_std < 3.0 and len(sig_hist) >= 5:
            score += 20
            reasons.append(f"Stable signal (std={sig_std:.1f}dB)")

        if "WPA3" in sec or "WPA2" in sec:
            score += 15
            reasons.append(f"Good security: {sec}")
        elif sec == "OPEN":
            score -= 20
            reasons.append("OPEN network (no encryption)")

        if mfp:
            score += 10
            reasons.append("MFP/PMF capable")

        if age > 3600:
            score += 15
            reasons.append(f"On network {age/3600:.1f}h")
        elif age > 600:
            score += 5

        if sn_anom > 0:
            score -= 30
            reasons.append(f"SN anomalies: {sn_anom}")
        if rssi_jumps > 0:
            score -= 15
            reasons.append(f"RSSI jumps: {rssi_jumps}")

        candidates.append({
            "bssid": bssid,
            "ssid": ssid or "(hidden)",
            "vendor": vendor,
            "security": sec,
            "signal_dbm": sig_hist[-1] if sig_hist else -100,
            "age_minutes": round(age / 60),
            "score": round(score),
            "reasons": reasons,
        })

    # Check DB for alert history (outside lock)
    for c in candidates:
        try:
            rows = db_read(
                "SELECT COUNT(*) FROM alerts WHERE bssid = ? AND severity IN ('HIGH', 'CRITICAL')",
                [c["bssid"]]
            )
            alert_count = rows[0][0] if rows else 0
            if alert_count > 0:
                c["score"] -= alert_count * 20
                c["reasons"].append(f"{alert_count} high/critical alerts")
        except Exception:
            pass

    candidates.sort(key=lambda c: c["score"], reverse=True)
    suggestions = candidates[:max_suggestions]

    safe = [c for c in suggestions if c["score"] > 0]
    risky = [c for c in suggestions if c["score"] <= 0]

    return {
        "safe_to_whitelist": safe,
        "not_recommended": risky[:5],
        "total_unauthorized": total_unauth,
    }


def _exec_authorize_device(params: dict) -> dict:
    bssid = (params.get("bssid") or "").upper()
    reason = params.get("reason", "Agent-suggested whitelist")

    if not bssid:
        return {"error": "bssid is required"}

    with state.lock:
        if bssid in state.authorized_devices:
            return {"status": "already_authorized", "bssid": bssid}
        dev = state.device_history.get(bssid)
        if not dev:
            return {"error": f"Device {bssid} not found"}

    ssid = ""
    if hasattr(dev, 'last_ssid') and dev.last_ssid:
        ssid = dev.last_ssid

    with state.lock:
        state.authorized_devices.add(bssid)
    state.write_queue.put(("authorize", {
        "bssid": bssid,
        "vendor": get_vendor(bssid),
        "ssid": ssid,
    }))

    logger.info(f"Agent authorized device: {bssid} ({reason})")
    return {"status": "authorized", "bssid": bssid, "ssid": ssid, "reason": reason}


def _exec_query_environment_summary(params: dict) -> dict:
    now = time.time()
    with state.lock:
        total_wifi = sum(1 for b in state.device_history if not b.startswith("deauth_"))
        authorized = len(state.authorized_devices)
        total_ble = len(state.ble_devices)
        ble_resolved = sum(1 for d in state.ble_devices.values() if d.resolved_identity)

    # Alert counts by severity
    sev_counts = {}
    for sev in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        rows = db_read(
            "SELECT COUNT(*) FROM alerts WHERE severity = ? AND timestamp > ?",
            [sev, now - 3600]
        )
        sev_counts[sev] = rows[0][0] if rows else 0

    mission = None
    if state.active_mission:
        m = state.active_mission
        mission = {"name": m.name, "description": getattr(m, 'description', '')}

    return {
        "wifi_devices": total_wifi,
        "wifi_authorized": authorized,
        "wifi_unauthorized": total_wifi - authorized,
        "ble_devices": total_ble,
        "ble_resolved_identities": ble_resolved,
        "alerts_last_hour": sev_counts,
        "alerts_total_last_hour": sum(sev_counts.values()),
        "active_mission": mission,
        "btrpa_available": getattr(state, 'btrpa_bridge', None) is not None,
    }


def _exec_query_hunt_telemetry(params: dict) -> dict:
    """Get live hunt mode telemetry for agent commentary."""
    hm = getattr(state, 'hunt_mode', None)
    if not hm or not hm.active:
        return {"active": False}

    telem = hm.get_telemetry_dict()

    # Also pull device detail + alerts for the target if it's a WiFi hunt
    target_mac = (telem.get("target") or {}).get("mac", "")
    enrichment = {}
    if target_mac:
        # Check for alerts on target
        rows = db_read(
            "SELECT timestamp, anomaly_type, severity, details "
            "FROM alerts WHERE bssid = ? ORDER BY timestamp DESC LIMIT 5",
            [target_mac.upper()]
        )
        enrichment["target_alerts"] = [{
            "timestamp": str(r[0]), "type": r[1],
            "severity": r[2], "details": r[3],
        } for r in rows]

        # Check airsnitch indicators
        with state.lock:
            tracker = state.mac_seq_tracker.get(target_mac.upper(), {})
            enrichment["target_airsnitch"] = {
                "sn_anomalies": tracker.get("anomalies", 0),
                "rssi_jumps": tracker.get("rssi_jumps", 0),
            }

            # Is it authorized?
            enrichment["target_authorized"] = target_mac.upper() in state.authorized_devices

    return {
        "active": True,
        "state": telem.get("state"),
        "target": telem.get("target"),
        "raw_rssi": telem.get("raw_rssi"),
        "filtered_rssi": telem.get("filtered_rssi"),
        "rssi_velocity": telem.get("rssi_velocity"),
        "trend": telem.get("trend"),
        "zone": telem.get("zone"),
        "sample_rate": telem.get("sample_rate"),
        "samples_total": telem.get("samples_total"),
        "duration_sec": telem.get("duration_sec"),
        "peak_rssi": telem.get("peak_rssi"),
        "bearing": telem.get("bearing"),
        "antenna_guidance": telem.get("antenna_guidance"),
        **enrichment,
    }


def _exec_submit_finding(params: dict) -> dict:
    summary = params.get("summary", "")
    severity = params.get("severity", "MEDIUM")
    devices = params.get("devices", [])
    evidence = params.get("evidence", "")
    recommendation = params.get("recommendation", "")

    if not summary or not evidence:
        return {"error": "summary and evidence are required"}

    if severity not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
        severity = "MEDIUM"

    details = f"[AI] {summary}\nEvidence: {evidence}"
    if recommendation:
        details += f"\nRecommendation: {recommendation}"

    for bssid in (devices or ["N/A"]):
        state.emit_alert(
            anomaly_type="AGENT_FINDING",
            bssid=bssid,
            severity=severity,
            details=details,
        )

    logger.info(f"Agent finding: [{severity}] {summary}")
    return {"status": "submitted", "severity": severity, "devices": devices}


# ═══════════════════════════════════════════════════════════════════
#  Tool Dispatcher
# ═══════════════════════════════════════════════════════════════════

TOOL_EXECUTORS = {
    "query_devices": _exec_query_devices,
    "query_alerts": _exec_query_alerts,
    "query_device_detail": _exec_query_device_detail,
    "query_ble_devices": _exec_query_ble_devices,
    "query_airsnitch": _exec_query_airsnitch,
    "query_mesh_clusters": _exec_query_mesh_clusters,
    "query_chains": _exec_query_chains,
    "suggest_whitelist": _exec_suggest_whitelist,
    "authorize_device": _exec_authorize_device,
    "query_environment_summary": _exec_query_environment_summary,
    "query_hunt_telemetry": _exec_query_hunt_telemetry,
    "submit_finding": _exec_submit_finding,
}


MAX_RESULT_LEN = 4000


def truncate_result(result: dict) -> str:
    """Serialize a tool result, truncating to MAX_RESULT_LEN while keeping valid JSON."""
    result_str = json.dumps(result, default=str)
    if len(result_str) <= MAX_RESULT_LEN:
        return result_str
    # Truncate lists first — they're the usual culprit
    if isinstance(result, dict):
        truncated = {}
        for k, v in result.items():
            if isinstance(v, list) and len(v) > 5:
                truncated[k] = v[:5]
                truncated[f"_{k}_note"] = f"Truncated: showing 5 of {len(v)} items"
            else:
                truncated[k] = v
        result_str = json.dumps(truncated, default=str)
        if len(result_str) <= MAX_RESULT_LEN:
            return result_str
    # Last resort: hard truncate with a valid wrapper
    return json.dumps({"truncated": result_str[:MAX_RESULT_LEN - 50], "note": "Result truncated"})


def execute_tool(name: str, params: dict) -> dict:
    """
    Dispatch a tool call by name.  Returns structured result dict.
    Unknown tools return an error dict (never raises).
    """
    executor = TOOL_EXECUTORS.get(name)
    if not executor:
        return {"error": f"Unknown tool: {name}"}
    try:
        return executor(params)
    except Exception as e:
        logger.error(f"Tool {name} execution error: {e}")
        return {"error": f"Tool {name} failed: {e}"}

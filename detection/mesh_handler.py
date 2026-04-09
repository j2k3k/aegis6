"""Mesh detection helpers for beacon processing."""

from __future__ import annotations

import logging
from typing import Any

from config import CONFIG
from state import state
from models import AlertRecord
from analysis import (
    check_mesh_beacon, check_mesh_vendor_ie,
    check_vendor_cluster, check_dual_role_device,
    check_ie_fingerprint_mesh, check_multi_channel_mesh,
    check_slow_burn, record_detection_hit, check_cross_detection,
    detect_easymesh_ie, build_mesh_clusters,
    is_authorized_or_mesh_sibling, check_coordinated_heartbeat,
)
from detection.esp_mesh import (
    record_mesh_lite_beacon,
    reconstruct_mesh_topology, check_reparenting,
)
from handlers.shared import airsnitch_throttled, enqueue_alert_nowait

logger = logging.getLogger(__name__)

_MESH_CLUSTER_INTERVAL = CONFIG.get("mesh_cluster_rebuild_interval", 5.0)
_mesh_cluster_last_build = 0.0


def _maybe_rebuild_mesh_clusters(timestamp: float):
    """Rebuild mesh clusters at most once per interval."""
    global _mesh_cluster_last_build
    if timestamp - _mesh_cluster_last_build >= _MESH_CLUSTER_INTERVAL:
        build_mesh_clusters(timestamp)
        with state.lock:
            has_ml_nodes = bool(state.mesh_lite_nodes)
        if has_ml_nodes:
            reconstruct_mesh_topology(timestamp)
        _mesh_cluster_last_build = timestamp


def _run_mesh_detections(bssid, pkt, timestamp, phy_caps=None):
    """Run mesh/rogue AP detection and emit alerts."""
    detections = []

    if phy_caps:
        ml_result = record_mesh_lite_beacon(bssid, pkt, timestamp, phy_caps)
        if ml_result and not airsnitch_throttled("MESH_LITE", bssid, timestamp):
            state.emit_alert(anomaly_type="ROGUE_MESH", bssid=bssid,
                             severity="HIGH", details=ml_result, cooldown=120)
            record_detection_hit(bssid, "esp_mesh_lite", timestamp)

        rp_result = check_reparenting(bssid, timestamp)
        if rp_result and not airsnitch_throttled("MESH_REPARENT", bssid, timestamp):
            state.emit_alert(anomaly_type="ROGUE_MESH", bssid=bssid,
                             severity="HIGH", details=rp_result, cooldown=120)
            record_detection_hit(bssid, "mesh_reparent", timestamp)

    em_result = detect_easymesh_ie(bssid, pkt)
    if em_result and not airsnitch_throttled("EASYMESH_IE", bssid, timestamp):
        state.emit_alert(anomaly_type="EXTERNAL_MESH", bssid=bssid,
                         severity="MEDIUM", details=em_result, cooldown=300)
        record_detection_hit(bssid, "easymesh_ie", timestamp)

    _maybe_rebuild_mesh_clusters(timestamp)

    if is_authorized_or_mesh_sibling(bssid):
        return

    # Suppress mesh alerts for known commercial mesh vendors (eero, Orbi, etc.)
    # unless exfiltration indicators are present.
    from analysis.mesh_utils import COMMERCIAL_MESH_VENDORS, get_oui_prefix
    _oui = get_oui_prefix(bssid)
    if _oui in COMMERCIAL_MESH_VENDORS:
        with state.lock:
            _has_exfil = bssid in getattr(state, 'unassociated_data_devices', set())
        if not _has_exfil:
            logger.debug("Suppressing mesh alerts for commercial vendor %s (%s)",
                         COMMERCIAL_MESH_VENDORS[_oui], bssid)
            return

    checks = [
        ("MESH_VENDOR_IE", check_mesh_vendor_ie, (bssid, pkt), "MESH_BEACON", "HIGH"),
        ("VENDOR_CLUSTER", check_vendor_cluster, (bssid, timestamp), "ROGUE_MESH", "HIGH"),
        ("DUAL_ROLE", check_dual_role_device, (bssid, timestamp), "ROGUE_MESH", "HIGH"),
        ("FP_CLUSTER", check_ie_fingerprint_mesh, (bssid, timestamp), "ROGUE_MESH", "HIGH"),
        ("MULTI_CH_MESH", check_multi_channel_mesh, (bssid, timestamp), "ROGUE_MESH", "HIGH"),
        ("SLOW_BURN", check_slow_burn, (bssid, timestamp), "ROGUE_MESH", "MEDIUM"),
        ("CROSS_DETECT", check_cross_detection, (bssid, timestamp), "ROGUE_MESH", "CRITICAL"),
    ]

    for check_name, check_fn, args, anom_type, severity in checks:
        result = check_fn(*args)
        if result and not airsnitch_throttled(check_name, bssid, timestamp):
            state.emit_alert(anomaly_type=anom_type, bssid=bssid,
                             severity=severity, details=result, cooldown=120)
            if check_name in ("FP_CLUSTER", "MULTI_CH_MESH"):
                record_detection_hit(bssid, {"FP_CLUSTER": "ie_fingerprint_cluster",
                                            "MULTI_CH_MESH": "multi_channel"}[check_name], timestamp)

    hb_alerts = check_coordinated_heartbeat(timestamp)
    for hb_detail in hb_alerts:
        state.emit_alert(anomaly_type="ROGUE_MESH", bssid=bssid,
                         severity="HIGH", details=hb_detail, cooldown=120)

    record_detection_hit(bssid, "heartbeat", timestamp) if hb_alerts else None

    vie_result = check_mesh_vendor_ie(bssid, pkt)
    if vie_result:
        record_detection_hit(bssid, "vendor_ie", timestamp)


def _queue_mesh_beacon_alert(bssid, pkt, timestamp):
    """Emit MESH_BEACON alert if detected."""
    if is_authorized_or_mesh_sibling(bssid):
        return
    from analysis.mesh_utils import COMMERCIAL_MESH_VENDORS, get_oui_prefix
    _oui = get_oui_prefix(bssid)
    if _oui in COMMERCIAL_MESH_VENDORS:
        return  # Commercial mesh vendors emit mesh beacons legitimately
    mesh_result = check_mesh_beacon(bssid, pkt)
    if mesh_result and not airsnitch_throttled("MESH_BEACON", bssid, timestamp):
        alert = AlertRecord(timestamp=timestamp, bssid=bssid,
                           anomaly_type="MESH_BEACON", severity="HIGH",
                           details=mesh_result, channel=state.current_channel)
        enqueue_alert_nowait(alert, "MESH_BEACON")

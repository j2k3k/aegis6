"""
Aegis-6 Investigation Routes — full case-file CRUD with correlation gathering.

Investigations are forensic case files that collect devices, alerts, chains,
cross-protocol links, BLE clusters, identity rotations, notes, and an audit
timeline. Designed for both human operators and autonomous agent use.
"""
import json
import uuid
import logging
from datetime import datetime

from flask import request, jsonify

from state import state
from database import db_read, db_read_dict, db_write_sync
from web.middleware import get_json_body, require_confirmation
from web.responses import json_ok, json_error, json_status
from web.validators import _valid_mac, _clamp_int
from web.route_constants import (
    INVESTIGATION_ALERTS_QUERY_LIMIT, INVESTIGATION_EVENT_QUERY_LIMIT,
    INVESTIGATION_ANOMALY_QUERY_LIMIT, INVESTIGATION_ITEMS_QUERY_LIMIT,
    INVESTIGATION_TIMELINE_QUERY_LIMIT, INVESTIGATION_NOTES_EXPORT_LIMIT,
    INVESTIGATION_ALERTS_EXPORT_MAX, HTML_DETAIL_TRUNCATE, HTML_DATA_TRUNCATE,
    HTML_ALERT_TRUNCATE, AUTO_INVESTIGATION_LOOKBACK_MINUTES,
    AUTO_INVESTIGATION_COOLDOWN_MINUTES, AUTO_INVESTIGATION_MIN_ALERTS,
    AUTO_INVESTIGATION_MIN_SEVERITY, AUTO_INVESTIGATION_TOP_DEVICES
)

logger = logging.getLogger(__name__)


def _current_operator():
    """Get operator name from session (preferred) or global fallback."""
    from flask import session as _session
    return _session.get('operator_name', '') or getattr(state, 'operator_name', '')

UUID_HEX_TRUNCATE = 8
MAX_TITLE_LENGTH = 200
MAX_DESC_LENGTH = 2000
VALID_STATUSES = ('open', 'in_progress', 'closed')
VALID_SEVERITIES = ('low', 'medium', 'high', 'critical')
# Item types that can be added to an investigation
VALID_ITEM_TYPES = (
    'device', 'alert', 'chain', 'cross_protocol',
    'ble_cluster', 'identity_rotation', 'p2p_session',
    'adversarial', 'rsn_change', 'countermeasure',
)


def _new_id():
    return uuid.uuid4().hex[:UUID_HEX_TRUNCATE]


def _log_action(investigation_id, action, details="", operator=""):
    """Queue an audit trail entry for an investigation."""
    state.write_queue.put(("investigation_log", {
        "id": _new_id(),
        "investigation_id": investigation_id,
        "action": action,
        "operator": operator or _current_operator(),
        "details": details,
    }))


def _gather_correlations(mac):
    """Gather all correlated data for a MAC address from live state.

    Returns a list of (item_type, item_id, label, data_json) tuples
    ready to be added as investigation items.
    """
    items = []
    mac_upper = mac.upper()

    # Alerts for this device
    try:
        rows = db_read(
            f"SELECT timestamp, bssid, anomaly_type, severity, details "
            f"FROM alerts WHERE UPPER(bssid) = ? "
            f"ORDER BY timestamp DESC LIMIT {INVESTIGATION_ALERTS_QUERY_LIMIT}",
            [mac_upper]
        )
        for r in rows:
            items.append((
                "alert", f"{r[0]}::{r[1]}::{r[2]}",
                f"{r[3]} - {r[2]}",
                json.dumps({"timestamp": str(r[0]), "bssid": r[1],
                            "anomaly_type": r[2], "severity": r[3],
                            "details": r[4]}, default=str)
            ))
    except Exception as e:
        logger.debug(f"Investigation correlation: alerts query failed: {e}")

    # Cross-protocol links
    try:
        engine = getattr(state, 'cross_protocol_engine', None)
        if engine:
            links = engine.get_links() if hasattr(engine, 'get_links') else []
            for link in links:
                wifi_mac = getattr(link, 'wifi_mac', '') or link.get('wifi_mac', '')
                ble_mac = getattr(link, 'ble_mac', '') or link.get('ble_mac', '')
                if mac_upper in (wifi_mac.upper(), ble_mac.upper()):
                    link_data = link if isinstance(link, dict) else vars(link)
                    items.append((
                        "cross_protocol",
                        f"{wifi_mac}::{ble_mac}",
                        f"WiFi↔BLE: {wifi_mac} — {ble_mac}",
                        json.dumps(link_data, default=str)
                    ))
    except Exception as e:
        logger.debug(f"Investigation correlation: cross_protocol failed: {e}")

    # BLE clusters
    try:
        engine = getattr(state, 'ble_cluster_engine', None)
        if engine:
            clusters = engine.get_clusters() if hasattr(engine, 'get_clusters') else []
            for cluster in clusters:
                macs = cluster.get('macs', []) if isinstance(cluster, dict) else getattr(cluster, 'macs', [])
                if any(m.upper() == mac_upper for m in macs):
                    items.append((
                        "ble_cluster",
                        cluster.get('id', '') if isinstance(cluster, dict) else getattr(cluster, 'id', ''),
                        f"BLE Cluster ({len(macs)} devices)",
                        json.dumps(cluster if isinstance(cluster, dict) else vars(cluster), default=str)
                    ))
    except Exception as e:
        logger.debug(f"Investigation correlation: ble_clusters failed: {e}")

    # Identity rotations (probe intel)
    try:
        engine = getattr(state, 'probe_intel_engine', None)
        if engine:
            rotations = engine.get_rotations() if hasattr(engine, 'get_rotations') else []
            for rot in rotations:
                old_mac = rot.get('old_mac', '') if isinstance(rot, dict) else getattr(rot, 'old_mac', '')
                new_mac = rot.get('new_mac', '') if isinstance(rot, dict) else getattr(rot, 'new_mac', '')
                if mac_upper in (old_mac.upper(), new_mac.upper()):
                    items.append((
                        "identity_rotation",
                        f"{old_mac}::{new_mac}",
                        f"Rotation: {old_mac} → {new_mac}",
                        json.dumps(rot if isinstance(rot, dict) else vars(rot), default=str)
                    ))
    except Exception as e:
        logger.debug(f"Investigation correlation: rotations failed: {e}")

    # Chain detections involving this device
    try:
        rows = db_read(
            f"SELECT timestamp, chain_type, devices, correlation_score, details "
            f"FROM chain_detections WHERE devices LIKE ? "
            f"ORDER BY timestamp DESC LIMIT {INVESTIGATION_EVENT_QUERY_LIMIT}",
            [f"%{mac_upper}%"]
        )
        for r in rows:
            items.append((
                "chain", f"{r[0]}::{r[1]}",
                f"Chain: {r[1]} (score {r[3]:.1f})" if r[3] else f"Chain: {r[1]}",
                json.dumps({"timestamp": str(r[0]), "chain_type": r[1],
                            "devices": r[2], "correlation_score": r[3],
                            "details": r[4]}, default=str)
            ))
    except Exception as e:
        logger.debug(f"Investigation correlation: chains query failed: {e}")

    # P2P sessions
    try:
        rows = db_read(
            f"SELECT timestamp, device_a, device_b, action_type, duration_sec "
            f"FROM p2p_sessions WHERE UPPER(device_a) = ? OR UPPER(device_b) = ? "
            f"ORDER BY timestamp DESC LIMIT {INVESTIGATION_EVENT_QUERY_LIMIT}",
            [mac_upper, mac_upper]
        )
        for r in rows:
            other = r[2] if r[1].upper() == mac_upper else r[1]
            items.append((
                "p2p_session", f"{r[0]}::{r[1]}::{r[2]}",
                f"P2P: {r[3]} with {other}",
                json.dumps({"timestamp": str(r[0]), "device_a": r[1],
                            "device_b": r[2], "action_type": r[3],
                            "duration_sec": r[4]}, default=str)
            ))
    except Exception as e:
        logger.debug(f"Investigation correlation: p2p query failed: {e}")

    # Adversarial detections
    try:
        rows = db_read(
            f"SELECT timestamp, mac, score, indicators, details "
            f"FROM adversarial_detections WHERE UPPER(mac) = ? "
            f"ORDER BY timestamp DESC LIMIT {INVESTIGATION_ANOMALY_QUERY_LIMIT}",
            [mac_upper]
        )
        for r in rows:
            items.append((
                "adversarial", f"{r[0]}::{r[1]}",
                f"Adversarial: score {r[2]}",
                json.dumps({"timestamp": str(r[0]), "mac": r[1],
                            "score": r[2], "indicators": r[3],
                            "details": r[4]}, default=str)
            ))
    except Exception as e:
        logger.debug(f"Investigation correlation: adversarial query failed: {e}")

    # RSN changes
    try:
        rows = db_read(
            f"SELECT timestamp, bssid, old_hash, new_hash, similarity, is_downgrade, differences "
            f"FROM rsn_changes WHERE UPPER(bssid) = ? "
            f"ORDER BY timestamp DESC LIMIT {INVESTIGATION_ANOMALY_QUERY_LIMIT}",
            [mac_upper]
        )
        for r in rows:
            label = f"RSN Change {'(DOWNGRADE)' if r[5] else ''}: {r[4]:.0%} similarity"
            items.append((
                "rsn_change", f"{r[0]}::{r[1]}",
                label,
                json.dumps({"timestamp": str(r[0]), "bssid": r[1],
                            "old_hash": r[2], "new_hash": r[3],
                            "similarity": r[4], "is_downgrade": r[5],
                            "differences": r[6]}, default=str)
            ))
    except Exception as e:
        logger.debug(f"Investigation correlation: rsn_changes query failed: {e}")

    # Countermeasure log
    try:
        rows = db_read(
            f"SELECT timestamp, target_bssid, action, packets_sent "
            f"FROM countermeasure_log WHERE UPPER(target_bssid) = ? "
            f"ORDER BY timestamp DESC LIMIT {INVESTIGATION_EVENT_QUERY_LIMIT}",
            [mac_upper]
        )
        for r in rows:
            items.append((
                "countermeasure", f"{r[0]}::{r[1]}::{r[2]}",
                f"Countermeasure: {r[2]} ({r[3]} pkts)",
                json.dumps({"timestamp": str(r[0]), "target_bssid": r[1],
                            "action": r[2], "packets_sent": r[3]}, default=str)
            ))
    except Exception as e:
        logger.debug(f"Investigation correlation: countermeasure query failed: {e}")

    return items


# ── Investigation CRUD ───────────────────────────────────────────

def api_investigations_list():
    """List all investigations, optionally filtered by status."""
    status_filter = request.args.get('status', '')
    limit = _clamp_int(request.args.get('limit', 50), 1, 200, 50)

    # Single query with LEFT JOINs for counts (eliminates N+1)
    _BASE_COLS = ("i.id, i.title, i.description, i.status, i.severity, i.operator, "
                  "i.created_at, i.updated_at, i.closed_at, i.auto_created, i.tags, i.mission")
    _JOIN_SQL = (
        f"SELECT {_BASE_COLS}, "
        "COALESCE(ic.cnt, 0) AS item_count, "
        "COALESCE(nc.cnt, 0) AS note_count "
        "FROM investigations i "
        "LEFT JOIN (SELECT investigation_id, count(*) AS cnt "
        "           FROM investigation_items GROUP BY investigation_id) ic "
        "  ON ic.investigation_id = i.id "
        "LEFT JOIN (SELECT investigation_id, count(*) AS cnt "
        "           FROM mission_notes WHERE deleted = false GROUP BY investigation_id) nc "
        "  ON nc.investigation_id = i.id "
    )
    if status_filter and status_filter in VALID_STATUSES:
        rows = db_read_dict(
            _JOIN_SQL + "WHERE i.status = ? ORDER BY i.updated_at DESC LIMIT ?",
            [status_filter, limit]
        )
    else:
        rows = db_read_dict(
            _JOIN_SQL + "ORDER BY i.updated_at DESC LIMIT ?",
            [limit]
        )

    return json_ok(rows)


def api_investigation_detail(inv_id):
    """Get full investigation case file: metadata, items, notes, timeline."""
    _INV_COLS = ("id, title, description, status, severity, operator, "
                 "created_at, updated_at, closed_at, auto_created, tags, mission")
    _ITEM_COLS = ("id, investigation_id, item_type, item_id, item_label, "
                  "item_data, added_by, added_at")
    _TIMELINE_COLS = "id, investigation_id, timestamp, action, operator, details"

    rows = db_read_dict(
        f"SELECT {_INV_COLS} FROM investigations WHERE id = ?", [inv_id]
    )
    if not rows:
        return json_error("Investigation not found", 404)

    investigation = rows[0]

    # Items
    investigation['items'] = db_read_dict(
        f"SELECT {_ITEM_COLS} FROM investigation_items WHERE investigation_id = ? "
        "ORDER BY added_at DESC",
        [inv_id]
    )

    # Notes scoped to this investigation (fallback if column missing)
    try:
        investigation['notes'] = db_read_dict(
            "SELECT id, timestamp, operator, title, note, tag "
            "FROM mission_notes WHERE investigation_id = ? AND deleted = false "
            "ORDER BY timestamp DESC",
            [inv_id]
        )
    except Exception as e:
        logger.debug(f"Failed to query investigation notes: {e}")
        investigation['notes'] = []

    # Audit timeline
    investigation['timeline'] = db_read_dict(
        f"SELECT {_TIMELINE_COLS} FROM investigation_timeline WHERE investigation_id = ? "
        f"ORDER BY timestamp DESC LIMIT {INVESTIGATION_TIMELINE_QUERY_LIMIT}",
        [inv_id]
    )

    return json_ok(investigation)


def api_investigation_create():
    """Create a new investigation case file."""
    data = get_json_body()
    title = data.get('title', '').strip()[:MAX_TITLE_LENGTH]
    if not title:
        return json_error("title is required", 400)

    inv_id = _new_id()
    operator = _current_operator()
    mission = state.active_mission.name if state.active_mission else ''
    now = datetime.now()

    # Synchronous write — investigation must be readable immediately after creation
    db_write_sync(
        """INSERT OR REPLACE INTO investigations
           (id, title, description, status, severity, operator,
            created_at, updated_at, closed_at, auto_created, tags, mission)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        [inv_id, title, data.get('description', '').strip()[:MAX_DESC_LENGTH],
         "open", data.get('severity', 'medium'), operator,
         now, now, None, data.get('auto_created', False),
         data.get('tags', ''), mission]
    )

    _log_action(inv_id, "created", f"Investigation created: {title}")

    return json_status("created", id=inv_id)


def api_investigation_update(inv_id):
    """Update investigation metadata (title, description, status, severity)."""
    _UPD_COLS = ("id, title, description, status, severity, operator, "
                 "created_at, updated_at, closed_at, auto_created, tags, mission")
    rows = db_read(f"SELECT id FROM investigations WHERE id = ?", [inv_id])
    if not rows:
        return json_error("Investigation not found", 404)

    data = get_json_body()
    # Build update from existing + new fields
    existing = db_read_dict(f"SELECT {_UPD_COLS} FROM investigations WHERE id = ?", [inv_id])[0]

    new_status = data.get('status', existing['status'])
    if new_status not in VALID_STATUSES:
        return json_error(f"Invalid status: {new_status}", 400)

    new_severity = data.get('severity', existing['severity'])
    if new_severity not in VALID_SEVERITIES:
        return json_error(f"Invalid severity: {new_severity}", 400)

    now = datetime.now()
    closed_at = existing.get('closed_at')
    if new_status == 'closed' and existing['status'] != 'closed':
        closed_at = now

    # Use UPDATE (not DELETE+INSERT) to avoid 404 race condition
    update_fields = {
        "id": inv_id,
        "title": data.get('title', existing['title']).strip()[:MAX_TITLE_LENGTH],
        "description": data.get('description', existing['description']).strip()[:MAX_DESC_LENGTH],
        "status": new_status,
        "severity": new_severity,
        "updated_at": now,
        "closed_at": closed_at,
        "tags": data.get('tags', existing.get('tags', '')),
    }
    state.write_queue.put(("investigation_update", update_fields))

    # Log status changes
    changes = []
    if new_status != existing['status']:
        changes.append(f"status: {existing['status']} → {new_status}")
    if new_severity != existing['severity']:
        changes.append(f"severity: {existing['severity']} → {new_severity}")
    if data.get('title') and data['title'] != existing['title']:
        changes.append(f"title updated")
    if changes:
        _log_action(inv_id, "updated", "; ".join(changes))

    return json_ok()


@require_confirmation
def api_investigation_delete(inv_id):
    """Delete an investigation and all associated data."""
    rows = db_read("SELECT id FROM investigations WHERE id = ?", [inv_id])
    if not rows:
        return json_error("Investigation not found", 404)

    state.write_queue.put(("investigation_delete", {"id": inv_id}))
    return json_ok()


def api_investigation_add_item(inv_id):
    """Add an item to an investigation. If item_type is 'device', auto-gathers correlations."""
    rows = db_read("SELECT id FROM investigations WHERE id = ?", [inv_id])
    if not rows:
        return json_error("Investigation not found", 404)

    data = get_json_body()
    item_type = data.get('item_type', '')
    item_id = data.get('item_id', '').strip()
    if not item_type or not item_id:
        return json_error("item_type and item_id are required", 400)
    if item_type not in VALID_ITEM_TYPES:
        return json_error(f"Invalid item_type: {item_type}", 400)

    # Validate that device item_ids reference observed devices
    if item_type == 'device':
        with state.lock:
            device_known = item_id.upper() in state.device_history or item_id in state.device_history
        if not device_known:
            return json_error("Device not found — only observed devices can be added", 404)

    operator = _current_operator()
    added_items = []

    # Add the primary item
    primary_id = _new_id()
    state.write_queue.put(("investigation_add_item", {
        "id": primary_id,
        "investigation_id": inv_id,
        "item_type": item_type,
        "item_id": item_id,
        "item_label": data.get('item_label', ''),
        "item_data": data.get('item_data', ''),
        "added_by": operator,
    }))
    added_items.append(item_type)

    # If adding a device, auto-gather all correlated evidence
    if item_type == 'device' and data.get('gather_correlations', True):
        correlations = _gather_correlations(item_id)
        for corr_type, corr_id, corr_label, corr_data in correlations:
            # Check for duplicates (same type+id already in investigation)
            existing = db_read(
                "SELECT id FROM investigation_items "
                "WHERE investigation_id = ? AND item_type = ? AND item_id = ?",
                [inv_id, corr_type, corr_id]
            )
            if not existing:
                state.write_queue.put(("investigation_add_item", {
                    "id": _new_id(),
                    "investigation_id": inv_id,
                    "item_type": corr_type,
                    "item_id": corr_id,
                    "item_label": corr_label,
                    "item_data": corr_data,
                    "added_by": "system",
                }))
                added_items.append(corr_type)

    _log_action(inv_id, "item_added",
                f"Added {item_type}: {item_id} (+{len(added_items)-1} correlations)")

    return json_ok({"added": len(added_items), "types": added_items})


@require_confirmation
def api_investigation_remove_item(inv_id, item_id):
    """Remove a specific item from an investigation."""
    rows = db_read(
        "SELECT id, item_type, item_id FROM investigation_items WHERE id = ? AND investigation_id = ?",
        [item_id, inv_id]
    )
    if not rows:
        return json_error("Item not found", 404)

    state.write_queue.put(("investigation_remove_item", {"id": item_id}))
    _log_action(inv_id, "item_removed", f"Removed {rows[0][1]}: {rows[0][2]}")
    return json_ok()


def api_investigation_generate_report(inv_id):
    """Generate an investigation-scoped report (only items in this case file)."""
    import os
    from datetime import datetime
    from html import escape as _esc
    from reports import _reports_dir, _ascii_safe_html
    from engines.alerts_human import get_alert_info

    _RPT_INV_COLS = ("id, title, description, status, severity, operator, "
                     "created_at, updated_at, closed_at, auto_created, tags, mission")
    _RPT_ITEM_COLS = ("id, investigation_id, item_type, item_id, item_label, "
                      "item_data, added_by, added_at")
    rows = db_read_dict(f"SELECT {_RPT_INV_COLS} FROM investigations WHERE id = ?", [inv_id])
    if not rows:
        return json_error("Investigation not found", 404)

    inv = rows[0]

    # ── Investigation items ──────────────────────────────────────
    items = db_read_dict(
        f"SELECT {_RPT_ITEM_COLS} FROM investigation_items WHERE investigation_id = ? "
        "ORDER BY added_at ASC", [inv_id]
    )

    # ── Investigation-scoped notes ───────────────────────────────
    inv_notes = []
    try:
        inv_notes = db_read_dict(
            "SELECT operator, title, note, timestamp, tag "
            "FROM mission_notes WHERE investigation_id = ? AND deleted = false "
            "ORDER BY timestamp ASC", [inv_id]
        )
    except Exception as e:
        logger.debug(f"Failed to query investigation notes for report: {e}")

    # ── Audit timeline ───────────────────────────────────────────
    timeline = db_read_dict(
        "SELECT timestamp, action, operator, details "
        "FROM investigation_timeline WHERE investigation_id = ? "
        "ORDER BY timestamp ASC", [inv_id]
    )

    # ── Gather device-specific alerts only for devices IN this investigation ──
    device_macs = [it['item_id'] for it in items if it['item_type'] == 'device']
    inv_alerts = []
    for mac in device_macs:
        try:
            arows = db_read(
                f"SELECT timestamp, bssid, anomaly_type, severity, details "
                f"FROM alerts WHERE UPPER(bssid) = ? "
                f"ORDER BY timestamp DESC LIMIT {INVESTIGATION_ALERTS_QUERY_LIMIT}",
                [mac.upper()]
            )
            for r in arows:
                info = get_alert_info(r[2])
                inv_alerts.append({
                    "timestamp": str(r[0]), "bssid": r[1],
                    "type": r[2], "severity": r[3],
                    "details": r[4], "title": info["title"], "icon": info["icon"],
                })
        except Exception as e:
            logger.debug(f"Failed to query alerts for device {mac}: {e}")

    # Also include alert-type items that were added directly
    alert_items = [it for it in items if it['item_type'] == 'alert']

    # ── Severity counts (only investigation alerts) ──────────────
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for a in inv_alerts:
        sev_counts[a["severity"]] = sev_counts.get(a["severity"], 0) + 1

    # ── Group items by type ──────────────────────────────────────
    items_by_type = {}
    for it in items:
        items_by_type.setdefault(it['item_type'], []).append(it)

    # ── Build HTML ───────────────────────────────────────────────
    now = datetime.now()
    title = f"Investigation Report: {inv['title']}"

    created = inv.get('created_at', '')
    status = inv.get('status', 'open').replace('_', ' ').title()
    severity = inv.get('severity', 'medium').title()

    html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8">
<title>{_esc(title)}</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:-apple-system,system-ui,sans-serif;background:#fff;color:#1a1a2e;padding:40px;max-width:1100px;margin:0 auto;font-size:14px}}
h1{{font-size:1.8em;margin-bottom:4px;color:#1a1a2e}}
h2{{font-size:1.2em;margin:24px 0 12px;padding-bottom:6px;border-bottom:2px solid #6366f1;color:#6366f1}}
h3{{font-size:1em;margin:16px 0 8px;color:#444}}
.subtitle{{color:#666;font-size:.9em;margin-bottom:24px}}
.meta-grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0}}
.meta-box{{padding:14px;border-radius:8px;border:1px solid #e2e8f0;text-align:center}}
.meta-val{{font-size:1.4em;font-weight:700}}
.meta-label{{font-size:.75em;color:#666;margin-top:4px}}
.sev-crit,.sev-critical{{color:#dc2626}}.sev-high{{color:#ea580c}}.sev-med,.sev-medium{{color:#2563eb}}.sev-low{{color:#64748b}}
table{{width:100%;border-collapse:collapse;margin:12px 0;font-size:.85em}}
th{{text-align:left;padding:8px;border-bottom:2px solid #e2e8f0;color:#64748b;font-weight:600}}
td{{padding:6px 8px;border-bottom:1px solid #f1f5f9}}
tr:hover td{{background:#f8fafc}}
.mono{{font-family:monospace;font-size:.85em}}
.summary-box{{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:16px;margin:16px 0}}
ul{{padding-left:20px;margin:8px 0}}li{{margin:4px 0}}
.timeline-item{{padding:8px 0;border-bottom:1px solid #f1f5f9;font-size:.85em}}
.timeline-action{{font-weight:600;color:#6366f1;text-transform:capitalize}}
.timeline-ts{{color:#94a3b8;font-size:.8em;float:right}}
.note-card{{background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:12px;margin:8px 0}}
.note-meta{{font-size:.75em;color:#94a3b8;margin-bottom:4px}}
.item-card{{background:#fafbfc;border:1px solid #e2e8f0;border-radius:6px;padding:10px 14px;margin:6px 0}}
.item-label{{font-weight:600;font-size:.9em}}
.item-meta{{font-size:.75em;color:#94a3b8;margin-top:2px}}
@media print{{body{{padding:20px}}.no-print{{display:none}}}}
.print-btn{{background:#6366f1;color:#fff;border:none;padding:8px 20px;border-radius:6px;cursor:pointer;font-size:.9em;margin:20px 0}}
.print-btn:hover{{background:#4f46e5}}
.footer{{margin-top:40px;padding-top:16px;border-top:1px solid #e2e8f0;color:#94a3b8;font-size:.8em;text-align:center}}
</style></head><body>

<div class="no-print">
    <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
</div>

<h1>{_esc(title)}</h1>
<div class="subtitle">
    Generated: {now.strftime('%Y-%m-%d %H:%M:%S')} | Created: {_esc(str(created))}
</div>

<div class="meta-grid">
    <div class="meta-box"><div class="meta-val">{_esc(status)}</div><div class="meta-label">Status</div></div>
    <div class="meta-box"><div class="meta-val sev-{_esc(inv.get('severity','medium'))}">{_esc(severity)}</div><div class="meta-label">Severity</div></div>
    <div class="meta-box"><div class="meta-val">{len(items)}</div><div class="meta-label">Evidence Items</div></div>
    <div class="meta-box"><div class="meta-val">{len(inv_alerts)}</div><div class="meta-label">Related Alerts</div></div>
</div>
"""

    # Description
    if inv.get('description'):
        html += f"""<h2>Description</h2>
<div class="summary-box">{_esc(inv['description'])}</div>
"""

    # ── Evidence Items ───────────────────────────────────────────
    TYPE_LABELS = {
        'device': 'Devices', 'alert': 'Alerts', 'chain': 'Attack Chains',
        'cross_protocol': 'Cross-Protocol Links', 'ble_cluster': 'BLE Clusters',
        'identity_rotation': 'Identity Rotations', 'p2p': 'P2P Links',
        'adversarial': 'Adversarial Indicators', 'rsn_change': 'RSN Changes',
        'countermeasure': 'Countermeasures',
    }

    if items:
        html += "<h2>Evidence Items</h2>\n"
        for itype, type_items in items_by_type.items():
            label = TYPE_LABELS.get(itype, itype.replace('_', ' ').title())
            html += f"<h3>{_esc(label)} ({len(type_items)})</h3>\n"
            for it in type_items:
                item_data_str = ''
                if it.get('item_data'):
                    try:
                        parsed = json.loads(it['item_data'])
                        if isinstance(parsed, dict):
                            # Show key details inline
                            detail_parts = []
                            for k, v in list(parsed.items())[:6]:
                                if v and str(v).strip():
                                    detail_parts.append(f"<strong>{_esc(k)}</strong>: {_esc(str(v)[:HTML_DETAIL_TRUNCATE])}")
                            item_data_str = " · ".join(detail_parts)
                    except Exception as e:
                        logger.debug(f"Failed to parse item_data for report: {e}")
                        item_data_str = _esc(str(it['item_data'])[:HTML_DATA_TRUNCATE])
                html += f"""<div class="item-card">
    <div class="item-label">{_esc(it.get('item_label', it['item_id']))}</div>
    <div class="item-meta">ID: <span class="mono">{_esc(it['item_id'])}</span> · Added: {_esc(str(it.get('added_at','')))}</div>
    {f'<div style="font-size:.8em;margin-top:4px;color:#555">{item_data_str}</div>' if item_data_str else ''}
</div>
"""
    else:
        html += '<h2>Evidence Items</h2>\n<p style="color:#64748b">No evidence items collected.</p>\n'

    # ── Investigation-scoped alerts ──────────────────────────────
    if inv_alerts:
        html += "<h2>Related Security Alerts</h2>\n"
        html += '<table><thead><tr><th>Severity</th><th>Alert</th><th>Device</th><th>Details</th><th>Time</th></tr></thead><tbody>\n'
        for a in inv_alerts[:INVESTIGATION_ALERTS_EXPORT_MAX]:
            sev_class = f"sev-{_esc(a['severity'].lower())}"
            html += f"""<tr class="{sev_class}">
            <td>{_esc(a['severity'])}</td>
            <td>{_esc(a['title'])}</td>
            <td class="mono">{_esc(a['bssid'])}</td>
            <td>{_esc(str(a['details'])[:HTML_ALERT_TRUNCATE])}</td>
            <td>{_esc(a['timestamp'])}</td>
        </tr>\n"""
        html += "</tbody></table>\n"

    # ── Investigation Notes ──────────────────────────────────────
    if inv_notes:
        html += f"<h2>Investigation Notes ({len(inv_notes)})</h2>\n"
        for n in inv_notes:
            op = _esc(n.get('operator', 'Unknown'))
            ts = _esc(str(n.get('timestamp', '')))
            tag = f"[{_esc(n['tag'])}] " if n.get('tag') else ""
            ntitle = f" — {_esc(n['title'])}" if n.get('title') else ""
            html += f"""<div class="note-card">
    <div class="note-meta">{tag}{op}{ntitle} · {ts}</div>
    <div>{_esc(n.get('note',''))}</div>
</div>
"""

    # ── Audit Trail ──────────────────────────────────────────────
    if timeline:
        html += f"<h2>Audit Trail ({len(timeline)})</h2>\n"
        for t in timeline:
            html += f"""<div class="timeline-item">
    <span class="timeline-action">{_esc(t.get('action',''))}</span>
    {_esc(t.get('details',''))}
    <span class="timeline-ts">{_esc(str(t.get('timestamp','')))}</span>
</div>
"""

    # Footer
    html += f"""
<div class="footer">
    Aegis-6 Investigation Report · {_esc(title)} · {now.strftime('%Y-%m-%d %H:%M:%S')}
</div>
</body></html>"""

    try:
        html = _ascii_safe_html(html)
        filename = f"report_{now.strftime('%Y%m%d_%H%M%S')}.html"
        filepath = os.path.join(_reports_dir(), filename)
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html)
        # Prune old reports to enforce retention limits
        from reports import _prune_reports
        _prune_reports()
        _log_action(inv_id, "report_generated", f"Report: {title}")
        return json_ok({"path": filename})
    except Exception as e:
        return json_error("Report generation failed", 500, exc=e)


# ── Auto-Creation Engine ─────────────────────────────────────────

import threading as _threading

# Configurable thresholds (can be updated via API)
_auto_config = {
    "enabled": False,
    "min_alerts": AUTO_INVESTIGATION_MIN_ALERTS,
    "min_severity": AUTO_INVESTIGATION_MIN_SEVERITY,
    "lookback_minutes": AUTO_INVESTIGATION_LOOKBACK_MINUTES,
    "cooldown_minutes": AUTO_INVESTIGATION_COOLDOWN_MINUTES,
}
_auto_cooldowns = {}  # device_mac -> last_auto_create_time
_auto_config_lock = _threading.Lock()  # protects _auto_config and _auto_cooldowns


SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def api_investigation_auto_config():
    """Get or update auto-investigation configuration."""
    if request.method == 'GET':
        return json_ok(_auto_config)

    # PUT requires confirmation header
    if request.headers.get("X-Confirm", "").lower() != "yes":
        return json_error(
            "Destructive operation requires confirmation. Send X-Confirm: yes header.", 403)

    data = get_json_body()
    errors = []

    # Reject unknown keys
    allowed = {'enabled', 'min_alerts', 'min_severity', 'lookback_minutes', 'cooldown_minutes'}
    unknown = set(data.keys()) - allowed
    if unknown:
        return json_error(f"Unknown keys: {', '.join(sorted(unknown))}", 400)

    # Validate types and ranges
    if 'enabled' in data:
        if not isinstance(data['enabled'], bool):
            errors.append("enabled must be a boolean")

    for int_field in ('min_alerts', 'lookback_minutes', 'cooldown_minutes'):
        if int_field in data:
            val = data[int_field]
            if not isinstance(val, int) or isinstance(val, bool):
                errors.append(f"{int_field} must be an integer")
            elif val < 1:
                errors.append(f"{int_field} must be >= 1")
            elif val > 10000:
                errors.append(f"{int_field} must be <= 10000")

    if 'min_severity' in data:
        if data['min_severity'] not in SEVERITY_RANK:
            errors.append(f"min_severity must be one of: {', '.join(sorted(SEVERITY_RANK.keys()))}")

    if errors:
        return json_error("; ".join(errors), 400)

    # Apply validated values under lock (shared with SSE emitter thread)
    with _auto_config_lock:
        for key in allowed:
            if key in data:
                _auto_config[key] = data[key]
        snapshot = dict(_auto_config)
    return json_ok(snapshot)


def check_auto_investigations():
    """Periodic check: auto-create investigations for devices with clustered alerts.

    Called from the SSE emitter thread. Non-blocking, safe to call frequently.
    """
    # Snapshot config under lock to avoid cross-thread tearing
    with _auto_config_lock:
        if not _auto_config["enabled"]:
            return
        cfg_min_alerts = _auto_config["min_alerts"]
        cfg_min_severity = _auto_config["min_severity"]
        cfg_lookback = _auto_config["lookback_minutes"]
        cfg_cooldown = _auto_config["cooldown_minutes"]

    import time as _time
    now = _time.time()
    lookback = cfg_lookback * 60
    cooldown = cfg_cooldown * 60
    min_sev_rank = SEVERITY_RANK.get(cfg_min_severity, 2)

    try:
        # Find devices with clustered high-severity alerts in the lookback window
        rows = db_read(
            f"SELECT bssid, count(*) as cnt, max(severity) as max_sev "
            f"FROM alerts "
            f"WHERE timestamp > now() - interval ? minute "
            f"GROUP BY bssid "
            f"HAVING count(*) >= ? "
            f"ORDER BY cnt DESC LIMIT {AUTO_INVESTIGATION_TOP_DEVICES}",
            [cfg_lookback, cfg_min_alerts]
        )

        for bssid, cnt, max_sev in rows:
            # Check severity threshold
            sev_rank = SEVERITY_RANK.get((max_sev or '').lower(), 0)
            if sev_rank < min_sev_rank:
                continue

            # Check cooldown
            with _auto_config_lock:
                last_create = _auto_cooldowns.get(bssid, 0)
            if now - last_create < cooldown:
                continue

            # Check if already in an open investigation
            existing = db_read(
                "SELECT i.id FROM investigations i "
                "JOIN investigation_items ii ON i.id = ii.investigation_id "
                "WHERE ii.item_type = 'device' AND ii.item_id = ? "
                "AND i.status != 'closed'",
                [bssid]
            )
            if existing:
                continue

            # Auto-create investigation
            inv_id = _new_id()
            now_dt = datetime.now()
            state.write_queue.put(("investigation_upsert", {
                "id": inv_id,
                "title": f"Auto: {cnt} alerts on {bssid}",
                "description": f"Auto-generated investigation for {bssid} with {cnt} {max_sev} alerts in {cfg_lookback}min window.",
                "status": "open",
                "severity": (max_sev or 'high').lower(),
                "operator": "system",
                "created_at": now_dt,
                "updated_at": now_dt,
                "closed_at": None,
                "auto_created": True,
                "tags": "auto",
                "mission": state.active_mission.name if state.active_mission else '',
            }))

            # Add device with correlations
            correlations = _gather_correlations(bssid)
            state.write_queue.put(("investigation_add_item", {
                "id": _new_id(),
                "investigation_id": inv_id,
                "item_type": "device",
                "item_id": bssid,
                "item_label": bssid,
                "item_data": "",
                "added_by": "system",
            }))
            for corr_type, corr_id, corr_label, corr_data in correlations:
                state.write_queue.put(("investigation_add_item", {
                    "id": _new_id(),
                    "investigation_id": inv_id,
                    "item_type": corr_type,
                    "item_id": corr_id,
                    "item_label": corr_label,
                    "item_data": corr_data,
                    "added_by": "system",
                }))

            _log_action(inv_id, "auto_created",
                        f"Auto-created: {cnt} alerts ({max_sev}) on {bssid}")
            with _auto_config_lock:
                _auto_cooldowns[bssid] = now
            logger.info(f"Auto-created investigation {inv_id} for {bssid} ({cnt} alerts)")

    except Exception as e:
        logger.warning(f"Auto-investigation check error: {e}", exc_info=True)


# ── Route Registration ───────────────────────────────────────────

def register_investigation_routes(app):
    """Register all investigation routes with the Flask app."""
    # Auto-investigation config (before <inv_id> catch-all)
    app.add_url_rule('/api/investigations/auto-config',
                     'api_investigation_auto_config',
                     api_investigation_auto_config, methods=['GET', 'PUT'])

    # List / Create
    app.add_url_rule('/api/investigations', 'api_investigations_list',
                     api_investigations_list, methods=['GET'])
    app.add_url_rule('/api/investigations', 'api_investigation_create',
                     api_investigation_create, methods=['POST'])

    # Detail / Update / Delete
    app.add_url_rule('/api/investigations/<inv_id>', 'api_investigation_detail',
                     api_investigation_detail, methods=['GET'])
    app.add_url_rule('/api/investigations/<inv_id>', 'api_investigation_update',
                     api_investigation_update, methods=['PUT'])
    app.add_url_rule('/api/investigations/<inv_id>', 'api_investigation_delete',
                     api_investigation_delete, methods=['DELETE'])

    # Items (add / remove evidence)
    app.add_url_rule('/api/investigations/<inv_id>/items', 'api_investigation_add_item',
                     api_investigation_add_item, methods=['POST'])
    app.add_url_rule('/api/investigations/<inv_id>/items/<item_id>',
                     'api_investigation_remove_item',
                     api_investigation_remove_item, methods=['DELETE'])

    # Report generation from investigation
    app.add_url_rule('/api/investigations/<inv_id>/report',
                     'api_investigation_generate_report',
                     api_investigation_generate_report, methods=['POST'])

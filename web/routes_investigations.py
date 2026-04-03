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
from database import db_read, db_read_dict
from web.middleware import get_json_body, require_confirmation
from web.responses import json_ok, json_error, json_status
from web.validators import _valid_mac, _clamp_int

logger = logging.getLogger(__name__)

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
        "operator": operator or getattr(state, 'operator_name', ''),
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
            "SELECT timestamp, bssid, anomaly_type, severity, details "
            "FROM alerts WHERE UPPER(bssid) = ? "
            "ORDER BY timestamp DESC LIMIT 50",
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
            "SELECT timestamp, chain_type, devices, correlation_score, details "
            "FROM chain_detections WHERE devices LIKE ? "
            "ORDER BY timestamp DESC LIMIT 20",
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
            "SELECT timestamp, device_a, device_b, action_type, duration_sec "
            "FROM p2p_sessions WHERE UPPER(device_a) = ? OR UPPER(device_b) = ? "
            "ORDER BY timestamp DESC LIMIT 20",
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
            "SELECT timestamp, mac, score, indicators, details "
            "FROM adversarial_detections WHERE UPPER(mac) = ? "
            "ORDER BY timestamp DESC LIMIT 10",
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
            "SELECT timestamp, bssid, old_hash, new_hash, similarity, is_downgrade, differences "
            "FROM rsn_changes WHERE UPPER(bssid) = ? "
            "ORDER BY timestamp DESC LIMIT 10",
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
            "SELECT timestamp, target_bssid, action, packets_sent "
            "FROM countermeasure_log WHERE UPPER(target_bssid) = ? "
            "ORDER BY timestamp DESC LIMIT 20",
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

    if status_filter and status_filter in VALID_STATUSES:
        rows = db_read_dict(
            "SELECT * FROM investigations WHERE status = ? "
            "ORDER BY updated_at DESC LIMIT ?",
            [status_filter, limit]
        )
    else:
        rows = db_read_dict(
            "SELECT * FROM investigations ORDER BY updated_at DESC LIMIT ?",
            [limit]
        )

    # Enrich with item counts
    for inv in rows:
        inv_id = inv['id']
        count_rows = db_read(
            "SELECT count(*) FROM investigation_items WHERE investigation_id = ?",
            [inv_id]
        )
        inv['item_count'] = count_rows[0][0] if count_rows else 0
        note_rows = db_read(
            "SELECT count(*) FROM mission_notes "
            "WHERE investigation_id = ? AND deleted = false",
            [inv_id]
        )
        inv['note_count'] = note_rows[0][0] if note_rows else 0

    return json_ok(rows)


def api_investigation_detail(inv_id):
    """Get full investigation case file: metadata, items, notes, timeline."""
    rows = db_read_dict(
        "SELECT * FROM investigations WHERE id = ?", [inv_id]
    )
    if not rows:
        return json_error("Investigation not found", 404)

    investigation = rows[0]

    # Items
    investigation['items'] = db_read_dict(
        "SELECT * FROM investigation_items WHERE investigation_id = ? "
        "ORDER BY added_at DESC",
        [inv_id]
    )

    # Notes scoped to this investigation
    investigation['notes'] = db_read_dict(
        "SELECT id, timestamp, operator, title, note, tag "
        "FROM mission_notes WHERE investigation_id = ? AND deleted = false "
        "ORDER BY timestamp DESC",
        [inv_id]
    )

    # Audit timeline
    investigation['timeline'] = db_read_dict(
        "SELECT * FROM investigation_timeline WHERE investigation_id = ? "
        "ORDER BY timestamp DESC LIMIT 100",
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
    operator = getattr(state, 'operator_name', '')
    mission = state.active_mission.name if state.active_mission else ''
    now = datetime.now()

    state.write_queue.put(("investigation_upsert", {
        "id": inv_id,
        "title": title,
        "description": data.get('description', '').strip()[:MAX_DESC_LENGTH],
        "status": "open",
        "severity": data.get('severity', 'medium'),
        "operator": operator,
        "created_at": now,
        "updated_at": now,
        "closed_at": None,
        "auto_created": data.get('auto_created', False),
        "tags": data.get('tags', ''),
        "mission": mission,
    }))

    _log_action(inv_id, "created", f"Investigation created: {title}")

    return json_status("created", id=inv_id)


def api_investigation_update(inv_id):
    """Update investigation metadata (title, description, status, severity)."""
    rows = db_read("SELECT * FROM investigations WHERE id = ?", [inv_id])
    if not rows:
        return json_error("Investigation not found", 404)

    data = get_json_body()
    # Build update from existing + new fields
    existing = db_read_dict("SELECT * FROM investigations WHERE id = ?", [inv_id])[0]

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

    operator = getattr(state, 'operator_name', '')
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
    """Generate a report from an investigation's case file."""
    from reports import generate_report

    rows = db_read_dict("SELECT * FROM investigations WHERE id = ?", [inv_id])
    if not rows:
        return json_error("Investigation not found", 404)

    inv = rows[0]

    # Gather investigation notes
    notes = db_read_dict(
        "SELECT operator, title, note, timestamp, tag "
        "FROM mission_notes WHERE investigation_id = ? AND deleted = false "
        "ORDER BY timestamp ASC",
        [inv_id]
    )

    # Build report notes from investigation data
    report_notes = f"Investigation: {inv['title']}\n"
    report_notes += f"Status: {inv['status']} | Severity: {inv['severity']}\n"
    report_notes += f"Created: {inv['created_at']} | Operator: {inv['operator']}\n\n"

    if inv.get('description'):
        report_notes += f"Description:\n{inv['description']}\n\n"

    if notes:
        report_notes += "--- Investigation Notes ---\n"
        for n in notes:
            prefix = f"[{n.get('tag', '')}] " if n.get('tag') else ""
            title_line = f" — {n['title']}" if n.get('title') else ""
            report_notes += f"{prefix}{n.get('operator', 'Unknown')}{title_line}: {n['note']}\n"

    try:
        title = f"Investigation Report: {inv['title']}"
        path = generate_report(title=title, notes=report_notes)
        _log_action(inv_id, "report_generated", f"Report: {title}")
        return json_ok({"path": __import__('os').path.basename(path)})
    except Exception as e:
        return json_error("Report generation failed", 500, exc=e)


# ── Auto-Creation Engine ─────────────────────────────────────────

# Configurable thresholds (can be updated via API)
_auto_config = {
    "enabled": False,
    "min_alerts": 5,           # Minimum alerts for a device to trigger
    "min_severity": "high",    # Minimum severity level (high, critical)
    "lookback_minutes": 30,    # Look at alerts within this window
    "cooldown_minutes": 60,    # Don't re-create for same device within this window
}
_auto_cooldowns = {}  # device_mac -> last_auto_create_time


SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def api_investigation_auto_config():
    """Get or update auto-investigation configuration."""
    if request.method == 'GET':
        return json_ok(_auto_config)

    data = get_json_body()
    for key in ('enabled', 'min_alerts', 'min_severity', 'lookback_minutes', 'cooldown_minutes'):
        if key in data:
            _auto_config[key] = data[key]
    return json_ok(_auto_config)


def check_auto_investigations():
    """Periodic check: auto-create investigations for devices with clustered alerts.

    Called from the SSE emitter thread. Non-blocking, safe to call frequently.
    """
    if not _auto_config["enabled"]:
        return

    import time as _time
    now = _time.time()
    lookback = _auto_config["lookback_minutes"] * 60
    cooldown = _auto_config["cooldown_minutes"] * 60
    min_sev_rank = SEVERITY_RANK.get(_auto_config["min_severity"], 2)

    try:
        # Find devices with clustered high-severity alerts in the lookback window
        rows = db_read(
            "SELECT bssid, count(*) as cnt, max(severity) as max_sev "
            "FROM alerts "
            "WHERE timestamp > now() - interval ? minute "
            "GROUP BY bssid "
            "HAVING count(*) >= ? "
            "ORDER BY cnt DESC LIMIT 10",
            [_auto_config["lookback_minutes"], _auto_config["min_alerts"]]
        )

        for bssid, cnt, max_sev in rows:
            # Check severity threshold
            sev_rank = SEVERITY_RANK.get((max_sev or '').lower(), 0)
            if sev_rank < min_sev_rank:
                continue

            # Check cooldown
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
                "description": f"Auto-generated investigation for {bssid} with {cnt} {max_sev} alerts in {_auto_config['lookback_minutes']}min window.",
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
            _auto_cooldowns[bssid] = now
            logger.info(f"Auto-created investigation {inv_id} for {bssid} ({cnt} alerts)")

    except Exception as e:
        logger.debug(f"Auto-investigation check error: {e}")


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

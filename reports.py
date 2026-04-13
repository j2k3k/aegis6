"""
Aegis-6 Report Generation
Generates HTML mission reports that can be saved or printed to PDF.

FIX: Uses canonical DeviceState field names (ssids_probed, channels_seen)
     instead of backward-compat aliases (ssids, channels).
UPDATE: Reads from mission_notes table instead of mission_logs.
        Includes operator name in note rendering.
"""

import os
import time
import logging
from datetime import datetime
from html import escape as _esc
from typing import List, Dict

from config import CONFIG
from state import state
from database import db_read
from engines.alerts_human import get_alert_info

logger = logging.getLogger(__name__)


def _reports_dir() -> str:
    d = CONFIG["reports_dir"]
    os.makedirs(d, exist_ok=True)
    return str(d)


def _ascii_safe_html(html: str) -> str:
    """Convert non-ASCII content into HTML character references."""
    return html.encode("ascii", "xmlcharrefreplace").decode("ascii")


def generate_report(title: str | None = None, notes: str = "") -> str:
    """
    Generate a full HTML mission report.
    Returns the path to the saved HTML file.
    """
    now = datetime.now()
    mission_name = ""
    if state.active_mission:
        mission_name = state.active_mission.name
    if not title:
        title = mission_name or f"Aegis-6 Report {now.strftime('%Y-%m-%d %H:%M')}"

    # Gather data
    uptime = time.time() - state.start_time
    hours, rem = divmod(int(uptime), 3600)
    mins, secs = divmod(rem, 60)
    duration_str = f"{hours}h {mins}m {secs}s"

    # Devices
    devices = []
    with state.lock:
        for bssid, dev in state.device_history.items():
            if bssid.startswith("deauth_"):
                continue

            # Canonical: prefer last_ssid, fall back to ssids_probed
            ssid = ""
            if hasattr(dev, "last_ssid") and dev.last_ssid:
                ssid = dev.last_ssid
            elif dev.ssids_probed:
                ssid = next(iter(dev.ssids_probed))

            devices.append({
                "bssid": bssid,
                "ssid": ssid,
                "vendor": dev.vendor,
                "security": dev.security,
                "he_capable": dev.he_capable,
                "mfp_capable": dev.mfp_capable,
                "channels": sorted(dev.channels_seen),
                "frame_count": dev.frame_count,
            })

    # Alerts from DB — fall back to in-memory recent_alerts if DB is empty
    # (batch writer may not have flushed alert_queue to disk yet)
    alert_rows = db_read(
        "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 500"
    )
    alerts = []
    for r in alert_rows:
        info = get_alert_info(r[2])
        alerts.append({
            "timestamp": str(r[0]),
            "bssid": r[1],
            "type": r[2],
            "severity": r[3],
            "details": r[4],
            "title": info["title"],
            "icon": info["icon"],
        })
    if not alerts and hasattr(state, 'recent_alerts') and state.recent_alerts:
        mem_alerts = list(state.recent_alerts)[-500:]
        for a in reversed(mem_alerts):
            info = get_alert_info(a.anomaly_type)
            alerts.append({
                "timestamp": str(datetime.fromtimestamp(a.timestamp)),
                "bssid": a.bssid,
                "type": a.anomaly_type,
                "severity": a.severity,
                "details": a.details,
                "title": info["title"],
                "icon": info["icon"],
            })

    # Mission notes from DB — reads from mission_notes (not mission_logs)
    note_rows = db_read(
        "SELECT timestamp, operator, note, mission FROM mission_notes "
        "WHERE deleted = false ORDER BY timestamp DESC"
    )
    mission_notes = [{
        "timestamp": str(r[0]),
        "operator": r[1],
        "note": r[2],
        "mission": r[3],
    } for r in note_rows]

    # GPS track + BLE count (under same lock as device snapshot for consistency)
    gps_points = []
    with state.lock:
        ble_count = len(state.ble_devices)
        for tp in state.gps_track:
            gps_points.append({"lat": tp.lat, "lon": tp.lon, "ts": tp.timestamp})

    # Severity summary
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for a in alerts:
        sev_counts[a["severity"]] = sev_counts.get(a["severity"], 0) + 1

    wifi6_count = sum(1 for d in devices if d["he_capable"])
    open_count = sum(1 for d in devices if d["security"] == "OPEN")
    no_mfp = sum(1 for d in devices if not d["mfp_capable"]
                 and d["security"] not in ("OPEN", "WEP"))

    # Build HTML
    html = _build_report_html(
        title=title,
        generated_at=now.strftime("%Y-%m-%d %H:%M:%S"),
        mission_name=mission_name,
        duration=duration_str,
        notes=notes,
        devices=devices,
        alerts=alerts,
        mission_notes=mission_notes,
        gps_points=gps_points,
        sev_counts=sev_counts,
        total_devices=len(devices),
        wifi6_count=wifi6_count,
        open_count=open_count,
        no_mfp=no_mfp,
        ble_count=ble_count,
    )

    filename = f"report_{now.strftime('%Y%m%d_%H%M%S')}.html"
    filepath = os.path.join(_reports_dir(), filename)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(html)

    logger.info(f"Report generated: {filepath}")
    _prune_reports()
    return filepath


def _prune_reports() -> None:
    """Prune old reports based on max count and max age."""
    d = _reports_dir()
    if not os.path.exists(d):
        return
    max_count = CONFIG.get("reports_max_count", 50)
    max_age_days = CONFIG.get("reports_max_age_days", 30)
    max_age_sec = max_age_days * 86400
    now = time.time()

    # Gather all report files sorted oldest first
    reports = []
    for f in os.listdir(d):
        if f.endswith(".html"):
            path = os.path.join(d, f)
            try:
                mtime = os.path.getmtime(path)
                reports.append((path, f, mtime))
            except OSError as e:
                logger.debug(f"Report file generation failed: {e}")
    reports.sort(key=lambda r: r[2])  # oldest first

    removed = 0
    # Remove reports older than max_age_days
    for path, fname, mtime in reports:
        if now - mtime > max_age_sec:
            try:
                os.remove(path)
                removed += 1
                logger.info("Pruned old report: %s (age: %dd)", fname,
                            int((now - mtime) / 86400))
            except OSError as e:
                logger.debug(f"Report file generation failed: {e}")

    # If still over max_count, remove oldest until under limit
    remaining = [r for r in reports if os.path.exists(r[0])]
    while len(remaining) > max_count:
        path, fname, _ = remaining.pop(0)
        try:
            os.remove(path)
            removed += 1
            logger.info("Pruned excess report: %s (over %d limit)", fname, max_count)
        except OSError as e:
            logger.debug(f"Report file generation failed: {e}")

    if removed:
        logger.info("Report pruning complete: %d removed", removed)


def list_reports() -> List[dict]:
    """List all generated reports."""
    d = _reports_dir()
    if not os.path.exists(d):
        return []
    reports = []
    for f in sorted(os.listdir(d), reverse=True):
        if f.endswith(".html"):
            path = os.path.join(d, f)
            reports.append({
                "filename": f,
                "size_kb": round(os.path.getsize(path) / 1024, 1),
                "created_at": os.path.getmtime(path),
            })
    return reports


def _build_device_tags(device: Dict) -> str:
    """Build HTML tags for a device."""
    tags = ""
    if device["he_capable"]:
        tags += '<span class="tag t-wifi6">WiFi 6</span> '
    if device["mfp_capable"]:
        tags += '<span class="tag t-mfp">MFP</span> '
    elif device["security"] not in ("OPEN", "WEP"):
        tags += '<span class="tag t-nomfp">No MFP</span> '
    if device["security"] == "OPEN":
        tags += '<span class="tag t-open">OPEN</span> '
    return tags


def _build_devices_section(devices: List[Dict]) -> str:
    """Build device table HTML rows. All fields are HTML-escaped
    because SSIDs and vendor strings come from the wire and could
    contain attacker-controlled content (e.g. SSID='<script>...')."""
    dev_rows = ""
    for d in devices:
        tags = _build_device_tags(d)
        dev_rows += f"""<tr>
            <td class="mono">{_esc(str(d['bssid']))}</td>
            <td>{_esc(str(d['ssid'])) if d['ssid'] else '-'}</td>
            <td>{_esc(str(d['vendor']))}</td>
            <td>{_esc(str(d['security']))}</td>
            <td>{_esc(','.join(str(c) for c in d['channels']))}</td>
            <td>{tags}</td>
            <td>{d['frame_count']}</td>
        </tr>"""
    return dev_rows


def _build_alerts_section(alerts: List[Dict]) -> str:
    """Build alert table HTML rows. All fields are HTML-escaped."""
    alert_rows = ""
    for a in alerts[:100]:
        sev_class = f"sev-{_esc(a['severity'].lower())}"
        alert_rows += f"""<tr class="{sev_class}">
            <td>{_esc(str(a['icon']))}</td>
            <td>{_esc(str(a['severity']))}</td>
            <td>{_esc(str(a['title']))}</td>
            <td class="mono">{_esc(str(a['bssid']))}</td>
            <td>{_esc(str(a['details']))}</td>
            <td>{_esc(str(a['timestamp']))}</td>
        </tr>"""
    return alert_rows


def _build_notes_section(mission_notes: List[Dict]) -> str:
    """Build operator notes list HTML. All fields are HTML-escaped."""
    note_items = ""
    for n in mission_notes:
        operator_tag = f" ({_esc(n['operator'])})" if n.get('operator') else ""
        note_items += f"<li><strong>{_esc(str(n['timestamp']))}</strong>{operator_tag}: {_esc(str(n['note']))}</li>"
    return note_items


def _build_html_header() -> str:
    """Build HTML head with styles."""
    return """<!DOCTYPE html>
<html><head><meta charset="UTF-8">
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:-apple-system,system-ui,sans-serif;background:#fff;color:#1a1a2e;padding:40px;max-width:1100px;margin:0 auto;font-size:14px}}
h1{{font-size:1.8em;margin-bottom:4px;color:#1a1a2e}}
h2{{font-size:1.2em;margin:24px 0 12px;padding-bottom:6px;border-bottom:2px solid #6366f1;color:#6366f1}}
h3{{font-size:1em;margin:16px 0 8px;color:#444}}
.subtitle{{color:#666;font-size:.9em;margin-bottom:24px}}
.stats{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:20px 0}}
.stat{{text-align:center;padding:16px;border-radius:8px;border:1px solid #e2e8f0}}
.stat-val{{font-size:1.8em;font-weight:700}}
.stat-label{{font-size:.75em;color:#666;margin-top:4px}}
.sev-crit{{color:#dc2626}}.sev-high{{color:#ea580c}}.sev-med{{color:#2563eb}}.sev-low{{color:#64748b}}
table{{width:100%;border-collapse:collapse;margin:12px 0;font-size:.85em}}
th{{text-align:left;padding:8px;border-bottom:2px solid #e2e8f0;color:#64748b;font-weight:600}}
td{{padding:6px 8px;border-bottom:1px solid #f1f5f9}}
tr:hover td{{background:#f8fafc}}
.mono{{font-family:monospace;font-size:.85em}}
.tag{{display:inline-block;padding:1px 6px;border-radius:4px;font-size:.7em;font-weight:600;margin:1px}}
.t-wifi6{{background:#7c3aed;color:#fff}}.t-mfp{{background:#16a34a;color:#fff}}
.t-nomfp{{background:#f59e0b;color:#000}}.t-open{{background:#dc2626;color:#fff}}
.sev-critical td{{background:#fef2f2}}.sev-high td{{background:#fff7ed}}
.summary-box{{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:16px;margin:16px 0}}
.exec-summary{{font-size:1em;line-height:1.6}}
ul{{padding-left:20px;margin:8px 0}}
li{{margin:4px 0}}
@media print{{body{{padding:20px}}.no-print{{display:none}}}}
.print-btn{{background:#6366f1;color:#fff;border:none;padding:8px 20px;border-radius:6px;cursor:pointer;font-size:.9em;margin:20px 0}}
.print-btn:hover{{background:#4f46e5}}
.footer{{margin-top:40px;padding-top:16px;border-top:1px solid #e2e8f0;color:#94a3b8;font-size:.8em;text-align:center}}
</style></head><body>"""


def _build_report_html(**kw) -> str:
    """Build the report HTML string. Orchestrates helper functions."""
    # Build sections
    dev_rows = _build_devices_section(kw["devices"])
    alert_rows = _build_alerts_section(kw["alerts"])
    note_items = _build_notes_section(kw["mission_notes"])
    sc = kw["sev_counts"]

    # Build alerts table HTML
    alerts_html = (
        f'<table><thead><tr><th></th><th>Severity</th><th>Alert</th>'
        f'<th>Device</th><th>Details</th><th>Time</th></tr></thead>'
        f'<tbody>{alert_rows}</tbody></table>'
        if alert_rows
        else '<p style="color:#64748b">No alerts recorded.</p>'
    )

    # Build notes HTML
    notes_html = (
        f'<ul>{note_items}</ul>'
        if note_items
        else '<p style="color:#64748b">No notes recorded.</p>'
    )

    # Build additional notes section — HTML-escape user-supplied notes
    additional_notes_html = (
        f'<h2>Additional Notes</h2><div class="summary-box">{_esc(kw["notes"])}</div>'
        if kw.get('notes')
        else ''
    )

    # HTML-escape user-supplied title and mission name
    safe_title = _esc(kw['title'])
    safe_mission = _esc(kw['mission_name']) if kw['mission_name'] else ""

    return _ascii_safe_html(f"""{_build_html_header()}
<title>{safe_title} - Aegis-6 Report</title>

<div class="no-print">
    <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
</div>

<h1>{safe_title}</h1>
<div class="subtitle">
    Generated: {kw['generated_at']} | Duration: {kw['duration']}
    {f" | Mission: {safe_mission}" if safe_mission else ""}
</div>

<h2>Executive Summary</h2>
<div class="summary-box exec-summary">
    Aegis-6 monitored the wireless environment for <strong>{kw['duration']}</strong>,
    detecting <strong>{kw['total_devices']}</strong> WiFi devices
    and <strong>{kw['ble_count']}</strong> BLE devices.
    <strong>{sc['CRITICAL']}</strong> critical and <strong>{sc['HIGH']}</strong> high-severity
    alerts were generated.
    {f"<strong>{kw['wifi6_count']}</strong> devices support WiFi 6." if kw['wifi6_count'] else ""}
    {f"<strong>{kw['open_count']}</strong> open (unsecured) networks detected." if kw['open_count'] else ""}
    {f"<strong>{kw['no_mfp']}</strong> secured APs lack Management Frame Protection." if kw['no_mfp'] else ""}
</div>

<div class="stats">
    <div class="stat"><div class="stat-val">{kw['total_devices']}</div><div class="stat-label">WiFi Devices</div></div>
    <div class="stat"><div class="stat-val">{kw['ble_count']}</div><div class="stat-label">BLE Devices</div></div>
    <div class="stat"><div class="stat-val sev-crit">{sc['CRITICAL']}</div><div class="stat-label">Critical</div></div>
    <div class="stat"><div class="stat-val sev-high">{sc['HIGH']}</div><div class="stat-label">High</div></div>
    <div class="stat"><div class="stat-val sev-med">{sc['MEDIUM']+sc['LOW']}</div><div class="stat-label">Med / Low</div></div>
</div>

<h2>Security Alerts</h2>
{alerts_html}

<h2>Device Inventory ({kw['total_devices']})</h2>
<table><thead><tr>
    <th>BSSID</th><th>SSID</th><th>Vendor</th><th>Security</th><th>Channels</th><th>Tags</th><th>Frames</th>
</tr></thead><tbody>{dev_rows}</tbody></table>

<h2>Operator Notes</h2>
{notes_html}

{additional_notes_html}

<div class="footer">
    Aegis-6 Enterprise - WiFi 6 + BLE Threat Detection<br>
    Report generated automatically. For internal use only.
</div>
</body></html>""")

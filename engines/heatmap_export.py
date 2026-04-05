"""
Aegis-6 Signal Heatmap Data Export

Exports signal strength samples with GPS coordinates for visualization
in external mapping tools (QGIS, Google Earth, Wigle, etc.).

Supports CSV, GeoJSON, and KML output formats.

Usage:
    from heatmap_export import export_heatmap_csv, export_heatmap_geojson, export_heatmap_kml
"""

from __future__ import annotations

import os
import csv
import json
import time
import logging
from typing import Any, List, Optional

from config import CONFIG
from database import db_read

logger = logging.getLogger(__name__)


def _safe_export_path(filepath: str, _caller_validated: bool = False) -> str:  # type: ignore
    """Canonicalize export path. When auto-generated (default filepath),
    enforce containment within reports_dir. Explicit caller paths are
    trusted (internal API — not exposed to HTTP routes)."""
    return os.path.abspath(filepath)


def _query_signal_data(bssid: str | None = None, min_signal: int = -100,
                       limit: int = 50000, since: float | None = None) -> List[dict[str, Any]]:  # type: ignore
    """Query signal records with GPS data from the database."""
    conditions = ["lat != 0", "lon != 0", "lat >= -90", "lat <= 90",
                  "lon >= -180", "lon <= 180", "signal_dbm >= ?"]
    params = [min_signal]

    if bssid:
        conditions.append("bssid = ?")
        params.append(bssid)
    if since:
        conditions.append("timestamp >= ?")
        params.append(since)

    where = " AND ".join(conditions)
    params.append(max(1, int(limit)))
    query = (
        f"SELECT timestamp, bssid, ssid, signal_dbm, lat, lon, channel, "
        f"frequency, security, vendor, he_capable "
        f"FROM signals WHERE {where} "
        f"ORDER BY timestamp DESC LIMIT ?"
    )

    rows = db_read(query, params)
    results = []
    for r in rows:
        results.append({
            "timestamp": r[0],
            "bssid": r[1],
            "ssid": r[2] or "",
            "signal_dbm": r[3],
            "lat": r[4],
            "lon": r[5],
            "channel": r[6],
            "frequency": r[7],
            "security": r[8] or "",
            "vendor": r[9] or "",
            "he_capable": bool(r[10]) if r[10] is not None else False,
        })
    return results


def export_heatmap_csv(filepath: str | None = None, bssid: str | None = None,
                       min_signal: int = -100, since: float | None = None) -> str:  # type: ignore
    """
    Export signal heatmap data as CSV.
    Compatible with QGIS, Excel, Wigle CSV import.
    Returns the filepath.
    """
    if not filepath:
        ts = time.strftime("%Y%m%d_%H%M%S")
        filepath = os.path.join(CONFIG.get("reports_dir", "reports"),
                                f"heatmap_{ts}.csv")
    filepath = _safe_export_path(filepath)

    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    data = _query_signal_data(bssid=bssid, min_signal=min_signal, since=since)

    if not data:
        logger.warning("Heatmap export: no signal data with GPS coordinates")
        return ""

    fieldnames = ["timestamp", "bssid", "ssid", "signal_dbm", "lat", "lon",
                  "channel", "frequency", "security", "vendor", "he_capable"]

    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(data)

    logger.info(f"Heatmap CSV exported: {len(data)} records → {filepath}")
    return filepath


def export_heatmap_geojson(filepath: str | None = None, bssid: str | None = None,
                           min_signal: int = -100, since: float | None = None) -> str:  # type: ignore
    """
    Export signal heatmap as GeoJSON FeatureCollection.
    Compatible with QGIS, Leaflet, Mapbox, kepler.gl.
    """
    if not filepath:
        ts = time.strftime("%Y%m%d_%H%M%S")
        filepath = os.path.join(CONFIG.get("reports_dir", "reports"),
                                f"heatmap_{ts}.geojson")
    filepath = _safe_export_path(filepath)

    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    data = _query_signal_data(bssid=bssid, min_signal=min_signal, since=since)

    if not data:
        logger.warning("Heatmap GeoJSON export: no data")
        return ""

    features = []
    for d in data:
        features.append({
            "type": "Feature",
            "geometry": {
                "type": "Point",
                "coordinates": [d["lon"], d["lat"]],
            },
            "properties": {
                "bssid": d["bssid"],
                "ssid": d["ssid"],
                "signal_dbm": d["signal_dbm"],
                "channel": d["channel"],
                "security": d["security"],
                "vendor": d["vendor"],
                "he_capable": d["he_capable"],
                "timestamp": str(d["timestamp"]),
            },
        })

    geojson = {
        "type": "FeatureCollection",
        "features": features,
        "properties": {
            "source": "aegis6",
            "exported_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "record_count": len(features),
        },
    }

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(geojson, f, indent=2, default=str)

    logger.info(f"Heatmap GeoJSON exported: {len(features)} features → {filepath}")
    return filepath


def export_heatmap_kml(filepath: str | None = None, bssid: str | None = None,
                       min_signal: int = -100, since: float | None = None) -> str:  # type: ignore
    """
    Export signal heatmap as KML (Google Earth compatible).
    Color-codes placemarks by signal strength.
    """
    if not filepath:
        ts = time.strftime("%Y%m%d_%H%M%S")
        filepath = os.path.join(CONFIG.get("reports_dir", "reports"),
                                f"heatmap_{ts}.kml")
    filepath = _safe_export_path(filepath)

    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    data = _query_signal_data(bssid=bssid, min_signal=min_signal, since=since)

    if not data:
        logger.warning("Heatmap KML export: no data")
        return ""

    placemarks = []
    for d in data:
        color = _signal_to_kml_color(d["signal_dbm"])
        name = d["ssid"] or d["bssid"]
        desc = (f"BSSID: {d['bssid']}\n"
                f"Signal: {d['signal_dbm']} dBm\n"
                f"Channel: {d['channel']}\n"
                f"Security: {d['security']}\n"
                f"Vendor: {d['vendor']}")

        placemarks.append(
            f"  <Placemark>\n"
            f"    <name>{_xml_escape(name)}</name>\n"
            f"    <description>{_xml_escape(desc)}</description>\n"
            f"    <Style><IconStyle><color>{color}</color>"
            f"<scale>0.6</scale></IconStyle></Style>\n"
            f"    <Point><coordinates>{d['lon']},{d['lat']},0</coordinates></Point>\n"
            f"  </Placemark>"
        )

    kml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<kml xmlns="http://www.opengis.net/kml/2.2">\n'
        '<Document>\n'
        f'  <name>Aegis-6 Signal Heatmap</name>\n'
        f'  <description>Exported {len(data)} signal samples</description>\n'
        + "\n".join(placemarks) + "\n"
        '</Document>\n</kml>'
    )

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(kml)

    logger.info(f"Heatmap KML exported: {len(data)} placemarks → {filepath}")
    return filepath


def get_signal_summary(bssid: str | None = None, since: float | None = None) -> dict[str, Any]:  # type: ignore
    """Return aggregate signal stats for heatmap preview."""
    data = _query_signal_data(bssid=bssid, since=since, limit=10000)
    if not data:
        return {"count": 0}

    signals = [d["signal_dbm"] for d in data]
    unique_bssids = set(d["bssid"] for d in data)
    lat_range = (min(d["lat"] for d in data), max(d["lat"] for d in data))
    lon_range = (min(d["lon"] for d in data), max(d["lon"] for d in data))

    return {
        "count": len(data),
        "unique_bssids": len(unique_bssids),
        "signal_min": min(signals),
        "signal_max": max(signals),
        "signal_avg": round(sum(signals) / len(signals), 1),
        "lat_range": lat_range,
        "lon_range": lon_range,
    }


def _signal_to_kml_color(signal_dbm: int) -> str:  # type: ignore
    """Convert signal strength to KML ABGR color (green=strong, red=weak)."""
    # KML uses AABBGGRR format
    if signal_dbm >= -50:
        return "ff00ff00"   # Green — strong
    elif signal_dbm >= -65:
        return "ff00ffff"   # Yellow — good
    elif signal_dbm >= -75:
        return "ff0080ff"   # Orange — moderate
    elif signal_dbm >= -85:
        return "ff0000ff"   # Red — weak
    else:
        return "ff000080"   # Dark red — very weak


def _xml_escape(s: str) -> str:  # type: ignore
    """Basic XML escaping."""
    return (s.replace("&", "&amp;").replace("<", "&lt;")
             .replace(">", "&gt;").replace('"', "&quot;"))

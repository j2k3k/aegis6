"""
Engine routes: ML profile history and analytics dashboard endpoints.

Provides DuckDB-backed queries for frontend visualization of:
  - Device profile history and scoring trends
  - Risk score time series
  - Detection statistics and rule performance
"""

import logging
import time
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional, cast

from flask import jsonify, request
import duckdb

from state import state
from config import CONFIG
from web.validators import _clamp_int
from web.responses import json_error, json_ok
from web.route_constants import MAX_OFFSET

logger = logging.getLogger(__name__)

# Default pagination limits
ANALYTICS_LIST_DEFAULT = 100
ANALYTICS_LIST_MAX = 1000


def _get_db_connection() -> Optional[duckdb.DuckDBPyConnection]:
    """Get or create a DuckDB connection for analytics queries."""
    try:
        existing = getattr(state, 'db_connection', None)
        if existing is not None:
            # Verify connection is alive
            existing.execute("SELECT 1 LIMIT 1")
            return cast(duckdb.DuckDBPyConnection, existing)
    except Exception:
        pass

    # Fallback: open new connection
    try:
        return duckdb.connect(str(CONFIG.get("db_path", "aegis6.db")))
    except Exception as e:
        logger.error(f"Failed to connect to database: {e}")
        return None


def _safe_query_bool(param: str, default: bool = False) -> bool:
    """Safely parse a boolean query parameter."""
    val = request.args.get(param, "").lower()
    if val in ("true", "1", "yes"):
        return True
    if val in ("false", "0", "no"):
        return False
    return default


def api_analytics_profile_history():
    """GET /api/analytics/profile_history?bssid=XX:XX:XX:XX:XX:XX&hours=24

    Returns device profile history and risk score time series.

    Query params:
      - bssid: Device BSSID (required)
      - hours: Time window in hours (default: 24, max: 168)
      - limit: Max results (default: 100, max: 1000)
      - offset: Pagination offset (default: 0)
    """
    bssid = request.args.get("bssid", "").strip().upper()
    if not bssid:
        return json_error("Missing required parameter: bssid", 400)

    hours = _clamp_int(request.args.get("hours", 24), 1, 168, 24)
    limit = _clamp_int(request.args.get("limit", ANALYTICS_LIST_DEFAULT), 1, ANALYTICS_LIST_MAX, ANALYTICS_LIST_DEFAULT)
    offset = _clamp_int(request.args.get("offset", 0), 0, MAX_OFFSET, 0)

    con = _get_db_connection()
    if not con:
        return json_error("Database connection failed", 503)

    try:
        cutoff_time = datetime.utcnow() - timedelta(hours=hours)

        # Query device_profiles table for this BSSID
        # (populated by ML profiler engine)
        rows = con.execute(
            """
            SELECT
                timestamp,
                bssid,
                gmm_score,
                gmm_samples,
                if_score,
                sn_anomaly_rate,
                clock_skew_ppm,
                risk_score,
                profile_status
            FROM device_profiles
            WHERE bssid = ? AND timestamp >= ?
            ORDER BY timestamp DESC
            LIMIT ? OFFSET ?
            """,
            [bssid, cutoff_time, limit, offset]
        ).fetchall()

        # Get column names
        cols = [desc[0] for desc in con.description] if con.description else []

        profiles = []
        for row in rows:
            profiles.append({
                cols[i]: (row[i].isoformat() if isinstance(row[i], datetime) else row[i])
                for i in range(len(cols))
            })

        # Get total count
        total_result = con.execute(
            "SELECT COUNT(*) FROM device_profiles WHERE bssid = ? AND timestamp >= ?",
            [bssid, cutoff_time]
        ).fetchone()
        total = total_result[0] if total_result else 0

        return jsonify({
            "bssid": bssid,
            "hours": hours,
            "total": total,
            "offset": offset,
            "limit": limit,
            "profiles": profiles
        })

    except Exception as e:
        logger.error(f"Profile history query error: {e}")
        return json_error(f"Query failed: {str(e)}", 500)


def api_analytics_risk_trends():
    """GET /api/analytics/risk_trends?hours=24

    Returns aggregate risk score statistics and trends over time.

    Query params:
      - hours: Time window in hours (default: 24, max: 168)
      - bucket_minutes: Aggregate into N-minute buckets (default: 5, max: 60)
    """
    hours = _clamp_int(request.args.get("hours", 24), 1, 168, 24)
    bucket_minutes = _clamp_int(request.args.get("bucket_minutes", 5), 1, 60, 5)

    con = _get_db_connection()
    if not con:
        return json_error("Database connection failed", 503)

    try:
        cutoff_time = datetime.utcnow() - timedelta(hours=hours)

        # Aggregate device profiles into time buckets and compute percentiles
        # This gives us how the risk distribution evolves over time
        rows = con.execute(
            f"""
            SELECT
                date_bin('PT{bucket_minutes}M', timestamp) as bucket,
                COUNT(DISTINCT bssid) as num_devices,
                APPROX_QUANTILE(risk_score, 0.5) as median_risk,
                APPROX_QUANTILE(risk_score, 0.25) as p25_risk,
                APPROX_QUANTILE(risk_score, 0.75) as p75_risk,
                APPROX_QUANTILE(risk_score, 0.95) as p95_risk,
                MAX(risk_score) as max_risk,
                COUNT(*) as sample_count
            FROM device_profiles
            WHERE timestamp >= ?
            GROUP BY bucket
            ORDER BY bucket DESC
            LIMIT 500
            """,
            [cutoff_time]
        ).fetchall()

        # Get column names
        cols = [desc[0] for desc in con.description] if con.description else []

        trends = []
        for row in rows:
            trends.append({
                cols[i]: (row[i].isoformat() if isinstance(row[i], datetime) else row[i])
                for i in range(len(cols))
            })

        return jsonify({
            "hours": hours,
            "bucket_minutes": bucket_minutes,
            "trends": list(reversed(trends))  # Chronological order (oldest first)
        })

    except Exception as e:
        logger.error(f"Risk trends query error: {e}")
        return json_error(f"Query failed: {str(e)}", 500)


def api_analytics_detection_stats():
    """GET /api/analytics/detection_stats?hours=24

    Returns detection rule performance statistics.

    Query params:
      - hours: Time window in hours (default: 24, max: 168)
      - min_hits: Only show rules with >= N hits in window (default: 1)
    """
    hours = _clamp_int(request.args.get("hours", 24), 1, 168, 24)
    min_hits = _clamp_int(request.args.get("min_hits", 1), 1, 1000, 1)

    con = _get_db_connection()
    if not con:
        return json_error("Database connection failed", 503)

    try:
        cutoff_time = datetime.utcnow() - timedelta(hours=hours)

        # Aggregate alert statistics by rule
        rows = con.execute(
            """
            SELECT
                anomaly_type as rule_name,
                severity,
                COUNT(*) as hit_count,
                COUNT(DISTINCT bssid) as affected_devices,
                MIN(timestamp) as first_seen,
                MAX(timestamp) as last_seen
            FROM alerts
            WHERE timestamp >= ?
            GROUP BY anomaly_type, severity
            HAVING COUNT(*) >= ?
            ORDER BY hit_count DESC
            """,
            [cutoff_time, min_hits]
        ).fetchall()

        # Get column names
        cols = [desc[0] for desc in con.description] if con.description else []

        rules = []
        for row in rows:
            rules.append({
                cols[i]: (row[i].isoformat() if isinstance(row[i], datetime) else row[i])
                for i in range(len(cols))
            })

        # Summary statistics
        summary = con.execute(
            """
            SELECT
                COUNT(*) as total_alerts,
                COUNT(DISTINCT bssid) as affected_devices,
                COUNT(DISTINCT anomaly_type) as rule_types
            FROM alerts
            WHERE timestamp >= ?
            """,
            [cutoff_time]
        ).fetchone()

        return jsonify({
            "hours": hours,
            "min_hits": min_hits,
            "summary": {
                "total_alerts": summary[0] if summary else 0,
                "affected_devices": summary[1] if summary else 0,
                "rule_types": summary[2] if summary else 0,
            },
            "rules": rules
        })

    except Exception as e:
        logger.error(f"Detection stats query error: {e}")
        return json_error(f"Query failed: {str(e)}", 500)


def api_analytics_bayesian_stats():
    """GET /api/analytics/bayesian_stats

    Returns Bayesian scorer statistics (rule confidence calibration).
    Requires bayesian_scorer engine to be enabled.
    """
    if not hasattr(state, 'bayesian_scorer') or not state.bayesian_scorer:
        return json_error("Bayesian scorer not enabled", 503)

    try:
        stats = state.bayesian_scorer.get_stats()
        return jsonify(stats)
    except Exception as e:
        logger.error(f"Bayesian stats error: {e}")
        return json_error(f"Failed to retrieve stats: {str(e)}", 500)


def api_analytics_chain_stats():
    """GET /api/analytics/chain_stats?hours=24

    Returns detected relay chain statistics from DuckDB.

    Query params:
      - hours: Time window in hours (default: 24, max: 168)
    """
    hours = _clamp_int(request.args.get("hours", 24), 1, 168, 24)

    con = _get_db_connection()
    if not con:
        return json_error("Database connection failed", 503)

    try:
        cutoff_time = datetime.utcnow() - timedelta(hours=hours)

        rows = con.execute(
            """
            SELECT
                chain_type,
                COUNT(*) as detections,
                MIN(timestamp) as first_seen,
                MAX(timestamp) as last_seen,
                APPROX_QUANTILE(correlation_score, 0.5) as median_score
            FROM chain_detections
            WHERE timestamp >= ?
            GROUP BY chain_type
            ORDER BY detections DESC
            """,
            [cutoff_time]
        ).fetchall()

        # Get column names
        cols = [desc[0] for desc in con.description] if con.description else []

        chains = []
        for row in rows:
            chains.append({
                cols[i]: (row[i].isoformat() if isinstance(row[i], datetime) else row[i])
                for i in range(len(cols))
            })

        # Summary
        summary = con.execute(
            """
            SELECT
                COUNT(*) as total_detections,
                COUNT(DISTINCT chain_type) as chain_types
            FROM chain_detections
            WHERE timestamp >= ?
            """,
            [cutoff_time]
        ).fetchone()

        return jsonify({
            "hours": hours,
            "summary": {
                "total_detections": summary[0] if summary else 0,
                "chain_types": summary[1] if summary else 0,
            },
            "chains": chains
        })

    except Exception as e:
        logger.error(f"Chain stats query error: {e}")
        return json_error(f"Query failed: {str(e)}", 500)


def register_analytics_routes(app):
    """Register analytics routes to Flask app."""
    app.add_url_rule(
        "/api/analytics/profile_history",
        "api_analytics_profile_history",
        api_analytics_profile_history,
        methods=["GET"]
    )
    app.add_url_rule(
        "/api/analytics/risk_trends",
        "api_analytics_risk_trends",
        api_analytics_risk_trends,
        methods=["GET"]
    )
    app.add_url_rule(
        "/api/analytics/detection_stats",
        "api_analytics_detection_stats",
        api_analytics_detection_stats,
        methods=["GET"]
    )
    app.add_url_rule(
        "/api/analytics/bayesian_stats",
        "api_analytics_bayesian_stats",
        api_analytics_bayesian_stats,
        methods=["GET"]
    )
    app.add_url_rule(
        "/api/analytics/chain_stats",
        "api_analytics_chain_stats",
        api_analytics_chain_stats,
        methods=["GET"]
    )
    logger.info("Registered 5 analytics routes")

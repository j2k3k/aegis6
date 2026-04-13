"""
Aegis-6 Operations — Report generation and listing routes.
"""
import os
import logging
from flask import send_file

from config import CONFIG
from web.middleware import get_json_body
from web.responses import json_ok, json_error

logger = logging.getLogger(__name__)


def api_generate_report():
    from reports import generate_report
    try:
        data = get_json_body()
        path = generate_report(title=data.get("title"), notes=data.get("notes", ""))
        return json_ok({"path": os.path.basename(path)})
    except (ValueError, TypeError) as e:
        # JSON parsing or type conversion errors
        logger.warning(f"Invalid report request: {e}")
        return json_error("Invalid report parameters", 400)
    except Exception as e:
        return json_error("Report generation failed", 500, exc=e)


def api_list_reports():
    from reports import list_reports
    return json_ok(list_reports())


def api_latest_report():
    from reports import list_reports
    reports = list_reports()
    if not reports:
        return json_error("No reports available", 404)
    latest = reports[0]
    reports_dir = os.path.abspath(CONFIG["reports_dir"])
    safe_name = os.path.basename(latest["filename"])
    filepath = os.path.join(reports_dir, safe_name)
    real_path = os.path.realpath(filepath)
    real_dir = os.path.realpath(reports_dir)
    if not real_path.startswith(real_dir + os.sep) and real_path != real_dir:
        return json_error("Invalid filename", 400)
    if not os.path.isfile(real_path) or os.path.islink(filepath):
        return json_error("File not found", 404)
    return send_file(real_path, mimetype="text/html")


def api_get_report(filename):
    """Serve a specific report by filename."""
    reports_dir = os.path.abspath(CONFIG["reports_dir"])
    safe_name = os.path.basename(filename)
    if not safe_name.endswith(".html"):
        return json_error("Invalid filename", 400)
    filepath = os.path.join(reports_dir, safe_name)
    real_path = os.path.realpath(filepath)
    real_dir = os.path.realpath(reports_dir)
    if not real_path.startswith(real_dir + os.sep) and real_path != real_dir:
        return json_error("Invalid filename", 400)
    if not os.path.isfile(real_path) or os.path.islink(filepath):
        return json_error("File not found", 404)
    return send_file(real_path, mimetype="text/html")


def register_reports_routes(app):
    """Register report routes."""
    app.add_url_rule('/api/reports/generate', 'api_generate_report', api_generate_report, methods=['POST'])
    app.add_url_rule('/api/reports', 'api_list_reports', api_list_reports)
    app.add_url_rule('/api/reports/latest', 'api_latest_report', api_latest_report)
    app.add_url_rule('/api/reports/<filename>', 'api_get_report', api_get_report)

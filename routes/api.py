from flask import (
    Blueprint,
    Response,
    current_app,
    flash,
    jsonify,
    redirect,
    request,
    url_for,
)

from database.models import (
    ApplicationSettings,
    DetectionResults,
    ScanHistory,
    SecurityAlerts,
    StartupEntries,
    db,
    get_settings_dict,
    utc_now,
)
from detection.engine import HeuristicDetectionEngine
from detection.process_monitor import get_process_detail, get_running_processes
from detection.startup_monitor import get_startup_entries
from reports.report_generator import (
    generate_alerts_csv,
    generate_scan_csv,
    generate_scan_history_csv,
    generate_scan_pdf,
)
from routes.pages import build_dashboard_metrics
from services import (
    execute_and_persist_scan,
    trigger_user_approved_prevention_action,
)

api_bp = Blueprint("api", __name__)

VALID_REFRESH_INTERVALS = {"0", "15", "30", "60", "120"}
VALID_SENSITIVITIES = {"low", "balanced", "high"}
VALID_BOOLEANS = {"true", "false"}
VALID_SEVERITIES = {"Low", "Medium", "High", "Critical"}


@api_bp.route("/health")
def health():
    try:
        db.session.execute(db.text("SELECT 1"))
        db_status = "connected"
    except Exception:
        db_status = "error"
    return jsonify(
        {
            "status": "ok",
            "app": "KeyGuard",
            "database": db_status,
            "keyboard_capture": False,
        }
    )


@api_bp.route("/api/dashboard")
def api_dashboard():
    return jsonify(build_dashboard_metrics())


@api_bp.route("/scan", methods=["POST"])
def run_scan_form():
    try:
        outcome = execute_and_persist_scan()
        scan = outcome["scan"]
        flash(
            f"Scan #{scan.id} completed: inspected {scan.total_processes} processes, "
            f"identified {scan.suspicious_count} suspicious indicator(s) "
            f"({scan.high_risk_count} high-risk), and reviewed {scan.startup_count} startup entries."
        )
    except Exception as exc:
        current_app.logger.exception("Scan execution failed")
        flash(f"Scan encountered an error: {exc}", "error")
    return redirect(url_for("pages.index"))


@api_bp.route("/api/scan", methods=["POST"])
def api_run_scan():
    try:
        outcome = execute_and_persist_scan()
        return (
            jsonify(
                {
                    "ok": True,
                    "scan": outcome["scan"].to_dict(),
                    "findings_count": len(outcome["detections"]),
                    "alerts_created": outcome["alerts_created"],
                    "startup_warnings": outcome["startup_warnings"],
                }
            ),
            200,
        )
    except Exception as exc:
        current_app.logger.exception("API scan execution failed")
        return jsonify({"ok": False, "error": str(exc)}), 500


@api_bp.route("/api/processes")
def api_processes():
    query = (request.args.get("q") or "").strip().lower()
    suspicious_only = request.args.get("suspicious", "false").lower() == "true"

    settings = get_settings_dict(current_app.config.get("DEFAULT_SETTINGS"))
    sensitivity = settings.get("detection_sensitivity", "balanced")

    processes = get_running_processes(include_hashes=False)
    startup_data = get_startup_entries()
    engine = HeuristicDetectionEngine(sensitivity=sensitivity)
    startup_lookup = engine._build_startup_lookup(startup_data.get("entries", []))

    enriched = []
    for proc in processes:
        assessment = engine.evaluate_process(proc, startup_lookup=startup_lookup)
        is_suspicious = assessment["risk_score"] >= 30 or bool(assessment["matched_rules"])
        item = {
            **proc,
            "risk_score": assessment["risk_score"],
            "risk_level": assessment["risk_level"],
            "detection_reason": assessment["detection_reason"],
            "matched_rules_count": len(assessment["matched_rules"]),
            "is_suspicious": is_suspicious,
        }
        if query:
            haystack = " ".join(
                [
                    str(item.get("name") or ""),
                    str(item.get("pid") or ""),
                    str(item.get("exe") or ""),
                    str(item.get("username") or ""),
                ]
            ).lower()
            if query not in haystack:
                continue
        if suspicious_only and item["risk_score"] < 30 and item["matched_rules_count"] == 0:
            continue
        enriched.append(item)

    return jsonify(
        {
            "ok": True,
            "total": len(processes),
            "filtered": len(enriched),
            "processes": enriched,
        }
    )


@api_bp.route("/api/processes/<int:pid>")
def api_process_detail(pid: int):
    if pid < 0:
        return jsonify({"ok": False, "error": "Invalid process ID."}), 400

    detail = get_process_detail(pid)
    if not detail:
        return (
            jsonify(
                {
                    "ok": False,
                    "error": f"Process {pid} could not be found or exited.",
                }
            ),
            404,
        )

    settings = get_settings_dict(current_app.config.get("DEFAULT_SETTINGS"))
    engine = HeuristicDetectionEngine(
        sensitivity=settings.get("detection_sensitivity", "balanced")
    )
    startup_data = get_startup_entries()
    startup_lookup = engine._build_startup_lookup(startup_data.get("entries", []))
    assessment = engine.evaluate_process(detail, startup_lookup=startup_lookup)

    return jsonify({"ok": True, "process": {**detail, **assessment}})


@api_bp.route("/api/detections")
def api_detections():
    scan_id = request.args.get("scan_id", type=int)
    risk_level = (request.args.get("risk_level") or "").strip().capitalize()
    query = (request.args.get("q") or "").strip().lower()

    if not scan_id:
        latest = ScanHistory.query.order_by(ScanHistory.id.desc()).first()
        scan_id = latest.id if latest else None

    if not scan_id:
        return jsonify({"ok": True, "scan_id": None, "detections": []})

    stmt = DetectionResults.query.filter_by(scan_id=scan_id)
    if risk_level in {"Low", "Medium", "High"}:
        stmt = stmt.filter_by(risk_level=risk_level)

    results = [
        d.to_dict() for d in stmt.order_by(DetectionResults.risk_score.desc()).all()
    ]
    if query:
        results = [
            d
            for d in results
            if query in (d["process_name"] + " " + d["detection_reason"] + " " + d["executable_path"]).lower()
        ]

    return jsonify({"ok": True, "scan_id": scan_id, "detections": results})


@api_bp.route("/api/startup")
def api_startup():
    mode = request.args.get("mode", "live")
    if mode == "stored":
        latest = ScanHistory.query.order_by(ScanHistory.id.desc()).first()
        entries = (
            [
                s.to_dict()
                for s in StartupEntries.query.filter_by(scan_id=latest.id)
                .order_by(StartupEntries.risk_score.desc())
                .all()
            ]
            if latest
            else []
        )
        return jsonify({"ok": True, "mode": "stored", "entries": entries, "warnings": []})

    live = get_startup_entries()
    return jsonify(
        {
            "ok": True,
            "mode": "live",
            "supported": live["supported"],
            "entries": live["entries"],
            "warnings": live["warnings"],
        }
    )


@api_bp.route("/api/startup/<int:entry_id>/review", methods=["POST"])
def api_startup_review(entry_id: int):
    entry = db.session.get(StartupEntries, entry_id)
    if not entry:
        return jsonify({"ok": False, "error": "Startup entry not found."}), 404
    payload = request.get_json(silent=True) or {}
    reviewed = bool(payload.get("reviewed", not entry.reviewed))
    entry.reviewed = reviewed
    db.session.commit()
    return jsonify({"ok": True, "entry": entry.to_dict()})


@api_bp.route("/api/alerts")
def api_alerts():
    severity = (request.args.get("severity") or "").strip().capitalize()
    ack_filter = request.args.get("acknowledged")

    stmt = SecurityAlerts.query
    if severity in VALID_SEVERITIES:
        stmt = stmt.filter_by(severity=severity)
    if ack_filter in {"true", "false"}:
        stmt = stmt.filter_by(acknowledged=(ack_filter == "true"))

    alerts = [
        a.to_dict()
        for a in stmt.order_by(
            SecurityAlerts.acknowledged.asc(), SecurityAlerts.created_at.desc()
        ).all()
    ]
    return jsonify(
        {
            "ok": True,
            "total": len(alerts),
            "unacknowledged": sum(1 for a in alerts if not a["acknowledged"]),
            "alerts": alerts,
        }
    )


@api_bp.route("/api/alerts/<int:alert_id>/acknowledge", methods=["POST"])
def api_acknowledge_alert(alert_id: int):
    alert = db.session.get(SecurityAlerts, alert_id)
    if not alert:
        return jsonify({"ok": False, "error": "Alert not found."}), 404

    payload = request.get_json(silent=True) or {}
    note = str(payload.get("note") or "").strip()[:255]
    alert.acknowledged = True
    alert.acknowledged_at = utc_now()
    if note:
        alert.acknowledged_note = note
    db.session.commit()
    return jsonify({"ok": True, "alert": alert.to_dict()})


@api_bp.route("/api/alerts/acknowledge-all", methods=["POST"])
def api_acknowledge_all_alerts():
    open_alerts = SecurityAlerts.query.filter_by(acknowledged=False).all()
    now = utc_now()
    for alert in open_alerts:
        alert.acknowledged = True
        alert.acknowledged_at = now
    db.session.commit()
    return jsonify({"ok": True, "acknowledged_count": len(open_alerts)})


@api_bp.route("/api/prevention/action", methods=["POST"])
def api_prevention_action():
    payload = request.get_json(silent=True) or {}
    action_id = str(payload.get("action_id") or "").strip()
    if not action_id:
        return jsonify({"ok": False, "error": "Missing action_id."}), 400
    result = trigger_user_approved_prevention_action(action_id)
    status_code = 200 if result.get("ok") else 400
    return jsonify(result), status_code


@api_bp.route("/api/history")
def api_history():
    scans = [
        s.to_dict()
        for s in ScanHistory.query.order_by(ScanHistory.id.desc()).limit(100).all()
    ]
    return jsonify({"ok": True, "scans": scans})


@api_bp.route("/api/settings", methods=["GET", "POST"])
def api_settings():
    if request.method == "GET":
        rows = ApplicationSettings.query.order_by(ApplicationSettings.id.asc()).all()
        return jsonify({"ok": True, "settings": [r.to_dict() for r in rows]})

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"ok": False, "error": "Invalid JSON settings payload."}), 400

    validators = {
        "scan_refresh_interval": lambda v: str(v) in VALID_REFRESH_INTERVALS,
        "detection_sensitivity": lambda v: str(v).lower() in VALID_SENSITIVITIES,
        "dashboard_auto_refresh": lambda v: str(v).lower() in VALID_BOOLEANS,
        "show_low_risk_in_detections": lambda v: str(v).lower() in VALID_BOOLEANS,
        "alert_min_severity": lambda v: str(v).capitalize() in VALID_SEVERITIES,
        "enable_startup_alerts": lambda v: str(v).lower() in VALID_BOOLEANS,
        "max_history_rows": lambda v: str(v).isdigit() and 10 <= int(v) <= 1000,
    }

    errors = []
    updates = {}
    for key, raw_val in payload.items():
        if key not in validators:
            errors.append(f"Unknown setting key: {key}")
            continue
        val_str = str(raw_val).strip()
        if not validators[key](val_str):
            errors.append(f"Invalid value '{val_str}' for setting '{key}'.")
            continue
        if key == "detection_sensitivity":
            val_str = val_str.lower()
        elif key in {
            "dashboard_auto_refresh",
            "show_low_risk_in_detections",
            "enable_startup_alerts",
        }:
            val_str = val_str.lower()
        elif key == "alert_min_severity":
            val_str = val_str.capitalize()
        updates[key] = val_str

    if errors:
        return jsonify({"ok": False, "errors": errors}), 400

    for key, val_str in updates.items():
        row = ApplicationSettings.query.filter_by(key=key).first()
        if row:
            row.value = val_str
        else:
            db.session.add(ApplicationSettings(key=key, value=val_str))
    db.session.commit()
    return jsonify(
        {
            "ok": True,
            "message": "Settings updated successfully.",
            "settings": get_settings_dict(current_app.config.get("DEFAULT_SETTINGS")),
        }
    )


@api_bp.route("/report")
def report():
    """Preserved CSV report endpoint: exports scan history CSV by default or specific scan CSV."""
    scan_id = request.args.get("scan_id", type=int)
    if scan_id:
        return download_scan_csv(scan_id)

    scans = ScanHistory.query.order_by(ScanHistory.id.desc()).all()
    csv_text = generate_scan_history_csv(scans)
    return Response(
        csv_text,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=keyguard_scan_history.csv"},
    )


@api_bp.route("/reports/download/latest.csv")
def download_latest_scan_csv():
    latest = ScanHistory.query.order_by(ScanHistory.id.desc()).first()
    if not latest:
        return jsonify({"ok": False, "error": "No scan records available to export."}), 404
    return download_scan_csv(latest.id)


@api_bp.route("/reports/download/scan/<int:scan_id>.csv")
def download_scan_csv(scan_id: int):
    scan = db.session.get(ScanHistory, scan_id)
    if not scan:
        return jsonify({"ok": False, "error": f"Scan #{scan_id} not found."}), 404
    detections = (
        DetectionResults.query.filter_by(scan_id=scan.id)
        .order_by(DetectionResults.risk_score.desc())
        .all()
    )
    startup_entries = (
        StartupEntries.query.filter_by(scan_id=scan.id)
        .order_by(StartupEntries.risk_score.desc())
        .all()
    )
    csv_text = generate_scan_csv(scan, detections, startup_entries)
    return Response(
        csv_text,
        mimetype="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename=keyguard_scan_{scan.id}_report.csv"
        },
    )


@api_bp.route("/reports/download/alerts.csv")
def download_alerts_csv():
    alerts = SecurityAlerts.query.order_by(SecurityAlerts.created_at.desc()).all()
    csv_text = generate_alerts_csv(alerts)
    return Response(
        csv_text,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=keyguard_security_alerts.csv"},
    )


@api_bp.route("/reports/download/latest.pdf")
def download_latest_scan_pdf():
    latest = ScanHistory.query.order_by(ScanHistory.id.desc()).first()
    if not latest:
        return jsonify({"ok": False, "error": "No scan records available to export."}), 404
    return download_scan_pdf(latest.id)


@api_bp.route("/reports/download/scan/<int:scan_id>.pdf")
def download_scan_pdf(scan_id: int):
    scan = db.session.get(ScanHistory, scan_id)
    if not scan:
        return jsonify({"ok": False, "error": f"Scan #{scan_id} not found."}), 404
    detections = (
        DetectionResults.query.filter_by(scan_id=scan.id)
        .order_by(DetectionResults.risk_score.desc())
        .all()
    )
    startup_entries = (
        StartupEntries.query.filter_by(scan_id=scan.id)
        .order_by(StartupEntries.risk_score.desc())
        .all()
    )
    pdf_bytes = generate_scan_pdf(scan, detections, startup_entries)
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": f"attachment; filename=keyguard_scan_{scan.id}_report.pdf"
        },
    )

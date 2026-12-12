import platform

from flask import Blueprint, current_app, render_template, request

from database.models import (
    ApplicationSettings,
    DetectionResults,
    ScanHistory,
    SecurityAlerts,
    StartupEntries,
    db,
    get_settings_dict,
)
from detection.engine import EDUCATIONAL_INDICATOR_TERMS
from services import PREVENTION_PLAYBOOK

pages_bp = Blueprint("pages", __name__)


def _unacknowledged_alert_count() -> int:
    return SecurityAlerts.query.filter_by(acknowledged=False).count()


def _base_context(active_page: str) -> dict:
    settings = get_settings_dict(current_app.config.get("DEFAULT_SETTINGS"))
    return {
        "active_page": active_page,
        "unack_alerts_count": _unacknowledged_alert_count(),
        "settings": settings,
        "is_windows": platform.system().lower() == "windows",
        "platform_name": platform.platform(),
    }


def build_dashboard_metrics() -> dict:
    """Compute real database-backed dashboard statistics and chart series."""
    latest_scan = ScanHistory.query.order_by(ScanHistory.id.desc()).first()
    total_scans = ScanHistory.query.count()
    recent_scans = (
        ScanHistory.query.order_by(ScanHistory.id.desc()).limit(10).all()
    )
    recent_alerts = (
        SecurityAlerts.query.order_by(SecurityAlerts.created_at.desc()).limit(6).all()
    )

    if latest_scan:
        total_processes = latest_scan.total_processes
        suspicious_indicators = latest_scan.suspicious_count
        high_risk_findings = latest_scan.high_risk_count
        medium_risk_findings = latest_scan.medium_risk_count
        low_risk_findings = latest_scan.low_risk_count
        overall_status = latest_scan.status
    else:
        total_processes = 0
        suspicious_indicators = 0
        high_risk_findings = 0
        medium_risk_findings = 0
        low_risk_findings = 0
        overall_status = "Awaiting First Scan"

    safe_processes = max(
        0,
        total_processes - (high_risk_findings + medium_risk_findings + low_risk_findings),
    )

    scan_labels = []
    scan_suspicious_series = []
    scan_high_series = []
    for scan in reversed(recent_scans):
        label = (scan.scanned_at_label or "")[:19]
        if not label and scan.scanned_at:
            label = scan.scanned_at.strftime("%m-%d %H:%M")
        scan_labels.append(label)
        scan_suspicious_series.append(scan.suspicious_count)
        scan_high_series.append(scan.high_risk_count)

    return {
        "latest_scan": latest_scan.to_dict() if latest_scan else None,
        "total_scans": total_scans,
        "total_processes": total_processes,
        "suspicious_indicators": suspicious_indicators,
        "high_risk_findings": high_risk_findings,
        "medium_risk_findings": medium_risk_findings,
        "low_risk_findings": low_risk_findings,
        "safe_processes": safe_processes,
        "overall_status": overall_status,
        "recent_alerts": [a.to_dict() for a in recent_alerts],
        "unack_alerts_count": _unacknowledged_alert_count(),
        "recent_scans": [s.to_dict() for s in recent_scans],
        "chart_data": {
            "threat_distribution": {
                "safe": safe_processes,
                "low": low_risk_findings,
                "medium": medium_risk_findings,
                "high": high_risk_findings,
            },
            "scan_activity": {
                "labels": scan_labels,
                "suspicious": scan_suspicious_series,
                "high_risk": scan_high_series,
            },
        },
    }


@pages_bp.route("/")
def index():
    ctx = _base_context("dashboard")
    ctx["metrics"] = build_dashboard_metrics()
    return render_template("dashboard.html", **ctx)


@pages_bp.route("/processes")
def processes_page():
    ctx = _base_context("processes")
    return render_template("processes.html", **ctx)


@pages_bp.route("/detections")
def detections_page():
    ctx = _base_context("detections")
    scan_id = request.args.get("scan_id", type=int)
    latest_scan = ScanHistory.query.order_by(ScanHistory.id.desc()).first()
    selected_scan = (
        db.session.get(ScanHistory, scan_id) if scan_id else latest_scan
    )

    findings = []
    if selected_scan:
        query = DetectionResults.query.filter_by(scan_id=selected_scan.id)
        if ctx["settings"].get("show_low_risk_in_detections", "true") != "true":
            query = query.filter(DetectionResults.risk_level != "Low")
        findings = [
            d.to_dict()
            for d in query.order_by(DetectionResults.risk_score.desc()).all()
        ]

    scans = ScanHistory.query.order_by(ScanHistory.id.desc()).limit(20).all()
    ctx.update(
        {
            "selected_scan": selected_scan.to_dict() if selected_scan else None,
            "findings": findings,
            "scans": [s.to_dict() for s in scans],
            "indicator_terms": EDUCATIONAL_INDICATOR_TERMS,
        }
    )
    return render_template("detections.html", **ctx)


@pages_bp.route("/startup")
def startup_page():
    ctx = _base_context("startup")
    latest_scan = ScanHistory.query.order_by(ScanHistory.id.desc()).first()
    stored_entries = []
    if latest_scan:
        stored_entries = [
            s.to_dict()
            for s in StartupEntries.query.filter_by(scan_id=latest_scan.id)
            .order_by(StartupEntries.risk_score.desc(), StartupEntries.name.asc())
            .all()
        ]
    ctx["stored_startup_entries"] = stored_entries
    ctx["latest_scan"] = latest_scan.to_dict() if latest_scan else None
    return render_template("startup.html", **ctx)


@pages_bp.route("/alerts")
def alerts_page():
    ctx = _base_context("alerts")
    alerts = [
        a.to_dict()
        for a in SecurityAlerts.query.order_by(
            SecurityAlerts.acknowledged.asc(), SecurityAlerts.created_at.desc()
        ).all()
    ]
    severity_counts = {
        "Critical": SecurityAlerts.query.filter_by(severity="Critical", acknowledged=False).count(),
        "High": SecurityAlerts.query.filter_by(severity="High", acknowledged=False).count(),
        "Medium": SecurityAlerts.query.filter_by(severity="Medium", acknowledged=False).count(),
        "Low": SecurityAlerts.query.filter_by(severity="Low", acknowledged=False).count(),
    }
    ctx["alerts"] = alerts
    ctx["severity_counts"] = severity_counts
    return render_template("alerts.html", **ctx)


@pages_bp.route("/prevention")
def prevention_page():
    ctx = _base_context("prevention")
    latest_scan = ScanHistory.query.order_by(ScanHistory.id.desc()).first()
    ctx["playbook"] = PREVENTION_PLAYBOOK
    ctx["latest_scan"] = latest_scan.to_dict() if latest_scan else None
    return render_template("prevention.html", **ctx)


@pages_bp.route("/history")
def history_page():
    ctx = _base_context("history")
    try:
        max_rows = int(ctx["settings"].get("max_history_rows", "100"))
    except ValueError:
        max_rows = 100
    max_rows = max(10, min(1000, max_rows))
    scans = [
        s.to_dict()
        for s in ScanHistory.query.order_by(ScanHistory.id.desc()).limit(max_rows).all()
    ]
    ctx["scans"] = scans
    return render_template("history.html", **ctx)


@pages_bp.route("/reports")
def reports_page():
    ctx = _base_context("reports")
    scans = [
        s.to_dict()
        for s in ScanHistory.query.order_by(ScanHistory.id.desc()).limit(25).all()
    ]
    ctx["scans"] = scans
    ctx["alerts_count"] = SecurityAlerts.query.count()
    return render_template("reports.html", **ctx)


@pages_bp.route("/settings")
def settings_page():
    ctx = _base_context("settings")
    rows = ApplicationSettings.query.order_by(ApplicationSettings.id.asc()).all()
    ctx["setting_rows"] = [r.to_dict() for r in rows]
    return render_template("settings.html", **ctx)

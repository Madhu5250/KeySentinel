import json
import os
import platform
import subprocess
from datetime import datetime

from flask import current_app

from database.models import (
    DetectionResults,
    ScanHistory,
    SecurityAlerts,
    StartupEntries,
    db,
    get_settings_dict,
    utc_now,
)
from detection.engine import run_full_analysis

SEVERITY_RANK = {
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}

PREVENTION_PLAYBOOK = [
    {
        "id": "review_suspicious_processes",
        "title": "Review Suspicious Processes",
        "category": "Process Hygiene",
        "priority": "High",
        "description": (
            "Inspect flagged processes in Detection Results and Process Monitor. "
            "Verify executable paths, parent processes, command-line arguments, and SHA-256 hashes."
        ),
        "steps": [
            "Open KeyGuard Detection Results and expand each Medium or High risk finding.",
            "Compare the executable path against legitimate installation folders (Program Files / Windows).",
            "Use Process Monitor detail inspection to check parent process and file hash.",
        ],
        "action_label": "Open Task Manager Guidance",
        "action_type": "guidance",
    },
    {
        "id": "verify_publishers",
        "title": "Verify Executable Publishers & Digital Signatures",
        "category": "Application Verification",
        "priority": "High",
        "description": (
            "Confirm software authenticity using Windows File Properties > Digital Signatures "
            "before trusting unfamiliar executables."
        ),
        "steps": [
            "Right-click the flagged executable in File Explorer and choose Properties.",
            "Inspect the Digital Signatures tab and confirm a valid, trusted signer.",
            "Compute or copy the SHA-256 hash in KeyGuard to cross-check vendor checksums.",
        ],
        "action_label": "Check Flagged Findings",
        "action_type": "navigate",
        "target_url": "/detections",
    },
    {
        "id": "windows_defender_scan",
        "title": "Update & Run Windows Defender Antivirus Scan",
        "category": "Endpoint Protection",
        "priority": "Critical",
        "description": (
            "KeyGuard provides heuristic awareness only and never replaces antivirus software. "
            "Keep Microsoft Defender definitions current and run an offline or full scan."
        ),
        "steps": [
            "Open Windows Security > Virus & threat protection.",
            "Click Protection updates > Check for updates.",
            "Run a Full scan or Microsoft Defender Offline scan if High-Risk indicators persist.",
        ],
        "action_label": "Open Windows Security",
        "action_type": "open_defender_ui",
    },
    {
        "id": "review_startup_apps",
        "title": "Audit Windows Startup Applications",
        "category": "Persistence Control",
        "priority": "Medium",
        "description": (
            "Review Run keys and Startup folders regularly. KeyGuard inspects startup entries "
            "read-only and never modifies the registry automatically."
        ),
        "steps": [
            "Review flagged entries in KeyGuard's Startup Monitor.",
            "Open Windows Task Manager > Startup Apps (or Settings > Apps > Startup).",
            "Disable only items you recognize as unwanted or unverified.",
        ],
        "action_label": "Review Startup Monitor",
        "action_type": "navigate",
        "target_url": "/startup",
    },
    {
        "id": "check_permissions_and_updates",
        "title": "Check App Permissions & Keep Windows Updated",
        "category": "System Hardening",
        "priority": "Medium",
        "description": (
            "Minimize unnecessary administrative privileges, review Windows Privacy permissions, "
            "and install OS security patches promptly."
        ),
        "steps": [
            "Run daily tasks under a standard (non-Administrator) account where possible.",
            "Open Settings > Windows Update and install pending security updates.",
            "Uninstall unknown applications cleanly via Settings > Apps > Installed Apps.",
        ],
        "action_label": "Open Windows Update Info",
        "action_type": "guidance",
    },
]


def _severity_for_score(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def execute_and_persist_scan() -> dict:
    """Run a complete endpoint scan and persist results, startup snapshot, and alerts."""
    settings = get_settings_dict(current_app.config.get("DEFAULT_SETTINGS"))
    sensitivity = settings.get("detection_sensitivity", "balanced")
    min_severity = settings.get("alert_min_severity", "Medium")
    min_rank = SEVERITY_RANK.get(min_severity, 2)
    enable_startup_alerts = settings.get("enable_startup_alerts", "true").lower() == "true"

    result = run_full_analysis(sensitivity=sensitivity, compute_hashes=True)
    analysis = result["analysis"]
    startup_data = result["startup"]
    startup_entries = startup_data.get("entries", [])

    now_local_label = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    scan = ScanHistory(
        scanned_at=utc_now(),
        scanned_at_label=now_local_label,
        total_processes=analysis["total_processes"],
        suspicious_count=analysis["suspicious_count"],
        low_risk_count=analysis["low_risk_count"],
        medium_risk_count=analysis["medium_risk_count"],
        high_risk_count=analysis["high_risk_count"],
        startup_count=len(startup_entries),
        status=result["status"],
        sensitivity=result["sensitivity"],
        duration_ms=result["duration_ms"],
        notes="; ".join(startup_data.get("warnings", [])[:3]) or None,
    )
    db.session.add(scan)
    db.session.flush()

    persisted_detections = []
    alerts_created = 0

    for item in analysis["findings"]:
        detection = DetectionResults(
            scan_id=scan.id,
            pid=item.get("pid"),
            process_name=item.get("process_name", "unknown"),
            executable_path=item.get("executable_path"),
            username=item.get("username"),
            file_hash=item.get("file_hash"),
            risk_score=item.get("risk_score", 0),
            risk_level=item.get("risk_level", "Low"),
            matched_rules=json.dumps(item.get("matched_rules", [])),
            detection_reason=item.get("detection_reason", ""),
            recommended_action=item.get("recommended_action", ""),
            in_startup=bool(item.get("in_startup", False)),
            detected_at=item.get("detected_at") or utc_now(),
        )
        db.session.add(detection)
        db.session.flush()
        persisted_detections.append(detection)

        severity = _severity_for_score(detection.risk_score)
        if SEVERITY_RANK.get(severity, 1) >= min_rank:
            alert = SecurityAlerts(
                scan_id=scan.id,
                detection_id=detection.id,
                severity=severity,
                title=f"{severity} risk process indicator: {detection.process_name} (PID {detection.pid})",
                description=detection.detection_reason,
                source_type="process",
                source_name=detection.process_name,
                risk_score=detection.risk_score,
                acknowledged=False,
            )
            db.session.add(alert)
            alerts_created += 1

    persisted_startup = []
    for entry in startup_entries:
        startup_row = StartupEntries(
            scan_id=scan.id,
            name=entry.get("name", "Unnamed"),
            command=entry.get("command", ""),
            executable_path=entry.get("executable_path"),
            location=entry.get("location", "Unknown"),
            scope=entry.get("scope", "Unknown"),
            entry_type=entry.get("entry_type", "REG_SZ"),
            risk_score=entry.get("risk_score", 0),
            risk_level=entry.get("risk_level", "Low"),
            detection_reason=entry.get("detection_reason", ""),
            reviewed=False,
        )
        db.session.add(startup_row)
        persisted_startup.append(startup_row)

        if enable_startup_alerts and startup_row.risk_score >= 30:
            sev = _severity_for_score(startup_row.risk_score)
            if SEVERITY_RANK.get(sev, 1) >= min_rank:
                db.session.add(
                    SecurityAlerts(
                        scan_id=scan.id,
                        severity=sev,
                        title=f"Suspicious startup entry: {startup_row.name}",
                        description=f"{startup_row.detection_reason} Location: {startup_row.location}",
                        source_type="startup",
                        source_name=startup_row.name,
                        risk_score=startup_row.risk_score,
                        acknowledged=False,
                    )
                )
                alerts_created += 1

    db.session.commit()
    current_app.logger.info(
        "Scan #%d completed: processes=%d, findings=%d (high=%d, med=%d, low=%d), startup=%d, alerts=%d",
        scan.id,
        scan.total_processes,
        len(persisted_detections),
        scan.high_risk_count,
        scan.medium_risk_count,
        scan.low_risk_count,
        scan.startup_count,
        alerts_created,
    )

    return {
        "scan": scan,
        "detections": persisted_detections,
        "startup_entries": persisted_startup,
        "startup_warnings": startup_data.get("warnings", []),
        "alerts_created": alerts_created,
    }


def trigger_user_approved_prevention_action(action_id: str) -> dict:
    """
    Execute ONLY safe, user-initiated defensive actions.
    Never kills processes, deletes files, edits registry, or disables services.
    """
    if action_id == "open_defender_ui":
        if platform.system().lower() == "windows":
            try:
                os.startfile("windowsdefender://threat")
                return {
                    "ok": True,
                    "message": "Opened Windows Security (Virus & threat protection) via user request.",
                }
            except OSError as exc:
                return {
                    "ok": False,
                    "message": f"Could not launch Windows Security URI automatically ({exc}). Open Windows Security from the Start Menu.",
                }
        return {
            "ok": False,
            "message": "Windows Security UI shortcut is only available on Windows hosts.",
        }

    if action_id == "open_windows_update":
        if platform.system().lower() == "windows":
            try:
                os.startfile("ms-settings:windowsupdate")
                return {
                    "ok": True,
                    "message": "Opened Windows Update settings via user request.",
                }
            except OSError as exc:
                return {
                    "ok": False,
                    "message": f"Could not open Windows Update settings ({exc}).",
                }
        return {
            "ok": False,
            "message": "Windows Update shortcut is only available on Windows hosts.",
        }

    if action_id == "open_startup_settings":
        if platform.system().lower() == "windows":
            try:
                os.startfile("ms-settings:startupapps")
                return {
                    "ok": True,
                    "message": "Opened Windows Startup Apps settings via user request.",
                }
            except OSError as exc:
                return {
                    "ok": False,
                    "message": f"Could not open Startup Apps settings ({exc}).",
                }
        return {
            "ok": False,
            "message": "Windows Startup Apps settings are only available on Windows hosts.",
        }

    if action_id == "open_task_manager":
        if platform.system().lower() == "windows":
            try:
                subprocess.Popen(["taskmgr.exe"])
                return {
                    "ok": True,
                    "message": "Launched Windows Task Manager for manual user inspection.",
                }
            except OSError as exc:
                return {
                    "ok": False,
                    "message": f"Could not launch Task Manager ({exc}). Press Ctrl+Shift+Esc to open it manually.",
                }
        return {
            "ok": False,
            "message": "Task Manager is only available on Windows hosts.",
        }

    return {"ok": False, "message": "Unknown or unsupported prevention action."}

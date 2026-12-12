# KeyGuard — Advanced Keylogger Detection and Prevention System

KeyGuard is a defensive endpoint-security web application built with Python, Flask, Flask-SQLAlchemy, SQLite, `psutil`, and Chart.js. Designed for educational cybersecurity demonstrations and local endpoint auditing on Windows, KeyGuard monitors running processes and inspects Windows startup entries for heuristic indicators of keylogger-like behavior.

> **Strict Defensive Guarantee:** KeyGuard **never** captures, records, inspects, transmits, or stores keyboard input. It never injects hooks, deletes files, terminates processes, or modifies the Windows registry automatically.

---

## Problem Statement

Software keyloggers frequently hide in user-writable staging directories, launch hidden scripting interpreters, or establish persistence in Windows Run keys and Startup folders. Security analysts and students need an explainable, non-intrusive visibility tool that surfaces suspicious process metadata and startup persistence clues without acting as invasive spyware or destabilizing the host OS.

## Project Objectives

- Monitor live Windows processes using `psutil` with graceful permission-error handling.
- Inspect Windows Run/RunOnce registry keys and Startup folders using safe, read-only standard library methods (`winreg` and `pathlib`).
- Evaluate process metadata with a transparent, rule-based heuristic scoring engine (never flagging malware by process name alone).
- Classify findings into Low (`0–29`), Medium (`30–59`), and High (`60–100`) risk tiers with clear explanations and safe remediation advice.
- Persist scans, findings, startup snapshots, alerts, and user preferences in SQLite.
- Export downloadable CSV and PDF security reports derived directly from actual scan records.

---

## Features

1. **SOC Dashboard (`/`)**: Real-time KPI cards, Threat Distribution doughnut chart, Scan Activity trend chart, security posture status, and recent alert feed.
2. **Process Monitor (`/processes`)**: Live `psutil` enumeration displaying PID, process name, executable path, username, CPU %, memory MB, start time, sorting, search, suspicious-only filtering, and modal detail inspection with SHA-256 hashing.
3. **Keylogger Detection Engine (`/detections`)**: Rule-based scoring engine evaluating staging/temp execution, AppData paths, educational indicator terms, suspicious script launches, missing metadata, startup persistence correlation, and multi-indicator co-occurrence.
4. **Startup Monitor (`/startup`)**: Read-only inspection of `HKCU`/`HKLM` `Run`, `RunOnce`, `WOW6432Node\Run`, and User/All-Users Startup folders with permission warning reporting and review tracking.
5. **Security Alerts (`/alerts`)**: Persistent Critical, High, Medium, and Low alerts with severity filters and individual or bulk acknowledgement.
6. **Prevention Center (`/prevention`)**: User-controlled security playbook with confirmation-gated shortcuts to Windows Security (Defender), Task Manager, Startup Apps, and Windows Update.
7. **Scan History (`/history`)**: Audit log of completed scans with counts, duration, sensitivity mode, and per-scan exports.
8. **Security Reports (`/reports`)**: Downloadable CSV reports (per-scan full report, scan history summary, alerts export) and pure-Python PDF scan reports.
9. **Settings (`/settings`)**: Configurable scan refresh interval, detection sensitivity (`low`, `balanced`, `high`), dashboard auto-refresh, and alert thresholds.

---

## Technology Stack

- **Backend:** Python 3, Flask, Flask-SQLAlchemy
- **Database:** SQLite (`instance/keyguard.db`, with automatic one-time migration of legacy `keyguard.db` records)
- **Monitoring & Hashing:** `psutil`, `hashlib` (SHA-256), `winreg` (Windows read-only registry API)
- **Frontend:** HTML5, CSS3 (custom dark SOC theme), Vanilla JavaScript (`fetch`), Chart.js
- **Reporting:** Python `csv` module + standards-compliant pure-Python PDF 1.4 generator

---

## Architecture

```text
KeyGuard/
├── app.py                     # Flask application factory & error handlers
├── config.py                  # Configuration classes & logging setup
├── services.py                # Scan persistence & user-approved prevention shortcuts
├── requirements.txt           # Python dependencies
├── database/
│   └── models.py              # SQLAlchemy models & legacy DB migration
├── detection/
│   ├── engine.py              # Transparent heuristic scoring engine
│   ├── process_monitor.py     # psutil enumeration & safe SHA-256 hashing
│   └── startup_monitor.py     # Read-only Windows registry & startup folder inspection
├── reports/
│   └── report_generator.py    # CSV & PDF report generators
├── routes/
│   ├── pages.py               # HTML view routes
│   └── api.py                 # JSON API, scan, alert, settings & download endpoints
├── templates/                 # Reusable Jinja2 SOC templates
├── static/
│   ├── css/style.css          # Dark cybersecurity SOC theme
│   └── js/                    # common.js, dashboard.js, monitoring.js, alerts.js
├── instance/
│   ├── keyguard.db            # Auto-created SQLite database
│   └── logs/keyguard.log      # Application log file
└── tests/
    ├── test_detection.py      # Heuristic engine, startup, & safety unit tests
    └── test_routes.py         # Flask integration, DB, alert, & export tests
```

---

## Installation & Running Locally (Windows)

1. Open PowerShell or Command Prompt and navigate to the project directory:
   ```powershell
   cd C:\Users\MADHUMITHA\Desktop\KeyGuard
   ```
2. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
3. Run the application:
   ```powershell
   python app.py
   ```
   Or using Flask CLI:
   ```powershell
   flask --app app run --host 127.0.0.1 --port 5000
   ```
4. Open your browser to:
   ```text
   http://127.0.0.1:5000
   ```

---

## How Detection Works

KeyGuard uses transparent, additive heuristic scoring (`0–100`):

- **0–29 (`Low Risk`)**: Minor or single-indicator observation (e.g., an isolated name match or unverifiable metadata).
- **30–59 (`Medium Risk`)**: Multiple or moderate risk indicators warranting manual verification.
- **60–100 (`High Risk`)**: Strong combination of staging-path execution, suspicious script flags, and/or startup persistence correlation.

**Key Safeguards:**
- A process is **never** labeled high-risk or malicious solely because of its name.
- Protected OS processes (`System`, `Registry`, `svchost.exe`, etc.) whose low-level paths are access-restricted by Windows are recognized gracefully without false-positive penalties.
- Sensitivity (`low = 0.8x`, `balanced = 1.0x`, `high = 1.25x`) adjusts scoring globally while preserving the name-only cap.

---

## Database Schema

KeyGuard automatically creates `instance/keyguard.db` using SQLAlchemy with five core tables:

1. `scan_history` (`ScanHistory`) — Scan timestamps, process/startup totals, risk breakdowns, status, duration.
2. `detection_results` (`DetectionResults`) — Per-finding process metadata, SHA-256 hash, score, JSON rule breakdown, explanation, and advice.
3. `security_alerts` (`SecurityAlerts`) — Persistent alerts with severity, acknowledgement state, and timestamps.
4. `startup_entries` (`StartupEntries`) — Read-only startup snapshots, heuristic scores, and review status.
5. `application_settings` (`ApplicationSettings`) — Persisted UI, polling, sensitivity, and alert preferences.

---

## Testing

Run the automated unit and integration test suite using benign fixtures:

```powershell
cd C:\Users\MADHUMITHA\Desktop\KeyGuard
python -m unittest discover -s tests -v
```

---

## Limitations

- Heuristic metadata inspection cannot detect kernel-level rootkits or heavily obfuscated malware running from standard signed binaries; always use KeyGuard alongside updated antivirus software such as Microsoft Defender.
- Some system-level processes and `HKLM` startup keys may restrict read access when running without elevated privileges; KeyGuard reports these gracefully without crashing.
- Chart.js loads from jsDelivr CDN when internet access is available; core tables, scans, alerts, and reports work fully offline.

## Future Enhancements

- Optional Authenticode digital signature verification via PowerShell/WinVerifyTrust read-only checks.
- Scheduled background scan timer with desktop notifications.
- Exportable JSON/STIX indicator bundles for classroom lab exercises.

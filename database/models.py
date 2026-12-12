import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def utc_now() -> datetime:
    """Return current UTC timestamp as naive datetime for SQLite storage."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def format_timestamp(dt: datetime | None) -> str:
    """Format a UTC datetime into readable local-like ISO timestamp string."""
    if not dt:
        return "—"
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


class ScanHistory(db.Model):
    """Stores metadata and summary counts for each endpoint scan."""

    __tablename__ = "scan_history"

    id = db.Column(db.Integer, primary_key=True)
    scanned_at = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)
    scanned_at_label = db.Column(db.String(80), nullable=True)
    total_processes = db.Column(db.Integer, default=0, nullable=False)
    suspicious_count = db.Column(db.Integer, default=0, nullable=False)
    low_risk_count = db.Column(db.Integer, default=0, nullable=False)
    medium_risk_count = db.Column(db.Integer, default=0, nullable=False)
    high_risk_count = db.Column(db.Integer, default=0, nullable=False)
    startup_count = db.Column(db.Integer, default=0, nullable=False)
    status = db.Column(db.String(64), default="Completed", nullable=False)
    sensitivity = db.Column(db.String(32), default="balanced", nullable=False)
    duration_ms = db.Column(db.Integer, default=0, nullable=False)
    notes = db.Column(db.Text, nullable=True)

    detections = db.relationship(
        "DetectionResults",
        backref="scan",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )
    alerts = db.relationship(
        "SecurityAlerts",
        backref="scan",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )
    startup_entries = db.relationship(
        "StartupEntries",
        backref="scan",
        lazy="dynamic",
        cascade="all, delete-orphan",
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "scanned_at": self.scanned_at.isoformat() if self.scanned_at else None,
            "scanned_at_display": self.scanned_at_label or format_timestamp(self.scanned_at),
            "total_processes": self.total_processes,
            "suspicious_count": self.suspicious_count,
            "low_risk_count": self.low_risk_count,
            "medium_risk_count": self.medium_risk_count,
            "high_risk_count": self.high_risk_count,
            "startup_count": self.startup_count,
            "status": self.status,
            "sensitivity": self.sensitivity,
            "duration_ms": self.duration_ms,
            "notes": self.notes or "",
        }


class DetectionResults(db.Model):
    """Stores individual heuristic process detection findings from a scan."""

    __tablename__ = "detection_results"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(
        db.Integer, db.ForeignKey("scan_history.id"), nullable=False, index=True
    )
    pid = db.Column(db.Integer, nullable=True)
    process_name = db.Column(db.String(255), nullable=False)
    executable_path = db.Column(db.Text, nullable=True)
    username = db.Column(db.String(255), nullable=True)
    file_hash = db.Column(db.String(64), nullable=True)
    risk_score = db.Column(db.Integer, default=0, nullable=False)
    risk_level = db.Column(db.String(20), default="Low", nullable=False, index=True)
    matched_rules = db.Column(db.Text, default="[]", nullable=False)
    detection_reason = db.Column(db.Text, nullable=False)
    recommended_action = db.Column(db.Text, nullable=False)
    in_startup = db.Column(db.Boolean, default=False, nullable=False)
    detected_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    alerts = db.relationship("SecurityAlerts", backref="detection", lazy="dynamic")

    def rules_list(self) -> list:
        try:
            data = json.loads(self.matched_rules or "[]")
            return data if isinstance(data, list) else []
        except (ValueError, TypeError):
            return []

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "pid": self.pid,
            "process_name": self.process_name,
            "executable_path": self.executable_path or "Unavailable",
            "username": self.username or "Unavailable",
            "file_hash": self.file_hash or "Unavailable",
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "matched_rules": self.rules_list(),
            "detection_reason": self.detection_reason,
            "recommended_action": self.recommended_action,
            "in_startup": self.in_startup,
            "detected_at": self.detected_at.isoformat() if self.detected_at else None,
            "detected_at_display": format_timestamp(self.detected_at),
        }


class SecurityAlerts(db.Model):
    """Stores persistent security alerts generated from scans and reviews."""

    __tablename__ = "security_alerts"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(
        db.Integer, db.ForeignKey("scan_history.id"), nullable=True, index=True
    )
    detection_id = db.Column(
        db.Integer, db.ForeignKey("detection_results.id"), nullable=True
    )
    severity = db.Column(db.String(20), nullable=False, index=True)
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=False)
    source_type = db.Column(db.String(40), default="process", nullable=False)
    source_name = db.Column(db.String(255), nullable=True)
    risk_score = db.Column(db.Integer, default=0, nullable=False)
    acknowledged = db.Column(db.Boolean, default=False, nullable=False, index=True)
    acknowledged_at = db.Column(db.DateTime, nullable=True)
    acknowledged_note = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "detection_id": self.detection_id,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "source_type": self.source_type,
            "source_name": self.source_name or "",
            "risk_score": self.risk_score,
            "acknowledged": self.acknowledged,
            "acknowledged_at": (
                self.acknowledged_at.isoformat() if self.acknowledged_at else None
            ),
            "acknowledged_at_display": format_timestamp(self.acknowledged_at),
            "acknowledged_note": self.acknowledged_note or "",
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "created_at_display": format_timestamp(self.created_at),
        }


class StartupEntries(db.Model):
    """Stores inspected read-only Windows startup entries per scan."""

    __tablename__ = "startup_entries"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(
        db.Integer, db.ForeignKey("scan_history.id"), nullable=True, index=True
    )
    name = db.Column(db.String(255), nullable=False)
    command = db.Column(db.Text, nullable=False)
    executable_path = db.Column(db.Text, nullable=True)
    location = db.Column(db.String(255), nullable=False)
    scope = db.Column(db.String(80), nullable=False)
    entry_type = db.Column(db.String(40), default="REG_SZ", nullable=False)
    risk_score = db.Column(db.Integer, default=0, nullable=False)
    risk_level = db.Column(db.String(20), default="Low", nullable=False)
    detection_reason = db.Column(db.Text, nullable=False)
    reviewed = db.Column(db.Boolean, default=False, nullable=False)
    captured_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "name": self.name,
            "command": self.command,
            "executable_path": self.executable_path or "Unavailable",
            "location": self.location,
            "scope": self.scope,
            "entry_type": self.entry_type,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "detection_reason": self.detection_reason,
            "reviewed": self.reviewed,
            "captured_at": self.captured_at.isoformat() if self.captured_at else None,
            "captured_at_display": format_timestamp(self.captured_at),
        }


class ApplicationSettings(db.Model):
    """Key-value store for user-configurable monitoring and UI settings."""

    __tablename__ = "application_settings"

    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(100), unique=True, nullable=False, index=True)
    value = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=True)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now, nullable=False)

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "value": self.value,
            "description": self.description or "",
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }


def seed_default_settings(default_settings: dict) -> None:
    """Insert missing default application settings without overwriting user preferences."""
    existing_keys = {row.key for row in ApplicationSettings.query.all()}
    added = False
    for key, (default_value, description) in default_settings.items():
        if key not in existing_keys:
            db.session.add(
                ApplicationSettings(
                    key=key,
                    value=str(default_value),
                    description=description,
                )
            )
            added = True
    if added:
        db.session.commit()


def migrate_legacy_sqlite(legacy_db_path: Path) -> int:
    """Migrate scan rows from legacy keyguard.db if ScanHistory is currently empty."""
    if not legacy_db_path or not legacy_db_path.exists():
        return 0
    if ScanHistory.query.count() > 0:
        return 0

    migrated = 0
    try:
        conn = sqlite3.connect(str(legacy_db_path))
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        has_scans = cur.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='scans'"
        ).fetchone()
        if not has_scans:
            conn.close()
            return 0

        rows = cur.execute(
            "SELECT id, scanned_at, process_count, indicator_count, startup_count, status FROM scans ORDER BY id ASC"
        ).fetchall()
        conn.close()

        for row in rows:
            raw_time = row["scanned_at"] or ""
            parsed_dt = utc_now()
            for fmt in ("%Y-%m-%d %H:%M:%S %Z", "%Y-%m-%d %H:%M:%S"):
                try:
                    parsed_dt = datetime.strptime(raw_time, fmt)
                    break
                except ValueError:
                    continue

            indicator_count = int(row["indicator_count"] or 0)
            scan_record = ScanHistory(
                scanned_at=parsed_dt,
                scanned_at_label=raw_time or format_timestamp(parsed_dt),
                total_processes=int(row["process_count"] or 0),
                suspicious_count=indicator_count,
                low_risk_count=indicator_count,
                medium_risk_count=0,
                high_risk_count=0,
                startup_count=int(row["startup_count"] or 0),
                status=row["status"] or "Migrated legacy scan",
                sensitivity="balanced",
                duration_ms=0,
                notes="Imported automatically from legacy KeyGuard scans table.",
            )
            db.session.add(scan_record)
            migrated += 1

        if migrated:
            db.session.commit()
    except sqlite3.Error:
        db.session.rollback()
        return 0

    return migrated


def get_settings_dict(default_settings: dict | None = None) -> dict[str, str]:
    """Return current settings as a flat dictionary with default fallbacks."""
    settings = {}
    if default_settings:
        for k, (val, _) in default_settings.items():
            settings[k] = str(val)
    for row in ApplicationSettings.query.all():
        settings[row.key] = row.value
    return settings


def get_setting(key: str, default: str = "") -> str:
    """Fetch a single setting value by key."""
    row = ApplicationSettings.query.filter_by(key=key).first()
    return row.value if row else default


def init_database(app) -> None:
    """Create database tables, seed settings, and migrate legacy scan records."""
    instance_dir = Path(app.root_path) / "instance"
    instance_dir.mkdir(parents=True, exist_ok=True)
    with app.app_context():
        db.create_all()
        seed_default_settings(app.config.get("DEFAULT_SETTINGS", {}))
        if not app.config.get("TESTING", False):
            legacy_path = app.config.get("LEGACY_DB_PATH")
            if legacy_path:
                migrated = migrate_legacy_sqlite(Path(legacy_path))
                if migrated:
                    app.logger.info(
                        "Migrated %d legacy scan record(s) from %s",
                        migrated,
                        legacy_path,
                    )

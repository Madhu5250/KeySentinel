import logging
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
LOG_DIR = INSTANCE_DIR / "logs"


class Config:
    """Base configuration for KeyGuard."""

    SECRET_KEY = os.environ.get("KEYGUARD_SECRET_KEY", "keyguard-local-defensive-soc-key")
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "KEYGUARD_DATABASE_URI",
        f"sqlite:///{(INSTANCE_DIR / 'keyguard.db').as_posix()}",
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    LEGACY_DB_PATH = BASE_DIR / "keyguard.db"
    MAX_HASH_FILE_SIZE_BYTES = 50 * 1024 * 1024  # 50 MB safety cap for SHA-256 hashing
    DEFAULT_SETTINGS = {
        "scan_refresh_interval": (
            "30",
            "Dashboard auto-refresh polling interval in seconds (0 disables automatic refresh).",
        ),
        "detection_sensitivity": (
            "balanced",
            "Heuristic scoring sensitivity: low (0.8x), balanced (1.0x), or high (1.25x).",
        ),
        "dashboard_auto_refresh": (
            "true",
            "Automatically refresh dashboard metrics and alert badges in the background.",
        ),
        "show_low_risk_in_detections": (
            "true",
            "Include Low Risk heuristic observations in the Detection Results view.",
        ),
        "alert_min_severity": (
            "Medium",
            "Minimum severity level (Low, Medium, High, Critical) that generates stored alerts.",
        ),
        "enable_startup_alerts": (
            "true",
            "Create security alerts when suspicious Windows startup entries are detected.",
        ),
        "max_history_rows": (
            "100",
            "Maximum number of scan history records retained in the history table view.",
        ),
    }


class TestConfig(Config):
    """Testing configuration using isolated in-memory or temporary SQLite database."""

    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"


def configure_logging(app):
    """Configure rotating file and console logging for KeyGuard."""
    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    log_file = LOG_DIR / "keyguard.log"
    formatter = logging.Formatter(
        "[%(asctime)s] %(levelname)s in %(module)s: %(message)s"
    )

    # Avoid duplicate handlers when creating multiple app instances in tests.
    if not any(
        isinstance(h, logging.FileHandler) and getattr(h, "baseFilename", "") == str(log_file)
        for h in app.logger.handlers
    ):
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setLevel(logging.INFO)
        file_handler.setFormatter(formatter)
        app.logger.addHandler(file_handler)

    app.logger.setLevel(logging.INFO)

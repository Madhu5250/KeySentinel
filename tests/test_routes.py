import json
import unittest
from unittest.mock import patch

from app import create_app
from config import TestConfig
from database.models import (
    ApplicationSettings,
    DetectionResults,
    ScanHistory,
    SecurityAlerts,
    db,
)


class TestKeyGuardRoutes(unittest.TestCase):
    """Integration tests for KeyGuard Flask routes, database persistence, alerts, and reports."""

    def setUp(self):
        self.app = create_app(TestConfig)
        self.client = self.app.test_client()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.drop_all()

    def test_health_endpoint(self):
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["database"], "connected")
        self.assertFalse(data["keyboard_capture"])

    def test_all_navigation_pages_render_cleanly(self):
        routes = [
            "/",
            "/processes",
            "/detections",
            "/startup",
            "/alerts",
            "/prevention",
            "/history",
            "/reports",
            "/settings",
        ]
        for route in routes:
            resp = self.client.get(route)
            self.assertEqual(resp.status_code, 200, f"Route {route} failed with {resp.status_code}")

    def test_live_processes_api_returns_real_processes(self):
        resp = self.client.get("/api/processes")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        self.assertGreater(data["total"], 0)
        self.assertIsInstance(data["processes"], list)

    def test_scan_persistence_alerts_history_and_reports_with_benign_fixture(self):
        fake_analysis = {
            "processes": [
                {
                    "pid": 9001,
                    "name": "benign_test_keylog_fixture.exe",
                    "exe": r"C:\Users\Demo\AppData\Local\Temp\benign_test_keylog_fixture.exe",
                    "exe_exists": False,
                    "username": "DESKTOP\\Demo",
                }
            ],
            "startup": {
                "entries": [
                    {
                        "name": "TestStartupFixture",
                        "command": r"C:\Users\Demo\AppData\Local\Temp\benign_test_keylog_fixture.exe",
                        "executable_path": r"C:\Users\Demo\AppData\Local\Temp\benign_test_keylog_fixture.exe",
                        "location": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                        "scope": "Current User",
                        "entry_type": "REG_SZ",
                        "risk_score": 35,
                        "risk_level": "Medium",
                        "detection_reason": "Temp directory reference in fixture.",
                    }
                ],
                "warnings": [],
                "supported": True,
            },
            "analysis": {
                "findings": [
                    {
                        "pid": 9001,
                        "process_name": "benign_test_keylog_fixture.exe",
                        "executable_path": r"C:\Users\Demo\AppData\Local\Temp\benign_test_keylog_fixture.exe",
                        "username": "DESKTOP\\Demo",
                        "file_hash": "a" * 64,
                        "risk_score": 85,
                        "risk_level": "High",
                        "matched_rules": [
                            {
                                "rule_id": "TEMP_STAGING_EXEC",
                                "label": "Temporary execution",
                                "points": 30,
                                "explanation": "Runs from Temp.",
                            }
                        ],
                        "detection_reason": "Fixture triggered temp execution and startup correlation.",
                        "recommended_action": "Review executable origin.",
                        "in_startup": True,
                    }
                ],
                "total_processes": 120,
                "low_risk_count": 0,
                "medium_risk_count": 0,
                "high_risk_count": 1,
                "suspicious_count": 1,
            },
            "status": "Elevated Risk",
            "sensitivity": "balanced",
            "duration_ms": 42,
        }

        with patch("services.run_full_analysis", return_value=fake_analysis):
            scan_resp = self.client.post("/api/scan")
            self.assertEqual(scan_resp.status_code, 200)
            scan_json = scan_resp.get_json()
            self.assertTrue(scan_json["ok"])
            scan_id = scan_json["scan"]["id"]
            self.assertEqual(scan_json["scan"]["high_risk_count"], 1)
            self.assertGreaterEqual(scan_json["alerts_created"], 1)

        with self.app.app_context():
            self.assertEqual(ScanHistory.query.count(), 1)
            self.assertEqual(DetectionResults.query.count(), 1)
            self.assertGreaterEqual(SecurityAlerts.query.count(), 1)
            first_alert = SecurityAlerts.query.first()
            alert_id = first_alert.id

        # Acknowledge single alert
        ack_resp = self.client.post(
            f"/api/alerts/{alert_id}/acknowledge",
            data=json.dumps({"note": "Verified test fixture"}),
            content_type="application/json",
        )
        self.assertEqual(ack_resp.status_code, 200)
        self.assertTrue(ack_resp.get_json()["alert"]["acknowledged"])

        # History endpoint
        hist_resp = self.client.get("/api/history")
        self.assertEqual(hist_resp.status_code, 200)
        self.assertEqual(len(hist_resp.get_json()["scans"]), 1)

        # CSV & PDF report downloads
        for url in [
            "/report",
            "/reports/download/latest.csv",
            f"/reports/download/scan/{scan_id}.csv",
            "/reports/download/alerts.csv",
        ]:
            csv_resp = self.client.get(url)
            self.assertEqual(csv_resp.status_code, 200)
            self.assertIn("text/csv", csv_resp.content_type)
            self.assertGreater(len(csv_resp.data), 20)

        pdf_resp = self.client.get(f"/reports/download/scan/{scan_id}.pdf")
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertEqual(pdf_resp.content_type, "application/pdf")
        self.assertTrue(pdf_resp.data.startswith(b"%PDF-1.4"))

    def test_settings_validation_and_persistence(self):
        bad_resp = self.client.post(
            "/api/settings",
            data=json.dumps({"detection_sensitivity": "invalid_mode"}),
            content_type="application/json",
        )
        self.assertEqual(bad_resp.status_code, 400)

        good_resp = self.client.post(
            "/api/settings",
            data=json.dumps(
                {
                    "detection_sensitivity": "high",
                    "scan_refresh_interval": "60",
                    "alert_min_severity": "High",
                }
            ),
            content_type="application/json",
        )
        self.assertEqual(good_resp.status_code, 200)
        with self.app.app_context():
            row = ApplicationSettings.query.filter_by(key="detection_sensitivity").first()
            self.assertEqual(row.value, "high")

    def test_404_handling_for_api_and_pages(self):
        api_resp = self.client.get("/api/nonexistent")
        self.assertEqual(api_resp.status_code, 404)
        self.assertFalse(api_resp.get_json()["ok"])

        page_resp = self.client.get("/nonexistent-page")
        self.assertEqual(page_resp.status_code, 404)


if __name__ == "__main__":
    unittest.main()

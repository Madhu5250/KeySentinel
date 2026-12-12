import unittest
from pathlib import Path
from unittest.mock import patch

from detection.engine import HeuristicDetectionEngine, classify_risk
from detection.process_monitor import compute_file_sha256, get_running_processes
from detection.startup_monitor import evaluate_startup_entry, get_startup_entries


class TestHeuristicDetectionEngine(unittest.TestCase):
    """Validate defensive rule-based heuristic detection with benign test fixtures."""

    def test_risk_classification_boundaries(self):
        self.assertEqual(classify_risk(0), "Low")
        self.assertEqual(classify_risk(29), "Low")
        self.assertEqual(classify_risk(30), "Medium")
        self.assertEqual(classify_risk(59), "Medium")
        self.assertEqual(classify_risk(60), "High")
        self.assertEqual(classify_risk(100), "High")

    def test_benign_standard_process_scores_zero(self):
        engine = HeuristicDetectionEngine(sensitivity="balanced")
        proc = {
            "pid": 1420,
            "name": "notepad.exe",
            "exe": r"C:\Windows\System32\notepad.exe",
            "exe_exists": True,
            "cmdline": r"C:\Windows\System32\notepad.exe",
            "username": "DESKTOP\\User",
            "access_restricted": False,
        }
        res = engine.evaluate_process(proc)
        self.assertEqual(res["risk_score"], 0)
        self.assertEqual(res["risk_level"], "Low")
        self.assertEqual(res["matched_rules"], [])

    def test_name_indicator_alone_never_escalates_beyond_low_risk(self):
        engine = HeuristicDetectionEngine(sensitivity="high")
        proc = {
            "pid": 8888,
            "name": "educational_keylog_notes_viewer.exe",
            "exe": r"C:\Program Files\DemoApp\viewer.exe",
            "exe_exists": True,
            "cmdline": r"C:\Program Files\DemoApp\viewer.exe",
            "username": "DESKTOP\\User",
            "access_restricted": False,
        }
        res = engine.evaluate_process(proc)
        self.assertLessEqual(res["risk_score"], 29)
        self.assertEqual(res["risk_level"], "Low")
        self.assertIn("EDUCATIONAL_NAME_INDICATOR", [r["rule_id"] for r in res["matched_rules"]])
        self.assertIn("never proof of malware", res["detection_reason"].lower())

    def test_multiple_suspicious_indicators_and_startup_correlation_produce_high_risk(self):
        engine = HeuristicDetectionEngine(sensitivity="balanced")
        startup_entries = [
            {
                "name": "DemoInputHelper",
                "command": r"C:\Users\Alice\AppData\Local\Temp\keylog_sim.exe",
                "executable_path": r"C:\Users\Alice\AppData\Local\Temp\keylog_sim.exe",
                "location": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "risk_score": 60,
                "risk_level": "High",
            }
        ]
        lookup = engine._build_startup_lookup(startup_entries)
        proc = {
            "pid": 4242,
            "name": "keylog_sim.exe",
            "exe": r"C:\Users\Alice\AppData\Local\Temp\keylog_sim.exe",
            "exe_exists": True,
            "cmdline": r"C:\Users\Alice\AppData\Local\Temp\keylog_sim.exe --quiet",
            "username": "DESKTOP\\Alice",
            "access_restricted": False,
        }
        res = engine.evaluate_process(proc, startup_lookup=lookup)
        self.assertGreaterEqual(res["risk_score"], 60)
        self.assertEqual(res["risk_level"], "High")
        self.assertTrue(res["in_startup"])
        rule_ids = {r["rule_id"] for r in res["matched_rules"]}
        self.assertIn("TEMP_STAGING_EXEC", rule_ids)
        self.assertIn("EDUCATIONAL_NAME_INDICATOR", rule_ids)
        self.assertIn("STARTUP_PERSISTENCE_CORRELATION", rule_ids)
        self.assertIn("MULTI_INDICATOR_CORRELATION", rule_ids)

    def test_suspicious_script_interpreter_flags_correctly(self):
        engine = HeuristicDetectionEngine(sensitivity="balanced")
        proc = {
            "pid": 5150,
            "name": "powershell.exe",
            "exe": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "exe_exists": True,
            "cmdline": r"powershell.exe -w hidden -File C:\Users\Alice\Downloads\helper.ps1",
            "username": "DESKTOP\\Alice",
            "access_restricted": False,
        }
        res = engine.evaluate_process(proc)
        self.assertGreaterEqual(res["risk_score"], 25)
        self.assertIn("SUSPICIOUS_SCRIPT_LAUNCH", [r["rule_id"] for r in res["matched_rules"]])

    def test_missing_executable_metadata_handled_gracefully(self):
        engine = HeuristicDetectionEngine(sensitivity="balanced")
        proc = {
            "pid": 7777,
            "name": "mystery_tool.exe",
            "exe": None,
            "exe_exists": False,
            "cmdline": "",
            "username": None,
            "access_restricted": False,
        }
        res = engine.evaluate_process(proc)
        self.assertEqual(res["risk_level"], "Low")
        self.assertIn("UNVERIFIABLE_METADATA", [r["rule_id"] for r in res["matched_rules"]])

    def test_protected_os_process_not_falsely_flagged(self):
        engine = HeuristicDetectionEngine(sensitivity="high")
        proc = {
            "pid": 4,
            "name": "System",
            "exe": None,
            "exe_exists": False,
            "cmdline": "",
            "username": None,
            "access_restricted": True,
        }
        res = engine.evaluate_process(proc)
        self.assertEqual(res["risk_score"], 0)
        self.assertEqual(res["matched_rules"], [])

    def test_live_psutil_process_enumeration_works(self):
        procs = get_running_processes(include_hashes=False)
        self.assertIsInstance(procs, list)
        self.assertGreater(len(procs), 0)
        self.assertIn("pid", procs[0])
        self.assertIn("name", procs[0])

    def test_sha256_hash_handles_missing_file_safely(self):
        self.assertIsNone(compute_file_sha256(None))
        self.assertIsNone(compute_file_sha256(r"C:\nonexistent_folder\missing_file_12345.exe"))

    def test_startup_permission_error_handled_gracefully(self):
        with patch("detection.startup_monitor.winreg") as mock_winreg:
            mock_winreg.HKEY_CURRENT_USER = 1
            mock_winreg.HKEY_LOCAL_MACHINE = 2
            mock_winreg.KEY_READ = 1
            mock_winreg.OpenKey.side_effect = PermissionError("Access denied")
            result = get_startup_entries()
            self.assertIn("entries", result)
            self.assertIn("warnings", result)
            self.assertGreater(len(result["warnings"]), 0)

    def test_startup_entry_heuristic_scoring(self):
        assessment = evaluate_startup_entry(
            "TempHelper",
            r'powershell.exe -w hidden -File "C:\Users\Demo\AppData\Local\Temp\script.ps1"',
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        )
        self.assertGreaterEqual(assessment["risk_score"], 60)
        self.assertEqual(assessment["risk_level"], "High")

    def test_no_keylogging_hooks_exist_in_codebase(self):
        project_root = Path(__file__).resolve().parent.parent
        forbidden_tokens = (
            "SetWindowsHookEx",
            "GetAsyncKeyState",
            "pynput.keyboard",
            "keyboard.on_press",
            "keyboard.hook",
        )
        for py_file in project_root.rglob("*.py"):
            if py_file.name in {"app_backup.py", "app_old.py", "test_detection.py"}:
                continue
            content = py_file.read_text(encoding="utf-8", errors="ignore")
            for token in forbidden_tokens:
                self.assertNotIn(
                    token,
                    content,
                    f"Forbidden keyboard hook token '{token}' found in {py_file}",
                )


if __name__ == "__main__":
    unittest.main()

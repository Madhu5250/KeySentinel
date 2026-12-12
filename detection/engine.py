import os
import time
from datetime import datetime, timezone

from detection.process_monitor import compute_file_sha256, get_running_processes
from detection.startup_monitor import get_startup_entries

# Transparent educational/heuristic indicator keywords (never proof of malware alone).
EDUCATIONAL_INDICATOR_TERMS = (
    "keylogger",
    "keylog",
    "pynput",
    "pyhook",
    "keyboardhook",
    "keystroke",
    "logkeys",
    "hooklogger",
)

CLASSIFICATION_THRESHOLDS = {
    "Low": (0, 29),
    "Medium": (30, 59),
    "High": (60, 100),
}

SENSITIVITY_MULTIPLIERS = {
    "low": 0.8,
    "balanced": 1.0,
    "high": 1.25,
}

TEMP_OR_STAGING_DIRS = (
    "\\temp\\",
    "\\tmp\\",
    "/tmp/",
    "\\appdata\\local\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
)

STANDARD_SAFE_PREFIXES = (
    "c:\\windows\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
)

PROTECTED_OS_PROCESS_NAMES = {
    "system",
    "system idle process",
    "idle",
    "registry",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "winlogon.exe",
    "dwm.exe",
    "audiodg.exe",
    "securityhealthservice.exe",
    "msmpeng.exe",
    "nissrv.exe",
}

SCRIPT_INTERPRETER_NAMES = {
    "python.exe",
    "pythonw.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
}

SUSPICIOUS_CMD_FLAGS = (
    "-w hidden",
    "-windowstyle hidden",
    "--noconsole",
    "-encodedcommand",
    " -enc ",
)


def classify_risk(score: int) -> str:
    """Map numeric risk score (0-100) to Low, Medium, or High classification."""
    clamped = max(0, min(100, int(score)))
    if clamped >= 60:
        return "High"
    if clamped >= 30:
        return "Medium"
    return "Low"


def _recommended_action_for(risk_level: str, rules: list[dict], in_startup: bool) -> str:
    if risk_level == "High":
        parts = [
            "Inspect the executable path, digital signature, and publisher in Windows Task Manager or Properties.",
            "Run a full scan with Windows Defender or your installed antivirus software.",
        ]
        if in_startup:
            parts.append("Review and disable the corresponding startup item in Windows Task Manager > Startup Apps if unverified.")
        parts.append("Remove untrusted software through Windows Installed Apps settings if unauthorized.")
        return " ".join(parts)

    if risk_level == "Medium":
        parts = [
            "Verify the executable publisher and file location before trusting this process.",
            "Confirm whether you intentionally installed or launched this program.",
        ]
        if in_startup:
            parts.append("Review its Windows startup entry in the Startup Monitor module.")
        return " ".join(parts)

    if rules:
        return (
            "Low-confidence heuristic observation only. Verify the application origin if unfamiliar; "
            "no automated action is recommended."
        )
    return "No suspicious indicators detected."


class HeuristicDetectionEngine:
    """
    Defensive, explainable rule-based heuristic detector.

    Important: This engine evaluates process metadata and startup correlations only.
    It never hooks or records keyboard input and never marks a process malicious on name alone.
    """

    def __init__(self, sensitivity: str = "balanced"):
        normalized = (sensitivity or "balanced").strip().lower()
        self.sensitivity = (
            normalized if normalized in SENSITIVITY_MULTIPLIERS else "balanced"
        )
        self.multiplier = SENSITIVITY_MULTIPLIERS[self.sensitivity]

    def _build_startup_lookup(self, startup_entries: list[dict]) -> dict[str, list[dict]]:
        lookup: dict[str, list[dict]] = {}
        for entry in startup_entries or []:
            exe = (entry.get("executable_path") or "").strip().lower()
            if exe:
                base = os.path.basename(exe)
                lookup.setdefault(exe, []).append(entry)
                if base:
                    lookup.setdefault(base, []).append(entry)
        return lookup

    def evaluate_process(
        self, proc: dict, startup_lookup: dict[str, list[dict]] | None = None
    ) -> dict:
        """Evaluate a single process dictionary and return explainable scoring results."""
        pid = proc.get("pid")
        name = str(proc.get("name") or "unknown")
        name_lower = name.lower()
        exe = proc.get("exe")
        exe_lower = (exe or "").lower()
        cmdline = str(proc.get("cmdline") or "")
        cmdline_lower = cmdline.lower()
        access_restricted = bool(proc.get("access_restricted", False))
        exe_exists = proc.get("exe_exists")

        if exe_exists is None:
            exe_exists = bool(exe and os.path.exists(exe))

        is_protected_os = (pid in (0, 4)) or (
            name_lower in PROTECTED_OS_PROCESS_NAMES and (access_restricted or not exe)
        )

        triggered_rules = []

        # Rule 1: Suspicious temporary / staging execution path
        if exe_lower and any(marker in exe_lower for marker in TEMP_OR_STAGING_DIRS):
            triggered_rules.append(
                {
                    "rule_id": "TEMP_STAGING_EXEC",
                    "label": "Temporary or staging directory execution",
                    "points": 30,
                    "explanation": f"Executable runs from a user-writable staging or temporary path ({exe}).",
                }
            )
        # Rule 2: Unusual AppData Roaming/Local path (outside standard vendor/program subdirs)
        elif exe_lower and "\\appdata\\roaming\\" in exe_lower:
            triggered_rules.append(
                {
                    "rule_id": "UNUSUAL_USER_EXEC",
                    "label": "Unusual AppData\\Roaming execution path",
                    "points": 20,
                    "explanation": f"Executable runs directly inside AppData\\Roaming ({exe}), outside standard Program Files.",
                }
            )
        elif (
            exe_lower
            and "\\appdata\\local\\" in exe_lower
            and "\\appdata\\local\\programs\\" not in exe_lower
            and "\\appdata\\local\\microsoft\\" not in exe_lower
            and "\\appdata\\local\\packages\\" not in exe_lower
        ):
            triggered_rules.append(
                {
                    "rule_id": "UNUSUAL_USER_EXEC",
                    "label": "Non-standard AppData\\Local execution path",
                    "points": 15,
                    "explanation": f"Executable resides in a non-standard AppData\\Local subdirectory ({exe}).",
                }
            )

        # Rule 3: Educational / heuristic indicator terms in name or command line
        matched_terms = [
            term
            for term in EDUCATIONAL_INDICATOR_TERMS
            if term in name_lower or term in cmdline_lower
        ]
        if matched_terms:
            triggered_rules.append(
                {
                    "rule_id": "EDUCATIONAL_NAME_INDICATOR",
                    "label": "Educational test keyword match",
                    "points": 25,
                    "explanation": (
                        f"Process name or arguments contain test indicator keyword(s): "
                        f"{', '.join(matched_terms)}. Name clues alone are never proof of malware."
                    ),
                }
            )

        # Rule 4: Script interpreter with suspicious args or staging script target
        if name_lower in SCRIPT_INTERPRETER_NAMES:
            has_hidden_flag = any(flag in cmdline_lower for flag in SUSPICIOUS_CMD_FLAGS)
            targets_staging = any(marker in cmdline_lower for marker in TEMP_OR_STAGING_DIRS)
            if has_hidden_flag or targets_staging:
                details = []
                if has_hidden_flag:
                    details.append("hidden-window or encoded command flags")
                if targets_staging:
                    details.append("script located in a temporary or Downloads directory")
                triggered_rules.append(
                    {
                        "rule_id": "SUSPICIOUS_SCRIPT_LAUNCH",
                        "label": "Suspicious script interpreter invocation",
                        "points": 25,
                        "explanation": (
                            f"Script host '{name}' was launched with {' and '.join(details)}."
                        ),
                    }
                )

        # Rule 5: Missing or unverifiable executable metadata (skipping protected OS processes)
        if not is_protected_os:
            if not exe and not access_restricted:
                triggered_rules.append(
                    {
                        "rule_id": "UNVERIFIABLE_METADATA",
                        "label": "Missing executable path metadata",
                        "points": 15,
                        "explanation": "Process executable path could not be resolved for verification.",
                    }
                )
            elif exe and not exe_exists and not any(
                exe_lower.startswith(prefix) for prefix in STANDARD_SAFE_PREFIXES
            ):
                triggered_rules.append(
                    {
                        "rule_id": "UNVERIFIABLE_METADATA",
                        "label": "Unverifiable executable binary on disk",
                        "points": 15,
                        "explanation": f"Executable path '{exe}' is not verifiable on disk.",
                    }
                )

        # Rule 6: Startup persistence correlation
        startup_matches = []
        if startup_lookup:
            if exe_lower and exe_lower in startup_lookup:
                startup_matches.extend(startup_lookup[exe_lower])
            elif name_lower in startup_lookup:
                startup_matches.extend(startup_lookup[name_lower])

        in_startup = len(startup_matches) > 0
        has_suspicious_startup = any(
            entry.get("risk_score", 0) >= 30 for entry in startup_matches
        )
        if in_startup and (triggered_rules or has_suspicious_startup):
            locs = sorted({entry.get("location", "Startup") for entry in startup_matches})
            triggered_rules.append(
                {
                    "rule_id": "STARTUP_PERSISTENCE_CORRELATION",
                    "label": "Correlated Windows startup persistence",
                    "points": 25,
                    "explanation": (
                        f"Process correlates with inspected startup entry at {', '.join(locs)}."
                    ),
                }
            )

        # Rule 7: Multi-indicator correlation bonus when 2+ independent rules fire
        distinct_rule_ids = {r["rule_id"] for r in triggered_rules}
        if len(distinct_rule_ids) >= 2:
            triggered_rules.append(
                {
                    "rule_id": "MULTI_INDICATOR_CORRELATION",
                    "label": "Multiple corroborating heuristic indicators",
                    "points": 15,
                    "explanation": (
                        f"{len(distinct_rule_ids)} independent heuristic indicators co-occur on this process."
                    ),
                }
            )

        raw_score = sum(rule["points"] for rule in triggered_rules)
        adjusted_score = int(round(raw_score * self.multiplier))

        # Safety guardrail: NEVER escalate a single name-only match beyond Low Risk (29).
        if distinct_rule_ids == {"EDUCATIONAL_NAME_INDICATOR"}:
            adjusted_score = min(adjusted_score, 25)

        final_score = max(0, min(100, adjusted_score))
        risk_level = classify_risk(final_score)

        if triggered_rules:
            reason_text = " ".join(rule["explanation"] for rule in triggered_rules)
        elif is_protected_os and access_restricted:
            reason_text = (
                "Protected Windows system process; low-level executable metadata is access-restricted by the OS."
            )
        else:
            reason_text = "No suspicious heuristic indicators detected."

        return {
            "pid": pid,
            "process_name": name,
            "executable_path": exe,
            "username": proc.get("username"),
            "file_hash": proc.get("file_hash"),
            "risk_score": final_score,
            "risk_level": risk_level,
            "matched_rules": triggered_rules,
            "detection_reason": reason_text,
            "recommended_action": _recommended_action_for(
                risk_level, triggered_rules, in_startup
            ),
            "in_startup": in_startup,
            "detected_at": datetime.now(timezone.utc).replace(tzinfo=None),
        }

    def analyze_processes(
        self, processes: list[dict], startup_entries: list[dict] | None = None
    ) -> dict:
        """Analyze a list of processes and return findings + summary counts."""
        startup_lookup = self._build_startup_lookup(startup_entries or [])
        findings = []
        low_count = 0
        medium_count = 0
        high_count = 0

        for proc in processes:
            result = self.evaluate_process(proc, startup_lookup=startup_lookup)
            if result["matched_rules"]:
                if result["risk_level"] == "High":
                    high_count += 1
                elif result["risk_level"] == "Medium":
                    medium_count += 1
                else:
                    low_count += 1
                findings.append(result)

        findings.sort(key=lambda item: (-item["risk_score"], item["process_name"].lower()))
        suspicious_count = medium_count + high_count

        return {
            "findings": findings,
            "total_processes": len(processes),
            "low_risk_count": low_count,
            "medium_risk_count": medium_count,
            "high_risk_count": high_count,
            "suspicious_count": suspicious_count,
        }


def run_full_analysis(sensitivity: str = "balanced", compute_hashes: bool = True) -> dict:
    """
    Execute a live defensive scan across running processes and Windows startup locations.
    """
    started = time.perf_counter()
    processes = get_running_processes(include_hashes=False)
    startup_result = get_startup_entries()
    startup_entries = startup_result.get("entries", [])

    engine = HeuristicDetectionEngine(sensitivity=sensitivity)
    analysis = engine.analyze_processes(processes, startup_entries=startup_entries)

    if compute_hashes:
        for finding in analysis["findings"]:
            if finding.get("executable_path") and not finding.get("file_hash"):
                finding["file_hash"] = compute_file_sha256(finding["executable_path"])

    duration_ms = int((time.perf_counter() - started) * 1000)

    if analysis["high_risk_count"] > 0:
        status = "Elevated Risk"
    elif analysis["medium_risk_count"] > 0 or any(
        s.get("risk_score", 0) >= 30 for s in startup_entries
    ):
        status = "Review Recommended"
    elif analysis["low_risk_count"] > 0:
        status = "Low-Risk Observations"
    else:
        status = "Clean"

    return {
        "processes": processes,
        "startup": startup_result,
        "analysis": analysis,
        "status": status,
        "sensitivity": engine.sensitivity,
        "duration_ms": duration_ms,
    }

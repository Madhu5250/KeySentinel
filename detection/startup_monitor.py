import os
import platform
import shlex
from pathlib import Path

try:
    import winreg
except ImportError:  # Non-Windows environments
    winreg = None


EDUCATIONAL_STARTUP_TERMS = (
    "keylogger",
    "keylog",
    "pynput",
    "pyhook",
    "keyboardhook",
    "keystroke",
    "logkeys",
    "hooklogger",
)

TEMP_STAGING_MARKERS = (
    "\\temp\\",
    "\\tmp\\",
    "/tmp/",
    "\\appdata\\local\\temp\\",
    "\\downloads\\",
    "\\users\\public\\",
)

SCRIPT_INTERPRETERS = (
    "python.exe",
    "pythonw.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "cmd.exe",
)

HIDDEN_EXEC_FLAGS = (
    "-w hidden",
    "-windowstyle hidden",
    "--noconsole",
    "-enc ",
    "-encodedcommand",
)


def extract_executable_path(command: str) -> str | None:
    """Extract likely executable path from a Windows startup command string."""
    if not command:
        return None
    cleaned = os.path.expandvars(command.strip())
    if cleaned.startswith('"'):
        end_quote = cleaned.find('"', 1)
        if end_quote > 1:
            return cleaned[1:end_quote]
    try:
        tokens = shlex.split(cleaned, posix=False)
        if tokens:
            candidate = tokens[0].strip('"').strip("'")
            if candidate:
                return candidate
    except ValueError:
        pass

    lower = cleaned.lower()
    for ext in (".exe", ".bat", ".cmd", ".vbs", ".ps1", ".py", ".pyw", ".lnk"):
        idx = lower.find(ext)
        if idx != -1:
            return cleaned[: idx + len(ext)].strip('"').strip()
    return cleaned.split()[0] if cleaned.split() else None


def evaluate_startup_entry(name: str, command: str, exe_path: str | None) -> dict:
    """Assign a transparent heuristic risk score (0-100) to a startup entry."""
    score = 0
    reasons = []

    cmd_lower = (command or "").lower()
    name_lower = (name or "").lower()
    exe_lower = (exe_path or "").lower()

    if any(marker in cmd_lower or marker in exe_lower for marker in TEMP_STAGING_MARKERS):
        score += 35
        reasons.append("Startup command references a temporary, Downloads, or Public staging directory.")

    if "\\appdata\\roaming\\" in exe_lower:
        score += 20
        reasons.append("Startup executable runs from user AppData\\Roaming directory.")

    if any(interp in exe_lower or interp in cmd_lower for interp in SCRIPT_INTERPRETERS):
        score += 20
        reasons.append("Startup entry invokes a script or command interpreter.")

    if any(flag in cmd_lower for flag in HIDDEN_EXEC_FLAGS):
        score += 30
        reasons.append("Startup command includes hidden-window or encoded execution flags.")

    matched_terms = [
        term for term in EDUCATIONAL_STARTUP_TERMS if term in name_lower or term in cmd_lower
    ]
    if matched_terms:
        score += 25
        reasons.append(
            f"Name or command contains educational indicator term(s): {', '.join(matched_terms)}."
        )

    if exe_path and os.path.isabs(exe_path) and not os.path.exists(exe_path):
        score += 15
        reasons.append("Referenced startup executable path could not be verified on disk.")

    # Preserve rule: name indicator alone should not exceed Low Risk without other factors.
    if matched_terms and score == 25:
        score = 25

    score = min(100, max(0, score))
    if score >= 60:
        risk_level = "High"
    elif score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    if not reasons:
        reasons.append("Standard startup entry; no suspicious heuristic indicators triggered.")

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "detection_reason": " ".join(reasons),
    }


def _read_registry_run_keys() -> tuple[list[dict], list[str]]:
    """Safely read Windows Run/RunOnce registry locations without modifying anything."""
    entries = []
    warnings = []
    if winreg is None:
        return entries, warnings

    registry_locations = [
        ("Current User", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"),
        ("Current User (RunOnce)", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("Local Machine", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"),
        ("Local Machine (RunOnce)", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("Local Machine 32-bit", winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ]

    for scope, hive, subkey, display_location in registry_locations:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key_handle:
                index = 0
                while True:
                    try:
                        value_name, value_data, value_type = winreg.EnumValue(key_handle, index)
                        index += 1
                        command = str(value_data or "").strip()
                        exe_path = extract_executable_path(command)
                        assessment = evaluate_startup_entry(value_name, command, exe_path)
                        type_label = "REG_EXPAND_SZ" if value_type == winreg.REG_EXPAND_SZ else "REG_SZ"
                        entries.append(
                            {
                                "name": str(value_name),
                                "command": command,
                                "executable_path": exe_path,
                                "location": display_location,
                                "scope": scope,
                                "entry_type": type_label,
                                **assessment,
                            }
                        )
                    except OSError:
                        break
        except FileNotFoundError:
            continue
        except PermissionError:
            warnings.append(f"Permission denied reading registry key: {display_location}")
        except OSError as exc:
            warnings.append(f"Could not inspect {display_location}: {exc}")

    return entries, warnings


def _read_startup_folders() -> tuple[list[dict], list[str]]:
    """Safely inspect Windows user and system Startup folders (read-only)."""
    entries = []
    warnings = []
    folders = []

    appdata = os.environ.get("APPDATA")
    if appdata:
        folders.append(
            (
                "Startup Folder (User)",
                Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
            )
        )

    program_data = os.environ.get("ProgramData")
    if program_data:
        folders.append(
            (
                "Startup Folder (All Users)",
                Path(program_data) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
            )
        )

    for scope, folder_path in folders:
        if not folder_path.exists():
            continue
        try:
            for item in sorted(folder_path.iterdir()):
                if item.name.lower() == "desktop.ini":
                    continue
                if item.is_file():
                    cmd = str(item)
                    assessment = evaluate_startup_entry(item.stem, cmd, cmd)
                    entries.append(
                        {
                            "name": item.name,
                            "command": cmd,
                            "executable_path": cmd,
                            "location": str(folder_path),
                            "scope": scope,
                            "entry_type": item.suffix.lstrip(".").upper() or "FILE",
                            **assessment,
                        }
                    )
        except PermissionError:
            warnings.append(f"Permission denied reading startup folder: {folder_path}")
        except OSError as exc:
            warnings.append(f"Could not inspect startup folder {folder_path}: {exc}")

    return entries, warnings


def get_startup_entries() -> dict:
    """
    Inspect Windows startup locations safely using read-only OS methods.

    Returns a dictionary containing:
      - entries: list of inspected startup item dicts
      - warnings: list of permission or availability notices
      - supported: bool indicating Windows startup inspection support
    """
    if platform.system().lower() != "windows":
        return {
            "entries": [],
            "warnings": ["Windows startup inspection is only supported on Windows hosts."],
            "supported": False,
        }

    reg_entries, reg_warnings = _read_registry_run_keys()
    folder_entries, folder_warnings = _read_startup_folders()
    all_entries = reg_entries + folder_entries
    all_entries.sort(key=lambda item: (-item["risk_score"], item["name"].lower()))

    return {
        "entries": all_entries,
        "warnings": reg_warnings + folder_warnings,
        "supported": True,
    }

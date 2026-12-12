import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path

import psutil

DEFAULT_MAX_HASH_BYTES = 50 * 1024 * 1024  # 50 MB


def compute_file_sha256(
    file_path: str | None, max_bytes: int = DEFAULT_MAX_HASH_BYTES
) -> str | None:
    """Safely compute SHA-256 hash of an executable file within size limits."""
    if not file_path:
        return None
    try:
        path_obj = Path(file_path)
        if not path_obj.is_file():
            return None
        if path_obj.stat().st_size > max_bytes:
            return None
        digest = hashlib.sha256()
        with path_obj.open("rb") as handle:
            while chunk := handle.read(65536):
                digest.update(chunk)
        return digest.hexdigest()
    except (OSError, PermissionError, ValueError):
        return None


def _format_create_time(raw_ts: float | None) -> str:
    if not raw_ts:
        return "Unavailable"
    try:
        dt = datetime.fromtimestamp(raw_ts, tz=timezone.utc).astimezone()
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return "Unavailable"


def _collect_process_record(proc: psutil.Process, include_hash: bool = False) -> dict | None:
    """Safely extract non-intrusive metadata from a single psutil.Process."""
    try:
        with proc.oneshot():
            pid = proc.pid
            name = proc.name() or f"pid-{pid}"
            status = proc.status()
            ppid = proc.ppid()
            create_time_raw = proc.create_time()

            exe = None
            access_restricted = False
            try:
                exe = proc.exe() or None
            except (psutil.AccessDenied, PermissionError):
                access_restricted = True
            except (psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                exe = None

            username = None
            try:
                username = proc.username() or None
            except (psutil.AccessDenied, PermissionError):
                access_restricted = True
            except (psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                username = None

            cmdline_list = []
            try:
                cmdline_list = proc.cmdline() or []
            except (psutil.AccessDenied, PermissionError, psutil.NoSuchProcess, OSError):
                cmdline_list = []

            cpu_percent = 0.0
            try:
                cpu_percent = round(float(proc.cpu_percent(interval=None)), 1)
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                cpu_percent = 0.0

            memory_percent = 0.0
            memory_mb = 0.0
            try:
                memory_percent = round(float(proc.memory_percent()), 2)
                mem_info = proc.memory_info()
                memory_mb = round(mem_info.rss / (1024 * 1024), 1)
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                pass

            exe_exists = bool(exe and os.path.exists(exe))
            file_hash = compute_file_sha256(exe) if (include_hash and exe_exists) else None

            return {
                "pid": pid,
                "ppid": ppid,
                "name": name,
                "exe": exe,
                "exe_exists": exe_exists,
                "cmdline": " ".join(cmdline_list) if cmdline_list else "",
                "username": username,
                "cpu_percent": cpu_percent,
                "memory_percent": memory_percent,
                "memory_mb": memory_mb,
                "status": status,
                "create_time": _format_create_time(create_time_raw),
                "access_restricted": access_restricted,
                "file_hash": file_hash,
            }
    except (psutil.NoSuchProcess, psutil.ZombieProcess, psutil.AccessDenied, OSError):
        return None


def get_running_processes(include_hashes: bool = False) -> list[dict]:
    """Enumerate running OS processes via psutil with graceful error handling."""
    processes = []
    # Prime CPU percentages briefly without blocking UI noticeably.
    procs = list(psutil.process_iter())
    for proc in procs:
        try:
            proc.cpu_percent(interval=None)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue

    for proc in procs:
        record = _collect_process_record(proc, include_hash=include_hashes)
        if record:
            processes.append(record)

    processes.sort(key=lambda item: (item["name"].lower(), item["pid"]))
    return processes


def get_process_detail(pid: int) -> dict | None:
    """Retrieve detailed metadata and SHA-256 hash for a single process by PID."""
    try:
        proc = psutil.Process(int(pid))
        record = _collect_process_record(proc, include_hash=True)
        if not record:
            return None
        try:
            parent = proc.parent()
            record["parent_name"] = parent.name() if parent else "Unavailable"
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            record["parent_name"] = "Unavailable"
        try:
            record["num_threads"] = proc.num_threads()
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            record["num_threads"] = None
        return record
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, ValueError, OSError):
        return None

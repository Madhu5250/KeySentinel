import csv
import io
from datetime import datetime, timezone


def _safe_csv_cell(value) -> str:
    """Neutralize CSV formula injection while keeping text readable."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def generate_scan_history_csv(scans: list) -> str:
    """Generate CSV summary of stored ScanHistory records."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "Scan ID",
            "Scanned At",
            "Total Processes",
            "Suspicious Indicators",
            "Low Risk",
            "Medium Risk",
            "High Risk",
            "Startup Entries",
            "Sensitivity",
            "Duration (ms)",
            "Status",
        ]
    )
    for scan in scans:
        data = scan.to_dict() if hasattr(scan, "to_dict") else dict(scan)
        writer.writerow(
            [
                data.get("id"),
                _safe_csv_cell(data.get("scanned_at_display")),
                data.get("total_processes", 0),
                data.get("suspicious_count", 0),
                data.get("low_risk_count", 0),
                data.get("medium_risk_count", 0),
                data.get("high_risk_count", 0),
                data.get("startup_count", 0),
                _safe_csv_cell(data.get("sensitivity", "balanced")),
                data.get("duration_ms", 0),
                _safe_csv_cell(data.get("status", "")),
            ]
        )
    return output.getvalue()


def generate_scan_csv(scan, detections: list, startup_entries: list) -> str:
    """Generate a comprehensive CSV security report for a specific scan."""
    scan_data = scan.to_dict() if hasattr(scan, "to_dict") else dict(scan)
    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow(["KEYGUARD DEFENSIVE ENDPOINT SECURITY REPORT"])
    writer.writerow(
        ["Generated At (UTC)", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")]
    )
    writer.writerow(
        [
            "Disclaimer",
            "Heuristic findings are defensive indicators only and not confirmed malware signatures. KeyGuard never collects keyboard input.",
        ]
    )
    writer.writerow([])

    writer.writerow(["SCAN SUMMARY"])
    writer.writerow(["Scan ID", scan_data.get("id")])
    writer.writerow(["Scanned At", _safe_csv_cell(scan_data.get("scanned_at_display"))])
    writer.writerow(["Total Processes Inspected", scan_data.get("total_processes", 0)])
    writer.writerow(["Suspicious Indicators (Med+High)", scan_data.get("suspicious_count", 0)])
    writer.writerow(["High Risk Findings", scan_data.get("high_risk_count", 0)])
    writer.writerow(["Medium Risk Findings", scan_data.get("medium_risk_count", 0)])
    writer.writerow(["Low Risk Observations", scan_data.get("low_risk_count", 0)])
    writer.writerow(["Startup Entries Inspected", scan_data.get("startup_count", 0)])
    writer.writerow(["Detection Sensitivity", _safe_csv_cell(scan_data.get("sensitivity"))])
    writer.writerow(["Overall Status", _safe_csv_cell(scan_data.get("status"))])
    writer.writerow([])

    writer.writerow(["DETECTION FINDINGS"])
    writer.writerow(
        [
            "Finding ID",
            "Process Name",
            "PID",
            "Executable Path",
            "Username",
            "SHA-256 Hash",
            "Risk Score",
            "Risk Classification",
            "In Startup",
            "Detection Explanation",
            "Security Recommendation",
            "Detected At",
        ]
    )
    if detections:
        for item in detections:
            d = item.to_dict() if hasattr(item, "to_dict") else dict(item)
            writer.writerow(
                [
                    d.get("id"),
                    _safe_csv_cell(d.get("process_name")),
                    d.get("pid") if d.get("pid") is not None else "",
                    _safe_csv_cell(d.get("executable_path")),
                    _safe_csv_cell(d.get("username")),
                    _safe_csv_cell(d.get("file_hash")),
                    d.get("risk_score", 0),
                    _safe_csv_cell(d.get("risk_level")),
                    "Yes" if d.get("in_startup") else "No",
                    _safe_csv_cell(d.get("detection_reason")),
                    _safe_csv_cell(d.get("recommended_action")),
                    _safe_csv_cell(d.get("detected_at_display")),
                ]
            )
    else:
        writer.writerow(["None", "No suspicious process indicators recorded for this scan."])

    writer.writerow([])
    writer.writerow(["WINDOWS STARTUP ENTRIES"])
    writer.writerow(
        [
            "Entry Name",
            "Scope",
            "Location",
            "Type",
            "Command",
            "Risk Score",
            "Risk Level",
            "Explanation",
            "Reviewed",
        ]
    )
    if startup_entries:
        for item in startup_entries:
            s = item.to_dict() if hasattr(item, "to_dict") else dict(item)
            writer.writerow(
                [
                    _safe_csv_cell(s.get("name")),
                    _safe_csv_cell(s.get("scope")),
                    _safe_csv_cell(s.get("location")),
                    _safe_csv_cell(s.get("entry_type")),
                    _safe_csv_cell(s.get("command")),
                    s.get("risk_score", 0),
                    _safe_csv_cell(s.get("risk_level")),
                    _safe_csv_cell(s.get("detection_reason")),
                    "Yes" if s.get("reviewed") else "No",
                ]
            )
    else:
        writer.writerow(["None", "No startup entries recorded for this scan."])

    return output.getvalue()


def generate_alerts_csv(alerts: list) -> str:
    """Generate CSV export of security alerts."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "Alert ID",
            "Scan ID",
            "Severity",
            "Title",
            "Source Type",
            "Source Name",
            "Risk Score",
            "Description",
            "Acknowledged",
            "Acknowledged At",
            "Created At",
        ]
    )
    for alert in alerts:
        a = alert.to_dict() if hasattr(alert, "to_dict") else dict(alert)
        writer.writerow(
            [
                a.get("id"),
                a.get("scan_id") or "",
                _safe_csv_cell(a.get("severity")),
                _safe_csv_cell(a.get("title")),
                _safe_csv_cell(a.get("source_type")),
                _safe_csv_cell(a.get("source_name")),
                a.get("risk_score", 0),
                _safe_csv_cell(a.get("description")),
                "Yes" if a.get("acknowledged") else "No",
                _safe_csv_cell(a.get("acknowledged_at_display")),
                _safe_csv_cell(a.get("created_at_display")),
            ]
        )
    return output.getvalue()


def _pdf_escape(text: str) -> str:
    ascii_text = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_line(text: str, width: int = 88) -> list[str]:
    words = text.split()
    if not words:
        return [""]
    lines = []
    current = words[0]
    for word in words[1:]:
        if len(current) + 1 + len(word) <= width:
            current += " " + word
        else:
            lines.append(current)
            current = word
    lines.append(current)
    return lines


def generate_scan_pdf(scan, detections: list, startup_entries: list) -> bytes:
    """Generate a clean standards-compliant PDF 1.4 security report using pure Python."""
    scan_data = scan.to_dict() if hasattr(scan, "to_dict") else dict(scan)

    raw_lines = [
        "KEYGUARD - DEFENSIVE ENDPOINT SECURITY REPORT",
        "=" * 72,
        f"Scan ID: #{scan_data.get('id')}   |   Scanned At: {scan_data.get('scanned_at_display')}",
        f"Status: {scan_data.get('status')}   |   Sensitivity: {scan_data.get('sensitivity')}",
        f"Processes Inspected: {scan_data.get('total_processes', 0)}   |   Startup Entries: {scan_data.get('startup_count', 0)}",
        (
            f"Findings -> High: {scan_data.get('high_risk_count', 0)}, "
            f"Medium: {scan_data.get('medium_risk_count', 0)}, "
            f"Low: {scan_data.get('low_risk_count', 0)}"
        ),
        "Notice: Heuristic indicators only. KeyGuard never collects or stores keystrokes.",
        "",
        "PROCESS DETECTION FINDINGS",
        "-" * 72,
    ]

    if not detections:
        raw_lines.append("No suspicious process indicators detected in this scan.")
    else:
        for item in detections[:25]:
            d = item.to_dict() if hasattr(item, "to_dict") else dict(item)
            raw_lines.append(
                f"[{d.get('risk_level', '').upper()} | Score {d.get('risk_score', 0)}] "
                f"{d.get('process_name')} (PID: {d.get('pid')})"
            )
            raw_lines.extend(_wrap_line(f"  Path: {d.get('executable_path')}"))
            raw_lines.extend(_wrap_line(f"  Reason: {d.get('detection_reason')}"))
            raw_lines.extend(_wrap_line(f"  Action: {d.get('recommended_action')}"))
            raw_lines.append("")

    raw_lines.extend(["", "STARTUP ENTRIES SUMMARY", "-" * 72])
    if not startup_entries:
        raw_lines.append("No startup entries recorded for this scan.")
    else:
        for item in startup_entries[:25]:
            s = item.to_dict() if hasattr(item, "to_dict") else dict(item)
            raw_lines.append(
                f"[{s.get('risk_level', 'Low').upper()} | {s.get('risk_score', 0)}] "
                f"{s.get('name')} ({s.get('scope')})"
            )
            raw_lines.extend(_wrap_line(f"  Command: {s.get('command')}"))

    # Paginate into 48 lines per page
    lines_per_page = 48
    pages = [
        raw_lines[i : i + lines_per_page]
        for i in range(0, max(1, len(raw_lines)), lines_per_page)
    ]

    objects: list[bytes] = []
    # Object 1: Catalog, Object 2: Pages, Object 3: Font (Courier)
    page_obj_ids = []
    content_obj_ids = []
    next_id = 4
    for _ in pages:
        page_obj_ids.append(next_id)
        content_obj_ids.append(next_id + 1)
        next_id += 2

    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    kids = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects.append(
        f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>\nendobj\n".encode("ascii")
    )
    objects.append(
        b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n"
    )

    for idx, page_lines in enumerate(pages):
        p_id = page_obj_ids[idx]
        c_id = content_obj_ids[idx]
        stream_cmds = ["BT", "/F1 9.5 Tf", "42 752 Td", "13.5 TL"]
        for line_idx, text in enumerate(page_lines):
            escaped = _pdf_escape(text)
            if line_idx == 0:
                stream_cmds.append(f"({escaped}) Tj")
            else:
                stream_cmds.append(f"T* ({escaped}) Tj")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1", errors="replace")

        objects.append(
            (
                f"{p_id} 0 obj\n<< /Type /Page /Parent 2 0 R "
                f"/MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> "
                f"/Contents {c_id} 0 R >>\nendobj\n"
            ).encode("ascii")
        )
        objects.append(
            f"{c_id} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )

    pdf_buffer = io.BytesIO()
    pdf_buffer.write(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(pdf_buffer.tell())
        pdf_buffer.write(obj)

    xref_pos = pdf_buffer.tell()
    pdf_buffer.write(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    pdf_buffer.write(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        pdf_buffer.write(f"{offset:010d} 00000 n \n".encode("ascii"))
    pdf_buffer.write(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return pdf_buffer.getvalue()

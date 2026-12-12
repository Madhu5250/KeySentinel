/* Security Alerts filtering and acknowledgement handlers */

document.addEventListener("DOMContentLoaded", () => {
  const alertsBody = document.getElementById("alertsTableBody");
  if (!alertsBody) return;

  const severityFilter = document.getElementById("alertSeverityFilter");
  const statusFilter = document.getElementById("alertStatusFilter");
  const ackAllBtn = document.getElementById("acknowledgeAllBtn");

  function applyFilters() {
    const sev = severityFilter ? severityFilter.value : "ALL";
    const status = statusFilter ? statusFilter.value : "ALL";
    const rows = alertsBody.querySelectorAll("tr[data-alert-id]");
    let visibleCount = 0;

    rows.forEach((row) => {
      const rSev = row.getAttribute("data-severity");
      const rAck = row.getAttribute("data-ack");
      const matchSev = sev === "ALL" || rSev === sev;
      const matchStatus =
        status === "ALL" ||
        (status === "OPEN" && rAck === "false") ||
        (status === "ACK" && rAck === "true");
      row.style.display = matchSev && matchStatus ? "" : "none";
      if (matchSev && matchStatus) visibleCount += 1;
    });

    const emptyRow = document.getElementById("alertsEmptyFilterRow");
    if (emptyRow) emptyRow.style.display = visibleCount === 0 && rows.length > 0 ? "" : "none";
  }

  alertsBody.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-ack-btn]");
    if (!btn) return;
    const alertId = btn.getAttribute("data-ack-btn");
    btn.disabled = true;
    try {
      const res = await KeyGuard.apiFetch(`/api/alerts/${alertId}/acknowledge`, {
        method: "POST",
        body: JSON.stringify({}),
      });
      const row = alertsBody.querySelector(`tr[data-alert-id="${alertId}"]`);
      if (row) {
        row.setAttribute("data-ack", "true");
        const statusCell = row.querySelector("[data-ack-cell]");
        if (statusCell) {
          statusCell.innerHTML = `<span class="badge badge-low">Acknowledged</span><div style="font-size:11px;color:var(--muted);margin-top:3px;">${KeyGuard.escapeHtml(res.alert.acknowledged_at_display)}</div>`;
        }
        btn.remove();
      }
      KeyGuard.showToast(`Alert #${alertId} acknowledged.`, "success");
      applyFilters();
    } catch (err) {
      btn.disabled = false;
      KeyGuard.showToast(err.message, "error");
    }
  });

  if (ackAllBtn) {
    ackAllBtn.addEventListener("click", async () => {
      const ok = await KeyGuard.confirmAction(
        "Acknowledge All Open Alerts",
        "Mark all currently unacknowledged security alerts as reviewed?",
        "Acknowledge All"
      );
      if (!ok) return;
      try {
        const res = await KeyGuard.apiFetch("/api/alerts/acknowledge-all", {
          method: "POST",
        });
        KeyGuard.showToast(
          `Acknowledged ${res.acknowledged_count} alert(s).`,
          "success"
        );
        window.location.reload();
      } catch (err) {
        KeyGuard.showToast(err.message, "error");
      }
    });
  }

  if (severityFilter) severityFilter.addEventListener("change", applyFilters);
  if (statusFilter) statusFilter.addEventListener("change", applyFilters);
});

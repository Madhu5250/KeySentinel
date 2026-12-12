/* Process Monitor & Startup Monitor dynamic filtering, sorting, and detail modal */

document.addEventListener("DOMContentLoaded", () => {
  const processTableBody = document.getElementById("processTableBody");
  if (processTableBody) {
    initProcessMonitor();
  }

  const startupTableBody = document.getElementById("startupTableBody");
  if (startupTableBody) {
    initStartupMonitor();
  }
});

function initProcessMonitor() {
  const tbody = document.getElementById("processTableBody");
  const searchInput = document.getElementById("processSearchInput");
  const suspiciousToggle = document.getElementById("processSuspiciousOnly");
  const refreshBtn = document.getElementById("refreshProcessesBtn");
  const countBadge = document.getElementById("processCountBadge");

  let allProcesses = [];
  let sortKey = "risk_score";
  let sortDesc = true;

  function riskBadge(level, score) {
    const cls =
      level === "High" ? "badge-high" : level === "Medium" ? "badge-medium" : "badge-low";
    return `<span class="badge ${cls}">${KeyGuard.escapeHtml(level)} (${score})</span>`;
  }

  function render() {
    const q = (searchInput ? searchInput.value : "").trim().toLowerCase();
    const onlySuspicious = suspiciousToggle ? suspiciousToggle.checked : false;

    let filtered = allProcesses.filter((p) => {
      if (onlySuspicious && p.risk_score < 30 && p.matched_rules_count === 0) return false;
      if (!q) return true;
      return `${p.name} ${p.pid} ${p.exe || ""} ${p.username || ""}`
        .toLowerCase()
        .includes(q);
    });

    filtered.sort((a, b) => {
      const av = a[sortKey] ?? "";
      const bv = b[sortKey] ?? "";
      if (typeof av === "number" && typeof bv === "number") {
        return sortDesc ? bv - av : av - bv;
      }
      return sortDesc
        ? String(bv).localeCompare(String(av))
        : String(av).localeCompare(String(bv));
    });

    if (countBadge) {
      countBadge.textContent = `${filtered.length} of ${allProcesses.length} processes`;
    }

    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8"><div class="empty-state">No running processes match the current search or filter criteria.</div></td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((p) => {
        const exeDisplay = p.exe
          ? `<span class="truncate-path mono" title="${KeyGuard.escapeHtml(p.exe)}">${KeyGuard.escapeHtml(p.exe)}</span>`
          : `<span class="badge badge-muted">${p.access_restricted ? "Restricted (OS)" : "Unavailable"}</span>`;
        const userDisplay = p.username ? KeyGuard.escapeHtml(p.username) : `<span style="color:var(--muted);">Unavailable</span>`;
        return `<tr>
          <td class="mono">${p.pid}</td>
          <td><strong>${KeyGuard.escapeHtml(p.name)}</strong></td>
          <td>${exeDisplay}</td>
          <td>${userDisplay}</td>
          <td>${p.cpu_percent}%</td>
          <td>${p.memory_mb} MB</td>
          <td>${riskBadge(p.risk_level, p.risk_score)}</td>
          <td><button type="button" class="btn btn-secondary btn-sm" data-inspect-pid="${p.pid}">Inspect</button></td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll("[data-inspect-pid]").forEach((btn) => {
      btn.addEventListener("click", () => inspectProcess(btn.getAttribute("data-inspect-pid")));
    });
  }

  async function inspectProcess(pid) {
    KeyGuard.openModal(
      `Process Inspection — PID ${pid}`,
      `<div class="loading-state"><span class="spinner"></span> Inspecting process metadata & SHA-256 hash...</div>`
    );
    try {
      const data = await KeyGuard.apiFetch(`/api/processes/${pid}`);
      const p = data.process;
      const rulesHtml =
        p.matched_rules && p.matched_rules.length
          ? p.matched_rules
              .map(
                (r) =>
                  `<div class="rule-pill"><strong>+${r.points}</strong> ${KeyGuard.escapeHtml(r.label)}</div>`
              )
              .join("")
          : `<span class="badge badge-low">No suspicious heuristic rules triggered</span>`;

      KeyGuard.openModal(
        `${p.name} (PID ${p.pid})`,
        `
        <div class="detail-grid">
          <div class="detail-key">Process Name</div><div><strong>${KeyGuard.escapeHtml(p.name)}</strong></div>
          <div class="detail-key">PID / Parent PID</div><div class="mono">${p.pid} / ${p.ppid ?? "—"} (${KeyGuard.escapeHtml(p.parent_name || "Unavailable")})</div>
          <div class="detail-key">Risk Assessment</div><div>${riskBadge(p.risk_level, p.risk_score)}</div>
          <div class="detail-key">Username</div><div>${KeyGuard.escapeHtml(p.username || "Unavailable")}</div>
          <div class="detail-key">Start Time</div><div>${KeyGuard.escapeHtml(p.create_time || "Unavailable")}</div>
          <div class="detail-key">CPU / Memory</div><div>${p.cpu_percent}% CPU · ${p.memory_mb} MB (${p.memory_percent}%)</div>
          <div class="detail-key">Executable Path</div><div class="mono">${KeyGuard.escapeHtml(p.exe || "Unavailable")}</div>
          <div class="detail-key">Command Line</div><div class="mono">${KeyGuard.escapeHtml(p.cmdline || "Unavailable / Access Restricted")}</div>
          <div class="detail-key">SHA-256 Hash</div><div class="mono">${KeyGuard.escapeHtml(p.file_hash || "Unavailable")}</div>
          <div class="detail-key">Triggered Rules</div><div class="rule-pills">${rulesHtml}</div>
          <div class="detail-key">Explanation</div><div>${KeyGuard.escapeHtml(p.detection_reason)}</div>
          <div class="detail-key">Recommendation</div><div>${KeyGuard.escapeHtml(p.recommended_action)}</div>
        </div>
        `,
        `<button type="button" class="btn btn-secondary btn-sm" onclick="KeyGuard.closeModal()">Close</button>`
      );
    } catch (err) {
      KeyGuard.openModal(
        `Process ${pid}`,
        `<div class="empty-state">${KeyGuard.escapeHtml(err.message)}</div>`
      );
    }
  }

  async function loadProcesses() {
    tbody.innerHTML = `<tr><td colspan="8"><div class="loading-state"><span class="spinner"></span> Enumerating running Windows processes via psutil...</div></td></tr>`;
    try {
      const data = await KeyGuard.apiFetch("/api/processes");
      allProcesses = data.processes || [];
      render();
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="8"><div class="empty-state">Failed to load processes: ${KeyGuard.escapeHtml(err.message)}</div></td></tr>`;
    }
  }

  document.querySelectorAll("th.sortable[data-sort]").forEach((th) => {
    th.addEventListener("click", () => {
      const key = th.getAttribute("data-sort");
      if (sortKey === key) {
        sortDesc = !sortDesc;
      } else {
        sortKey = key;
        sortDesc = key === "risk_score" || key === "cpu_percent" || key === "memory_mb";
      }
      render();
    });
  });

  if (searchInput) searchInput.addEventListener("input", render);
  if (suspiciousToggle) suspiciousToggle.addEventListener("change", render);
  if (refreshBtn) refreshBtn.addEventListener("click", loadProcesses);

  loadProcesses();
}

function initStartupMonitor() {
  const tbody = document.getElementById("startupTableBody");
  const searchInput = document.getElementById("startupSearchInput");
  const riskSelect = document.getElementById("startupRiskFilter");
  const refreshBtn = document.getElementById("refreshStartupBtn");
  const warningsBox = document.getElementById("startupWarningsBox");

  let entries = [];

  function render() {
    const q = (searchInput ? searchInput.value : "").trim().toLowerCase();
    const riskFilter = riskSelect ? riskSelect.value : "ALL";

    const filtered = entries.filter((item) => {
      if (riskFilter !== "ALL" && item.risk_level !== riskFilter) return false;
      if (!q) return true;
      return `${item.name} ${item.command} ${item.location} ${item.scope}`
        .toLowerCase()
        .includes(q);
    });

    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6"><div class="empty-state">No startup entries match the selected filter.</div></td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((s) => {
        const cls =
          s.risk_level === "High"
            ? "badge-high"
            : s.risk_level === "Medium"
            ? "badge-medium"
            : "badge-low";
        return `<tr>
          <td><strong>${KeyGuard.escapeHtml(s.name)}</strong><div style="font-size:11px;color:var(--muted);">${KeyGuard.escapeHtml(s.entry_type)}</div></td>
          <td>${KeyGuard.escapeHtml(s.scope)}</td>
          <td class="mono">${KeyGuard.escapeHtml(s.location)}</td>
          <td class="mono" style="max-width:290px;">${KeyGuard.escapeHtml(s.command)}</td>
          <td><span class="badge ${cls}">${KeyGuard.escapeHtml(s.risk_level)} (${s.risk_score})</span></td>
          <td>${KeyGuard.escapeHtml(s.detection_reason)}</td>
        </tr>`;
      })
      .join("");
  }

  async function loadLiveStartup() {
    tbody.innerHTML = `<tr><td colspan="6"><div class="loading-state"><span class="spinner"></span> Inspecting Windows startup registry & folders (read-only)...</div></td></tr>`;
    try {
      const data = await KeyGuard.apiFetch("/api/startup?mode=live");
      entries = data.entries || [];
      if (warningsBox) {
        if (data.warnings && data.warnings.length > 0) {
          warningsBox.style.display = "block";
          warningsBox.innerHTML = `<strong>Permission / Platform Notices:</strong><br>${data.warnings
            .map((w) => KeyGuard.escapeHtml(w))
            .join("<br>")}`;
        } else {
          warningsBox.style.display = "none";
        }
      }
      render();
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="6"><div class="empty-state">Could not inspect startup entries: ${KeyGuard.escapeHtml(err.message)}</div></td></tr>`;
    }
  }

  if (searchInput) searchInput.addEventListener("input", render);
  if (riskSelect) riskSelect.addEventListener("change", render);
  if (refreshBtn) refreshBtn.addEventListener("click", loadLiveStartup);

  loadLiveStartup();
}

/* Dashboard charts and live polling */

document.addEventListener("DOMContentLoaded", () => {
  const dataEl = document.getElementById("dashboardChartSeed");
  if (!dataEl) return;

  let seed = null;
  try {
    seed = JSON.parse(dataEl.textContent);
  } catch (_) {
    return;
  }

  let threatChart = null;
  let activityChart = null;

  const threatCanvas = document.getElementById("threatDistributionChart");
  if (threatCanvas && window.Chart) {
    const td = seed.threat_distribution || { safe: 0, low: 0, medium: 0, high: 0 };
    threatChart = new Chart(threatCanvas, {
      type: "doughnut",
      data: {
        labels: ["Safe / No Rules", "Low Risk", "Medium Risk", "High Risk"],
        datasets: [
          {
            data: [td.safe, td.low, td.medium, td.high],
            backgroundColor: ["#10b981", "#22d3ee", "#f59e0b", "#f43f5e"],
            borderColor: "#0c192d",
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "66%",
        plugins: {
          legend: {
            position: "bottom",
            labels: { color: "#b8cae0", boxWidth: 12, padding: 14, font: { size: 11 } },
          },
        },
      },
    });
  }

  const activityCanvas = document.getElementById("scanActivityChart");
  if (activityCanvas && window.Chart) {
    const sa = seed.scan_activity || { labels: [], suspicious: [], high_risk: [] };
    activityChart = new Chart(activityCanvas, {
      type: "line",
      data: {
        labels: sa.labels,
        datasets: [
          {
            label: "Suspicious Indicators (Med+High)",
            data: sa.suspicious,
            borderColor: "#f59e0b",
            backgroundColor: "rgba(245, 158, 11, 0.14)",
            fill: true,
            tension: 0.35,
            pointRadius: 3.5,
          },
          {
            label: "High-Risk Findings",
            data: sa.high_risk,
            borderColor: "#f43f5e",
            backgroundColor: "rgba(244, 63, 94, 0.12)",
            fill: true,
            tension: 0.35,
            pointRadius: 3.5,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: {
            labels: { color: "#b8cae0", boxWidth: 12, font: { size: 11 } },
          },
        },
        scales: {
          x: {
            ticks: { color: "#7f97b4", maxTicksLimit: 6, font: { size: 10 } },
            grid: { color: "rgba(96, 138, 184, 0.08)" },
          },
          y: {
            beginAtZero: true,
            ticks: { color: "#7f97b4", precision: 0, font: { size: 10 } },
            grid: { color: "rgba(96, 138, 184, 0.1)" },
          },
        },
      },
    });
  }

  function updateDashboardDom(metrics) {
    const map = {
      kpiTotalProcesses: metrics.total_processes,
      kpiSuspicious: metrics.suspicious_indicators,
      kpiHighRisk: metrics.high_risk_findings,
      kpiTotalScans: metrics.total_scans,
      kpiStatus: metrics.overall_status,
    };
    Object.entries(map).forEach(([id, val]) => {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    });

    const navBadge = document.getElementById("sidebarAlertBadge");
    if (navBadge) {
      navBadge.textContent = metrics.unack_alerts_count;
      navBadge.style.display = metrics.unack_alerts_count > 0 ? "inline-block" : "none";
    }

    if (threatChart && metrics.chart_data) {
      const td = metrics.chart_data.threat_distribution;
      threatChart.data.datasets[0].data = [td.safe, td.low, td.medium, td.high];
      threatChart.update();
    }
    if (activityChart && metrics.chart_data) {
      const sa = metrics.chart_data.scan_activity;
      activityChart.data.labels = sa.labels;
      activityChart.data.datasets[0].data = sa.suspicious;
      activityChart.data.datasets[1].data = sa.high_risk;
      activityChart.update();
    }

    const alertsBody = document.getElementById("recentAlertsBody");
    if (alertsBody) {
      if (!metrics.recent_alerts || metrics.recent_alerts.length === 0) {
        alertsBody.innerHTML = `<tr><td colspan="4"><div class="empty-state">No recent security alerts recorded.</div></td></tr>`;
      } else {
        alertsBody.innerHTML = metrics.recent_alerts
          .map((a) => {
            const sevClass = `badge-${a.severity.toLowerCase()}`;
            const ackBadge = a.acknowledged
              ? `<span class="badge badge-low">Acknowledged</span>`
              : `<span class="badge badge-medium">Open</span>`;
            return `<tr>
              <td><span class="badge ${sevClass}">${KeyGuard.escapeHtml(a.severity)}</span></td>
              <td><strong>${KeyGuard.escapeHtml(a.title)}</strong><div style="font-size:11px;color:var(--muted);margin-top:3px;">${KeyGuard.escapeHtml(a.created_at_display)}</div></td>
              <td>${a.risk_score}</td>
              <td>${ackBadge}</td>
            </tr>`;
          })
          .join("");
      }
    }
  }

  async function refreshDashboard() {
    try {
      const metrics = await KeyGuard.apiFetch("/api/dashboard");
      updateDashboardDom(metrics);
    } catch (_) {
      // Quiet background poll
    }
  }

  document.addEventListener("keyguard:scan-complete", () => {
    refreshDashboard();
  });

  const autoRefresh = (seed.auto_refresh || "false") === "true";
  const intervalSec = parseInt(seed.refresh_interval || "30", 10);
  if (autoRefresh && intervalSec > 0) {
    setInterval(refreshDashboard, intervalSec * 1000);
  }
});

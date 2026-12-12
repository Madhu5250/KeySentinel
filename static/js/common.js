/* KeyGuard shared UI utilities: toasts, confirmation modal, fetch wrapper, global scan trigger */

window.KeyGuard = (function () {
  function showToast(message, type = "info") {
    const container = document.getElementById("toastContainer");
    if (!container) return;
    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = "0";
      toast.style.transition = "opacity 0.25s ease";
      setTimeout(() => toast.remove(), 260);
    }, 4200);
  }

  function escapeHtml(value) {
    const div = document.createElement("div");
    div.textContent = value == null ? "" : String(value);
    return div.innerHTML;
  }

  async function apiFetch(url, options = {}) {
    const response = await fetch(url, {
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
      ...options,
    });
    let payload = null;
    try {
      payload = await response.json();
    } catch (_) {
      payload = null;
    }
    if (!response.ok) {
      const msg =
        (payload && (payload.error || (payload.errors && payload.errors.join("; ")))) ||
        `Request failed (${response.status})`;
      throw new Error(msg);
    }
    return payload;
  }

  function openModal(title, bodyHtml, footerHtml = "") {
    const backdrop = document.getElementById("globalModalBackdrop");
    const titleEl = document.getElementById("globalModalTitle");
    const bodyEl = document.getElementById("globalModalBody");
    const footerEl = document.getElementById("globalModalFooter");
    if (!backdrop || !titleEl || !bodyEl || !footerEl) return;
    titleEl.textContent = title;
    bodyEl.innerHTML = bodyHtml;
    footerEl.innerHTML = footerHtml;
    backdrop.classList.add("open");
  }

  function closeModal() {
    const backdrop = document.getElementById("globalModalBackdrop");
    if (backdrop) backdrop.classList.remove("open");
  }

  function confirmAction(title, message, confirmLabel = "Confirm") {
    return new Promise((resolve) => {
      openModal(
        title,
        `<p style="margin:0;color:var(--text-soft);font-size:13px;">${escapeHtml(message)}</p>`,
        `<button type="button" class="btn btn-secondary btn-sm" id="modalCancelBtn">Cancel</button>
         <button type="button" class="btn btn-primary btn-sm" id="modalConfirmBtn">${escapeHtml(confirmLabel)}</button>`
      );
      const cancelBtn = document.getElementById("modalCancelBtn");
      const confirmBtn = document.getElementById("modalConfirmBtn");
      const cleanup = (result) => {
        closeModal();
        resolve(result);
      };
      if (cancelBtn) cancelBtn.onclick = () => cleanup(false);
      if (confirmBtn) confirmBtn.onclick = () => cleanup(true);
    });
  }

  async function runGlobalScan(buttonEl) {
    const originalHtml = buttonEl ? buttonEl.innerHTML : "";
    if (buttonEl) {
      buttonEl.disabled = true;
      buttonEl.innerHTML = `<span class="spinner" style="width:14px;height:14px;"></span> Scanning...`;
    }
    try {
      const data = await apiFetch("/api/scan", { method: "POST" });
      const scan = data.scan;
      showToast(
        `Scan #${scan.id} complete: ${scan.total_processes} processes, ${scan.suspicious_count} suspicious indicator(s), ${data.alerts_created} alert(s).`,
        scan.high_risk_count > 0 ? "warning" : "success"
      );
      document.dispatchEvent(new CustomEvent("keyguard:scan-complete", { detail: data }));
      return data;
    } catch (err) {
      showToast(`Scan failed: ${err.message}`, "error");
      return null;
    } finally {
      if (buttonEl) {
        buttonEl.disabled = false;
        buttonEl.innerHTML = originalHtml;
      }
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const menuBtn = document.getElementById("mobileMenuBtn");
    const sidebar = document.getElementById("sidebar");
    if (menuBtn && sidebar) {
      menuBtn.addEventListener("click", () => sidebar.classList.toggle("open"));
    }

    const backdrop = document.getElementById("globalModalBackdrop");
    const closeBtn = document.getElementById("globalModalClose");
    if (closeBtn) closeBtn.addEventListener("click", closeModal);
    if (backdrop) {
      backdrop.addEventListener("click", (e) => {
        if (e.target === backdrop) closeModal();
      });
    }

    document.querySelectorAll("[data-run-scan]").forEach((btn) => {
      btn.addEventListener("click", () => runGlobalScan(btn));
    });
  });

  return {
    showToast,
    escapeHtml,
    apiFetch,
    openModal,
    closeModal,
    confirmAction,
    runGlobalScan,
  };
})();

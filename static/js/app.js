/* SentinelAudit — Frontend Interactions (Strict CSP-safe, zero inline JS) */

(function () {
  "use strict";

  document.addEventListener("DOMContentLoaded", function () {
    // Mobile sidebar toggle
    const sidebar = document.getElementById("sidebar");
    const toggleBtn = document.getElementById("sidebar-toggle");
    if (sidebar && toggleBtn) {
      toggleBtn.addEventListener("click", function () {
        sidebar.classList.toggle("open");
      });
      document.addEventListener("click", function (evt) {
        if (
          sidebar.classList.contains("open") &&
          !sidebar.contains(evt.target) &&
          !toggleBtn.contains(evt.target)
        ) {
          sidebar.classList.remove("open");
        }
      });
    }

    // Dismissible flash alerts
    document.querySelectorAll("[data-dismiss='alert']").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const alertBox = btn.closest(".alert");
        if (alertBox) alertBox.remove();
      });
    });

    // Drag-and-drop file upload zone
    const dropzone = document.getElementById("upload-dropzone");
    const fileInput = document.getElementById("source_file");
    const fileLabel = document.getElementById("selected-file-label");

    function updateFileLabel(fileList) {
      if (!fileLabel) return;
      if (fileList && fileList.length > 0) {
        const f = fileList[0];
        const sizeKb = (f.size / 1024).toFixed(1);
        fileLabel.textContent = "Selected: " + f.name + " (" + sizeKb + " KB)";
      } else {
        fileLabel.textContent = "";
      }
    }

    if (dropzone && fileInput) {
      dropzone.addEventListener("click", function () {
        fileInput.click();
      });
      dropzone.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          fileInput.click();
        }
      });
      fileInput.addEventListener("change", function () {
        updateFileLabel(fileInput.files);
      });
      ["dragenter", "dragover"].forEach(function (evName) {
        dropzone.addEventListener(evName, function (e) {
          e.preventDefault();
          e.stopPropagation();
          dropzone.classList.add("dragover");
        });
      });
      ["dragleave", "drop"].forEach(function (evName) {
        dropzone.addEventListener(evName, function (e) {
          e.preventDefault();
          e.stopPropagation();
          dropzone.classList.remove("dragover");
        });
      });
      dropzone.addEventListener("drop", function (e) {
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
          fileInput.files = e.dataTransfer.files;
          updateFileLabel(fileInput.files);
        }
      });
    }

    // Delete project confirmation modal
    const modal = document.getElementById("delete-modal");
    const modalName = document.getElementById("delete-project-name");
    const modalForm = document.getElementById("delete-project-form");
    const modalCancel = document.getElementById("delete-modal-cancel");

    document.querySelectorAll("[data-delete-url]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        if (!modal || !modalForm || !modalName) return;
        modalForm.setAttribute("action", btn.getAttribute("data-delete-url") || "#");
        modalName.textContent = btn.getAttribute("data-project-name") || "this project";
        modal.classList.add("open");
      });
    });

    if (modal && modalCancel) {
      modalCancel.addEventListener("click", function () {
        modal.classList.remove("open");
      });
      modal.addEventListener("click", function (e) {
        if (e.target === modal) modal.classList.remove("open");
      });
    }

    // Instant feedback button disable on scan submission (prevent duplicate clicks)
    document.querySelectorAll("form[data-disable-on-submit]").forEach(function (form) {
      form.addEventListener("submit", function () {
        const submitBtn = form.querySelector("button[type='submit']");
        if (submitBtn) {
          submitBtn.disabled = true;
          submitBtn.textContent = submitBtn.getAttribute("data-loading-text") || "Working...";
        }
      });
    });

    // Client-side instant search on history / projects tables
    const quickFilter = document.getElementById("table-quick-filter");
    if (quickFilter) {
      const targetId = quickFilter.getAttribute("data-target");
      const table = targetId ? document.getElementById(targetId) : null;
      if (table) {
        quickFilter.addEventListener("input", function () {
          const term = quickFilter.value.trim().toLowerCase();
          table.querySelectorAll("tbody tr").forEach(function (row) {
            const text = (row.textContent || "").toLowerCase();
            row.style.display = !term || text.indexOf(term) !== -1 ? "" : "none";
          });
        });
      }
    }

    // Live scan progress poller (strict CSP-safe, zero inline JS)
    document.querySelectorAll("[data-scan-poll-url]").forEach(function (panel) {
      const url = panel.getAttribute("data-scan-poll-url");
      const bar = panel.querySelector(".progress-fill");
      const stageEl = panel.querySelector("[data-scan-stage]");
      const pctEl = panel.querySelector("[data-scan-pct]");
      const reloadOnDone = panel.getAttribute("data-reload-on-done") === "1";
      if (!url) return;

      const timer = window.setInterval(function () {
        fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } })
          .then(function (resp) {
            if (!resp.ok) throw new Error("status fetch failed");
            return resp.json();
          })
          .then(function (data) {
            const pct = Math.max(0, Math.min(100, Number(data.progress_pct) || 0));
            if (bar) bar.style.width = pct + "%";
            if (pctEl) pctEl.textContent = pct + "%";
            if (stageEl) stageEl.textContent = data.current_stage || data.status || "Running";
            if (data.status && data.status !== "running") {
              window.clearInterval(timer);
              if (reloadOnDone) window.location.reload();
            }
          })
          .catch(function () {
            window.clearInterval(timer);
          });
      }, 900);
    });
  });
})();

(() => {
  "use strict";

  const PORT_SERVICE_MAP = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    8080: "HTTP-Alt",
  };

  const ATTACK_COLORS = {
    BENIGN: "#10b981",
    DoS: "#f43f5e",
    PortScan: "#f59e0b",
    BruteForce: "#06b6d4",
  };

  const state = {
    alerts: [],
    currentRunId: null,
    attackChart: null,
    portsChart: null,
    isBusy: false,
  };

  const dom = {
    activeRunBadge: document.getElementById("activeRunBadge"),
    runSampleBtn: document.getElementById("runSampleBtn"),
    exportReportBtn: document.getElementById("exportReportBtn"),
    resetHistoryBtn: document.getElementById("resetHistoryBtn"),
    statusBanner: document.getElementById("statusBanner"),
    statusBannerText: document.getElementById("statusBannerText"),
    statusCloseBtn: document.getElementById("statusCloseBtn"),
    activeFilename: document.getElementById("activeFilename"),
    dropzone: document.getElementById("dropzone"),
    csvFileInput: document.getElementById("csvFileInput"),
    dropzoneIdle: document.getElementById("dropzoneIdle"),
    browseFileBtn: document.getElementById("browseFileBtn"),
    loadingOverlay: document.getElementById("loadingOverlay"),
    kpiTotalFlows: document.getElementById("kpiTotalFlows"),
    kpiNormalFlows: document.getElementById("kpiNormalFlows"),
    kpiAttackFlows: document.getElementById("kpiAttackFlows"),
    kpiThreatRate: document.getElementById("kpiThreatRate"),
    attackDistributionChart: document.getElementById("attackDistributionChart"),
    topPortsChart: document.getElementById("topPortsChart"),
    protoTcpCount: document.getElementById("protoTcpCount"),
    protoUdpCount: document.getElementById("protoUdpCount"),
    protoOtherCount: document.getElementById("protoOtherCount"),
    alertsCountLabel: document.getElementById("alertsCountLabel"),
    attackFilterSelect: document.getElementById("attackFilterSelect"),
    alertsTableBody: document.getElementById("alertsTableBody"),
    recentRunsList: document.getElementById("recentRunsList"),
  };

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatNumber(num) {
    return Number(num || 0).toLocaleString();
  }

  function formatPortLabel(port) {
    const portNum = Number(port);
    const service = PORT_SERVICE_MAP[portNum];
    return service ? `${portNum} (${service})` : `Port ${portNum}`;
  }

  function showStatus(message, type = "info") {
    dom.statusBanner.className = `status-banner status-${type}`;
    dom.statusBannerText.textContent = message;
  }

  function hideStatus() {
    dom.statusBanner.classList.add("hidden");
  }

  function setLoading(isLoading) {
    state.isBusy = isLoading;
    dom.runSampleBtn.disabled = isLoading;
    dom.resetHistoryBtn.disabled = isLoading;
    dom.browseFileBtn.disabled = isLoading;

    if (isLoading) {
      dom.dropzoneIdle.classList.add("hidden");
      dom.loadingOverlay.classList.remove("hidden");
    } else {
      dom.loadingOverlay.classList.add("hidden");
      dom.dropzoneIdle.classList.remove("hidden");
    }
  }

  function updateKpis(summary = {}) {
    dom.kpiTotalFlows.textContent = formatNumber(summary.total_records);
    dom.kpiNormalFlows.textContent = formatNumber(summary.normal_count);
    dom.kpiAttackFlows.textContent = formatNumber(summary.attack_count);
    const rate = Number(summary.threat_rate || 0).toFixed(2);
    dom.kpiThreatRate.textContent = `${rate}%`;
  }

  function updateProtocolPills(protocolBreakdown = {}) {
    dom.protoTcpCount.textContent = formatNumber(protocolBreakdown.TCP);
    dom.protoUdpCount.textContent = formatNumber(protocolBreakdown.UDP);
    dom.protoOtherCount.textContent = formatNumber(protocolBreakdown.OTHER);
  }

  function renderAttackChart(attackBreakdown = {}) {
    const orderedKeys = ["BENIGN", "DoS", "PortScan", "BruteForce"];
    const extraKeys = Object.keys(attackBreakdown).filter(
      (key) => !orderedKeys.includes(key)
    );
    const labels = [...orderedKeys, ...extraKeys].filter(
      (key) => key in attackBreakdown || orderedKeys.includes(key)
    );
    const values = labels.map((label) => Number(attackBreakdown[label] || 0));
    const colors = labels.map(
      (label) => ATTACK_COLORS[label] || "#818cf8"
    );

    if (state.attackChart) {
      state.attackChart.destroy();
      state.attackChart = null;
    }

    if (typeof window.Chart === "undefined" || !dom.attackDistributionChart) {
      return;
    }

    state.attackChart = new window.Chart(dom.attackDistributionChart, {
      type: "doughnut",
      data: {
        labels,
        datasets: [
          {
            data: values,
            backgroundColor: colors,
            borderColor: "#111827",
            borderWidth: 2,
            hoverOffset: 6,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "64%",
        animation: { duration: 300 },
        plugins: {
          legend: {
            position: "bottom",
            labels: {
              color: "#cbd5e1",
              padding: 16,
              usePointStyle: true,
              pointStyle: "circle",
              font: { size: 12 },
            },
          },
          tooltip: {
            backgroundColor: "#0f172a",
            borderColor: "#334155",
            borderWidth: 1,
            titleColor: "#f8fafc",
            bodyColor: "#cbd5e1",
          },
        },
      },
    });
  }

  function renderPortsChart(topTargetedPorts = []) {
    const labels = topTargetedPorts.map((item) => formatPortLabel(item.port));
    const values = topTargetedPorts.map((item) => Number(item.count || 0));

    if (state.portsChart) {
      state.portsChart.destroy();
      state.portsChart = null;
    }

    if (typeof window.Chart === "undefined" || !dom.topPortsChart) {
      return;
    }

    state.portsChart = new window.Chart(dom.topPortsChart, {
      type: "bar",
      data: {
        labels: labels.length ? labels : ["No Attack Ports"],
        datasets: [
          {
            label: "Attack Flows",
            data: values.length ? values : [0],
            backgroundColor: "rgba(6, 182, 212, 0.78)",
            borderColor: "#06b6d4",
            borderWidth: 1,
            borderRadius: 6,
            maxBarThickness: 44,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 300 },
        scales: {
          x: {
            grid: { display: false },
            ticks: { color: "#94a3b8", font: { size: 11 } },
          },
          y: {
            beginAtZero: true,
            ticks: {
              precision: 0,
              color: "#94a3b8",
              font: { size: 11 },
            },
            grid: { color: "rgba(51, 65, 85, 0.45)" },
          },
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: "#0f172a",
            borderColor: "#334155",
            borderWidth: 1,
            titleColor: "#f8fafc",
            bodyColor: "#cbd5e1",
          },
        },
      },
    });
  }

  function renderAlertsTable() {
    const selectedType = dom.attackFilterSelect.value;
    const filtered =
      selectedType === "ALL"
        ? state.alerts
        : state.alerts.filter((alert) => alert.attack_type === selectedType);

    dom.alertsCountLabel.textContent = String(filtered.length);

    if (!filtered.length) {
      dom.alertsTableBody.innerHTML = `
        <tr>
          <td colspan="8" class="empty-cell">
            No security alerts match the current filter.
          </td>
        </tr>
      `;
      return;
    }

    dom.alertsTableBody.innerHTML = filtered
      .map((alert) => {
        const sev = String(alert.severity || "Medium");
        const sevClass =
          sev.toLowerCase() === "high"
            ? "badge-high"
            : sev.toLowerCase() === "normal"
              ? "badge-normal"
              : "badge-medium";
        const portLabel = formatPortLabel(alert.dst_port);
        const confidence = Number(alert.confidence || 0).toFixed(2);

        return `
          <tr>
            <td class="mono-cell">${escapeHtml(alert.timestamp)}</td>
            <td class="mono-cell">${escapeHtml(alert.src_ip)}</td>
            <td class="mono-cell">${escapeHtml(alert.dst_ip)}</td>
            <td class="mono-cell">${escapeHtml(portLabel)}</td>
            <td><span class="badge badge-proto">${escapeHtml(alert.protocol)}</span></td>
            <td><span class="attack-label">${escapeHtml(alert.attack_type)}</span></td>
            <td><span class="badge ${sevClass}">${escapeHtml(sev)}</span></td>
            <td class="mono-cell">${confidence}%</td>
          </tr>
        `;
      })
      .join("");
  }

  function renderRecentRuns(recentRuns = []) {
    if (!recentRuns.length) {
      dom.recentRunsList.innerHTML =
        '<li class="history-empty">No analysis runs recorded yet.</li>';
      return;
    }

    dom.recentRunsList.innerHTML = recentRuns
      .map((run) => {
        const isActive = Number(run.id) === Number(state.currentRunId);
        const rate = Number(run.threat_rate || 0).toFixed(2);
        return `
          <li class="history-item ${isActive ? "is-active" : ""}">
            <div class="history-top">
              <span class="history-file" title="${escapeHtml(run.filename)}">${escapeHtml(run.filename)}</span>
              <span class="history-id">Run #${escapeHtml(run.id)}</span>
            </div>
            <div class="history-meta">${escapeHtml(run.timestamp)} &bull; ${formatNumber(run.total_records)} flows</div>
            <div class="history-stats">
              <span class="stat-benign">Benign: ${formatNumber(run.normal_count)}</span>
              <span class="stat-attack">Attacks: ${formatNumber(run.attack_count)}</span>
              <span class="stat-rate">Risk: ${rate}%</span>
            </div>
          </li>
        `;
      })
      .join("");
  }

  function applyDashboardPayload(payload) {
    state.currentRunId = payload.run_id ?? null;
    state.alerts = Array.isArray(payload.alerts) ? payload.alerts : [];

    dom.activeRunBadge.textContent = payload.run_id
      ? `Run #${payload.run_id}`
      : "Run #—";
    dom.activeFilename.textContent = payload.filename || "No active dataset";

    updateKpis(payload.summary);
    updateProtocolPills(payload.protocol_breakdown);
    renderAttackChart(payload.attack_breakdown);
    renderPortsChart(payload.top_targeted_ports);
    renderAlertsTable();

    if (Array.isArray(payload.recent_runs)) {
      renderRecentRuns(payload.recent_runs);
    }
  }

  async function fetchDashboardData({ silent = false } = {}) {
    try {
      const response = await fetch("/api/dashboard-data");
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || "Failed to load dashboard data.");
      }
      applyDashboardPayload(data);
      if (!silent) {
        hideStatus();
      }
    } catch (error) {
      showStatus(error.message || "Unable to fetch dashboard telemetry.", "error");
    }
  }

  async function runSampleTraffic() {
    if (state.isBusy) return;
    setLoading(true);
    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ use_sample: true }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || "Sample traffic analysis failed.");
      }
      applyDashboardPayload(data);
      await fetchDashboardData({ silent: true });
      showStatus(
        `Sample traffic analyzed (${formatNumber(data.summary?.total_records)} flows, ${formatNumber(data.summary?.attack_count)} attacks detected).`,
        "success"
      );
    } catch (error) {
      showStatus(error.message || "Error running sample traffic.", "error");
    } finally {
      setLoading(false);
    }
  }

  async function uploadTrafficCsv(file) {
    if (!file || state.isBusy) return;
    if (!file.name.toLowerCase().endsWith(".csv")) {
      showStatus("Please select a valid .csv network traffic file.", "error");
      return;
    }

    setLoading(true);
    const formData = new FormData();
    formData.append("file", file);

    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        body: formData,
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || "CSV traffic analysis failed.");
      }
      applyDashboardPayload(data);
      await fetchDashboardData({ silent: true });
      showStatus(
        `Scan complete for "${data.filename}": ${formatNumber(data.summary?.attack_count)} attacks detected across ${formatNumber(data.summary?.total_records)} flows.`,
        "success"
      );
    } catch (error) {
      showStatus(error.message || "Failed to analyze uploaded CSV.", "error");
    } finally {
      dom.csvFileInput.value = "";
      setLoading(false);
    }
  }

  async function resetHistory() {
    if (state.isBusy) return;
    const confirmed = window.confirm(
      "Clear all SQLite scan history, security alerts, and the exported CSV report?"
    );
    if (!confirmed) return;

    setLoading(true);
    try {
      const response = await fetch("/api/reset-history", { method: "POST" });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || "Failed to reset history.");
      }

      applyDashboardPayload({
        run_id: null,
        filename: "No active dataset",
        summary: {
          total_records: 0,
          normal_count: 0,
          attack_count: 0,
          threat_rate: 0,
        },
        attack_breakdown: {
          BENIGN: 0,
          DoS: 0,
          PortScan: 0,
          BruteForce: 0,
        },
        protocol_breakdown: { TCP: 0, UDP: 0, OTHER: 0 },
        top_targeted_ports: [],
        alerts: [],
        recent_runs: [],
      });
      showStatus(
        data.message || "History cleared. Run Sample Traffic or upload a CSV to start a new scan.",
        "info"
      );
    } catch (error) {
      showStatus(error.message || "Error resetting history.", "error");
    } finally {
      setLoading(false);
    }
  }

  function bindEvents() {
    dom.runSampleBtn.addEventListener("click", runSampleTraffic);
    dom.resetHistoryBtn.addEventListener("click", resetHistory);
    dom.statusCloseBtn.addEventListener("click", hideStatus);
    dom.attackFilterSelect.addEventListener("change", renderAlertsTable);

    dom.browseFileBtn.addEventListener("click", (event) => {
      event.stopPropagation();
      dom.csvFileInput.click();
    });

    dom.dropzone.addEventListener("click", () => {
      if (!state.isBusy) {
        dom.csvFileInput.click();
      }
    });

    dom.dropzone.addEventListener("keydown", (event) => {
      if ((event.key === "Enter" || event.key === " ") && !state.isBusy) {
        event.preventDefault();
        dom.csvFileInput.click();
      }
    });

    dom.csvFileInput.addEventListener("change", (event) => {
      const file = event.target.files?.[0];
      if (file) {
        uploadTrafficCsv(file);
      }
    });

    dom.dropzone.addEventListener("dragover", (event) => {
      event.preventDefault();
      if (!state.isBusy) {
        dom.dropzone.classList.add("drag-over");
      }
    });

    dom.dropzone.addEventListener("dragleave", () => {
      dom.dropzone.classList.remove("drag-over");
    });

    dom.dropzone.addEventListener("drop", (event) => {
      event.preventDefault();
      dom.dropzone.classList.remove("drag-over");
      if (state.isBusy) return;
      const file = event.dataTransfer?.files?.[0];
      if (file) {
        uploadTrafficCsv(file);
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    fetchDashboardData();
  });
})();

(() => {
  "use strict";

  const PORT_SERVICES = {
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

  const CLASS_ORDER = ["BENIGN", "DoS", "PortScan", "BruteForce"];
  const CLASS_LABELS = {
    BENIGN: "Benign",
    DoS: "DoS",
    PortScan: "PortScan",
    BruteForce: "BruteForce",
  };
  const CLASS_COLORS = {
    BENIGN: "var(--benign)",
    DoS: "var(--dos)",
    PortScan: "var(--portscan)",
    BruteForce: "var(--bruteforce)",
  };
  const EMPTY_COPY = "No capture loaded. Run sample traffic or drop a CICIDS CSV.";

  const state = {
    alerts: [],
    currentRunId: null,
    total: 0,
    attackBreakdown: {},
    protocolBreakdown: {},
    topPorts: [],
    sortKey: "time",
    sortDir: "desc",
    isBusy: false,
    loadError: null,
    inferenceMs: null,
    lastRunTime: "—",
  };

  const dom = {
    activeRunBadge: document.getElementById("activeRunBadge"),
    runSampleBtn: document.getElementById("runSampleBtn"),
    exportReportBtn: document.getElementById("exportReportBtn"),
    resetHistoryBtn: document.getElementById("resetHistoryBtn"),
    resetWrap: document.getElementById("resetWrap"),
    resetConfirm: document.getElementById("resetConfirm"),
    resetCancelBtn: document.getElementById("resetCancelBtn"),
    resetConfirmBtn: document.getElementById("resetConfirmBtn"),
    statusBanner: document.getElementById("statusBanner"),
    statusBannerText: document.getElementById("statusBannerText"),
    statusCloseBtn: document.getElementById("statusCloseBtn"),
    activeFilename: document.getElementById("activeFilename"),
    datasetRows: document.getElementById("datasetRows"),
    datasetRun: document.getElementById("datasetRun"),
    dropzone: document.getElementById("dropzone"),
    csvFileInput: document.getElementById("csvFileInput"),
    dropzoneIdle: document.getElementById("dropzoneIdle"),
    browseFileBtn: document.getElementById("browseFileBtn"),
    loadingOverlay: document.getElementById("loadingOverlay"),
    kpiTotalFlows: document.getElementById("kpiTotalFlows"),
    kpiNormalFlows: document.getElementById("kpiNormalFlows"),
    kpiAttackFlows: document.getElementById("kpiAttackFlows"),
    kpiThreatRate: document.getElementById("kpiThreatRate"),
    kpiFlowContext: document.getElementById("kpiFlowContext"),
    classMeter: document.getElementById("classMeter"),
    distributionBar: document.getElementById("distributionBar"),
    distributionLegend: document.getElementById("distributionLegend"),
    distTotal: document.getElementById("distTotal"),
    portsList: document.getElementById("portsList"),
    protoTcpCount: document.getElementById("protoTcpCount"),
    protoUdpCount: document.getElementById("protoUdpCount"),
    protoOtherCount: document.getElementById("protoOtherCount"),
    alertsCountLabel: document.getElementById("alertsCountLabel"),
    attackFilterSelect: document.getElementById("attackFilterSelect"),
    alertsTableBody: document.getElementById("alertsTableBody"),
    recentRunsList: document.getElementById("recentRunsList"),
    contextRun: document.getElementById("contextRun"),
    contextRows: document.getElementById("contextRows"),
    contextLastRun: document.getElementById("contextLastRun"),
    contextInference: document.getElementById("contextInference"),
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

  function classLabel(key) {
    return CLASS_LABELS[key] || key;
  }

  function classColor(key) {
    return CLASS_COLORS[key] || "var(--text-2)";
  }

  function portService(port) {
    return PORT_SERVICES[Number(port)] || "";
  }

  function clockOf(timestamp) {
    const parts = String(timestamp || "").split(" ");
    return parts[1] || parts[0] || "—";
  }

  function emptyNote(text) {
    return `<p class="empty-note">${escapeHtml(text)}</p>`;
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
    [
      dom.runSampleBtn,
      dom.resetHistoryBtn,
      dom.browseFileBtn,
      dom.resetConfirmBtn,
    ].forEach((button) => {
      button.disabled = isLoading;
    });

    if (isLoading) {
      dom.dropzoneIdle.classList.add("hidden");
      dom.loadingOverlay.classList.remove("hidden");
    } else {
      dom.loadingOverlay.classList.add("hidden");
      dom.dropzoneIdle.classList.remove("hidden");
    }
  }

  function classEntries(breakdown = {}) {
    const ordered = CLASS_ORDER.map((key) => ({
      key,
      label: classLabel(key),
      value: Number(breakdown[key] || 0),
      color: classColor(key),
    }));
    const extras = Object.keys(breakdown)
      .filter((key) => !CLASS_ORDER.includes(key))
      .map((key) => ({
        key,
        label: key,
        value: Number(breakdown[key] || 0),
        color: classColor(key),
      }));
    return [...ordered, ...extras];
  }

  function updateSummary(summary = {}) {
    const total = Number(summary.total_records || 0);
    const attacks = Number(summary.attack_count || 0);
    const benign = Number(summary.normal_count || 0);
    const rate = Number(summary.threat_rate || 0);

    state.total = total;

    dom.kpiTotalFlows.textContent = formatNumber(total);
    dom.kpiNormalFlows.textContent = formatNumber(benign);
    dom.kpiAttackFlows.textContent = formatNumber(attacks);
    dom.kpiThreatRate.textContent = `${rate.toFixed(1)}%`;
    const noAttacks = attacks === 0;
    dom.kpiAttackFlows.classList.toggle("is-zero", noAttacks);
    dom.kpiThreatRate.closest(".stat-rate")?.classList.toggle("is-zero", noAttacks);
    dom.kpiFlowContext.textContent = total
      ? `of ${formatNumber(total)} flows`
      : "no capture loaded";
    dom.datasetRows.textContent = total ? `${formatNumber(total)} rows` : "no rows";

    updateExportState();
  }

  function updateExportState() {
    const hasData = state.total > 0;
    dom.exportReportBtn.classList.toggle("is-disabled", !hasData);
    dom.exportReportBtn.setAttribute("aria-disabled", String(!hasData));
    dom.exportReportBtn.title = hasData
      ? "Download the classified CSV"
      : "No report yet — run an analysis first";
  }

  function updateProtocolLine(protocolBreakdown = {}) {
    dom.protoTcpCount.textContent = formatNumber(protocolBreakdown.TCP);
    dom.protoUdpCount.textContent = formatNumber(protocolBreakdown.UDP);
    dom.protoOtherCount.textContent = formatNumber(protocolBreakdown.OTHER);
  }

  function updateContext() {
    dom.contextRun.textContent = state.currentRunId
      ? `#${state.currentRunId}`
      : "—";
    dom.contextRows.textContent = state.total ? formatNumber(state.total) : "—";
    dom.contextLastRun.textContent = state.lastRunTime || "—";
    dom.contextInference.textContent =
      state.inferenceMs != null ? `${formatNumber(state.inferenceMs)} ms` : "—";
  }

  function renderClassMeter(entries, total) {
    if (!total) {
      dom.classMeter.innerHTML = "";
      return;
    }

    dom.classMeter.innerHTML = entries
      .filter((entry) => entry.value > 0)
      .map(
        (entry) =>
          `<span class="class-meter-seg" style="flex-grow:${entry.value};background:${entry.color}"></span>`
      )
      .join("");
  }

  function renderDistribution(breakdown = {}) {
    const entries = classEntries(breakdown);
    const total = entries.reduce((sum, entry) => sum + entry.value, 0);

    renderClassMeter(entries, total);
    dom.distTotal.textContent = total
      ? `${formatNumber(total)} flows`
      : "no flows";

    if (!total) {
      dom.distributionBar.hidden = true;
      dom.distributionBar.innerHTML = "";
      dom.distributionBar.setAttribute("aria-label", EMPTY_COPY);
      dom.distributionLegend.innerHTML = `<li class="empty-note">${escapeHtml(EMPTY_COPY)}</li>`;
      return;
    }

    dom.distributionBar.hidden = false;
    dom.distributionBar.innerHTML = entries
      .filter((entry) => entry.value > 0)
      .map(
        (entry) =>
          `<span class="dist-seg" style="flex-grow:${entry.value};background:${entry.color}" title="${escapeHtml(entry.label)}: ${formatNumber(entry.value)}"></span>`
      )
      .join("");

    dom.distributionBar.setAttribute(
      "aria-label",
      `Traffic classes: ${entries
        .map((entry) => `${entry.label} ${formatNumber(entry.value)}`)
        .join(", ")}`
    );

    dom.distributionLegend.innerHTML = entries
      .map((entry) => {
        const share = total ? ((entry.value / total) * 100).toFixed(1) : "0.0";
        return `
          <li class="class-row">
            <span class="dot" style="background:${entry.color}" aria-hidden="true"></span>
            <span class="class-name">${escapeHtml(entry.label)}</span>
            <span class="class-count">${formatNumber(entry.value)}</span>
            <span class="class-share">${share}%</span>
          </li>
        `;
      })
      .join("");
  }

  function renderPorts() {
    const topPorts = state.topPorts;

    if (!topPorts.length) {
      dom.portsList.removeAttribute("aria-label");
      dom.portsList.innerHTML = emptyNote(
        state.total ? "No attack ports in this run." : EMPTY_COPY
      );
      return;
    }

    const classesByPort = new Map();
    state.alerts.forEach((alert) => {
      if (alert.attack_type === "BENIGN") return;
      const port = Number(alert.dst_port);
      if (!classesByPort.has(port)) {
        classesByPort.set(port, {});
      }
      const counts = classesByPort.get(port);
      counts[alert.attack_type] = (counts[alert.attack_type] || 0) + 1;
    });

    const max = Number(topPorts[0].count || 1);

    dom.portsList.innerHTML = topPorts
      .map((item) => {
        const port = Number(item.port);
        const count = Number(item.count || 0);
        const width = Math.max(2, (count / max) * 100);
        const service = portService(port);
        const counts = classesByPort.get(port) || {};
        const segments = CLASS_ORDER.filter((key) => counts[key])
          .map(
            (key) =>
              `<span class="port-seg" style="flex-grow:${counts[key]};background:${classColor(key)}"></span>`
          )
          .join("");
        const breakdown = CLASS_ORDER.filter((key) => counts[key])
          .map((key) => `${classLabel(key)} ${counts[key]}`)
          .join(", ");

        return `
          <div class="port-row">
            <span class="port-label">${port}${service ? `<span class="port-service">${escapeHtml(service)}</span>` : ""}</span>
            <div class="port-track" title="${escapeHtml(breakdown || "attack traffic")}">
              <div class="port-bar" style="width:${width}%">
                ${segments || '<span class="port-seg" style="flex-grow:1;background:var(--dos)"></span>'}
              </div>
            </div>
            <span class="port-count">${formatNumber(count)}</span>
          </div>
        `;
      })
      .join("");

    dom.portsList.setAttribute(
      "aria-label",
      `Target ports: ${topPorts
        .map((item) => `${item.port} (${formatNumber(item.count)})`)
        .join(", ")}`
    );
  }

  function sortAlerts(alerts) {
    const direction = state.sortDir === "asc" ? 1 : -1;
    const key = state.sortKey;

    return [...alerts].sort((a, b) => {
      let aValue;
      let bValue;

      if (key === "port") {
        aValue = Number(a.dst_port || 0);
        bValue = Number(b.dst_port || 0);
      } else if (key === "class") {
        aValue = String(a.attack_type || "").toLowerCase();
        bValue = String(b.attack_type || "").toLowerCase();
      } else if (key === "confidence") {
        aValue = Number(a.confidence || 0);
        bValue = Number(b.confidence || 0);
      } else {
        aValue = String(a.timestamp || "");
        bValue = String(b.timestamp || "");
      }

      let result = 0;
      if (aValue < bValue) result = -1;
      else if (aValue > bValue) result = 1;

      if (result === 0) {
        return Number(b.id || 0) - Number(a.id || 0);
      }
      return result * direction;
    });
  }

  function updateSortHeaders() {
    document.querySelectorAll("th[data-sort]").forEach((th) => {
      if (th.dataset.sort === state.sortKey) {
        th.setAttribute(
          "aria-sort",
          state.sortDir === "asc" ? "ascending" : "descending"
        );
      } else {
        th.removeAttribute("aria-sort");
      }
    });
  }

  function renderAlertsTable() {
    updateSortHeaders();

    const selectedType = dom.attackFilterSelect.value;
    const filtered =
      selectedType === "ALL"
        ? state.alerts
        : state.alerts.filter((alert) => alert.attack_type === selectedType);

    dom.alertsCountLabel.textContent = String(filtered.length);

    if (state.loadError) {
      dom.alertsTableBody.innerHTML = `
        <tr>
          <td colspan="7" class="empty-cell">Could not load detections. ${escapeHtml(state.loadError)}</td>
        </tr>
      `;
      return;
    }

    if (!filtered.length) {
      let message = "No attacks detected in this run.";
      if (state.total === 0) {
        message = EMPTY_COPY;
      } else if (state.alerts.length) {
        message = "No detections match this filter.";
      }
      dom.alertsTableBody.innerHTML = `
        <tr>
          <td colspan="7" class="empty-cell">${escapeHtml(message)}</td>
        </tr>
      `;
      return;
    }

    dom.alertsTableBody.innerHTML = sortAlerts(filtered)
      .map((alert) => {
        const severity = String(alert.severity || "Medium");
        const severityClass =
          severity.toLowerCase() === "high"
            ? "is-high"
            : severity.toLowerCase() === "normal"
              ? "is-normal"
              : "is-medium";
        const confidence = Number(alert.confidence || 0).toFixed(2);
        const color = classColor(alert.attack_type);
        const service = portService(alert.dst_port);

        return `
          <tr>
            <td class="mono cell-time" title="${escapeHtml(alert.timestamp)}">
              <span class="cell-flow-id">#${escapeHtml(alert.id)}</span> <span class="cell-clock">${escapeHtml(clockOf(alert.timestamp))}</span>
            </td>
            <td class="mono cell-flow">
              <span>${escapeHtml(alert.src_ip)}</span>
              <span class="arrow" aria-hidden="true">→</span>
              <span>${escapeHtml(alert.dst_ip)}</span>
            </td>
            <td class="mono" title="${escapeHtml(service || "unknown service")}">${escapeHtml(alert.dst_port)}</td>
            <td class="mono cell-proto">${escapeHtml(alert.protocol)}</td>
            <td>
              <span class="class-tag">
                <span class="dot" style="background:${color}" aria-hidden="true"></span>
                ${escapeHtml(classLabel(alert.attack_type))}
              </span>
            </td>
            <td class="mono cell-conf">${confidence}%</td>
            <td class="cell-sev ${severityClass}">${escapeHtml(severity.toLowerCase())}</td>
          </tr>
        `;
      })
      .join("");
  }

  function renderRecentRuns(recentRuns = []) {
    if (!recentRuns.length) {
      dom.recentRunsList.innerHTML = '<li class="empty-note">No runs recorded.</li>';
      return;
    }

    dom.recentRunsList.innerHTML = recentRuns
      .map((run) => {
        const isActive = Number(run.id) === Number(state.currentRunId);
        const rate = Math.round(Number(run.threat_rate || 0));
        return `
          <li class="run-item ${isActive ? "is-active" : ""}">
            <div class="run-top">
              <code class="run-file" title="${escapeHtml(run.filename)}">${escapeHtml(run.filename)}</code>
              <span class="run-id">#${escapeHtml(run.id)}</span>
            </div>
            <div class="run-meta">${escapeHtml(run.timestamp)}</div>
            <div class="run-stats">
              <span>${formatNumber(run.total_records)} flows</span>
              <span class="benign">${formatNumber(run.normal_count)} benign</span>
              <span class="attacks">${formatNumber(run.attack_count)} attacks</span>
              <span>${rate}%</span>
            </div>
          </li>
        `;
      })
      .join("");
  }

  function renderUnavailable(message) {
    dom.distributionBar.hidden = true;
    dom.distributionBar.innerHTML = "";
    dom.distTotal.textContent = "—";
    dom.distributionLegend.innerHTML = `<li class="empty-note">${escapeHtml(message)}</li>`;
    dom.portsList.removeAttribute("aria-label");
    dom.portsList.innerHTML = emptyNote(message);
    updateProtocolLine({});
    dom.recentRunsList.innerHTML = `<li class="empty-note">${escapeHtml(message)}</li>`;
    renderAlertsTable();
  }

  function applyDashboardPayload(payload) {
    state.currentRunId = payload.run_id ?? null;
    state.alerts = Array.isArray(payload.alerts) ? payload.alerts : [];
    state.attackBreakdown = payload.attack_breakdown || {};
    state.protocolBreakdown = payload.protocol_breakdown || {};
    state.topPorts = Array.isArray(payload.top_targeted_ports)
      ? payload.top_targeted_ports
      : [];
    state.loadError = null;

    dom.activeRunBadge.textContent = state.currentRunId
      ? `run #${state.currentRunId}`
      : "run #—";
    dom.datasetRun.textContent = state.currentRunId
      ? `run #${state.currentRunId}`
      : "run #—";
    dom.activeFilename.textContent = payload.filename || "no dataset";

    updateSummary(payload.summary);
    updateProtocolLine(state.protocolBreakdown);
    renderDistribution(state.attackBreakdown);
    renderPorts();
    renderAlertsTable();

    if (Array.isArray(payload.recent_runs)) {
      state.lastRunTime = payload.recent_runs[0]?.timestamp || "—";
      renderRecentRuns(payload.recent_runs);
    }

    updateContext();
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
      if (silent) {
        return;
      }
      state.loadError = error.message || "Unable to fetch dashboard data.";
      state.total = 0;
      updateExportState();
      renderUnavailable("Could not load capture data.");
      showStatus(state.loadError, "error");
    }
  }

  async function runSampleTraffic() {
    if (state.isBusy) return;
    setLoading(true);
    const startedAt = performance.now();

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

      state.inferenceMs = Math.round(performance.now() - startedAt);
      applyDashboardPayload(data);
      await fetchDashboardData({ silent: true });
      showStatus(
        `Analyzed ${formatNumber(data.summary?.total_records)} flows · ${formatNumber(data.summary?.attack_count)} attacks.`,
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
    const startedAt = performance.now();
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

      state.inferenceMs = Math.round(performance.now() - startedAt);
      applyDashboardPayload(data);
      await fetchDashboardData({ silent: true });
      showStatus(
        `Analyzed ${data.filename} · ${formatNumber(data.summary?.attack_count)} attacks in ${formatNumber(data.summary?.total_records)} flows.`,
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
    closeResetConfirm();
    setLoading(true);

    try {
      const response = await fetch("/api/reset-history", { method: "POST" });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || "Failed to reset history.");
      }

      state.inferenceMs = null;
      state.lastRunTime = "—";
      applyDashboardPayload({
        run_id: null,
        filename: "no dataset",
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
      showStatus("History cleared. Run sample traffic or upload a CSV.", "info");
    } catch (error) {
      showStatus(error.message || "Error resetting history.", "error");
    } finally {
      setLoading(false);
    }
  }

  function openResetConfirm() {
    dom.resetConfirm.classList.remove("hidden");
    dom.resetHistoryBtn.setAttribute("aria-expanded", "true");
    dom.resetCancelBtn.focus();
  }

  function closeResetConfirm({ restoreFocus = false } = {}) {
    if (dom.resetConfirm.classList.contains("hidden")) return;
    dom.resetConfirm.classList.add("hidden");
    dom.resetHistoryBtn.setAttribute("aria-expanded", "false");
    if (restoreFocus) {
      dom.resetHistoryBtn.focus();
    }
  }

  function bindEvents() {
    dom.runSampleBtn.addEventListener("click", runSampleTraffic);
    dom.statusCloseBtn.addEventListener("click", hideStatus);
    dom.attackFilterSelect.addEventListener("change", renderAlertsTable);

    dom.resetHistoryBtn.addEventListener("click", openResetConfirm);
    dom.resetCancelBtn.addEventListener("click", () =>
      closeResetConfirm({ restoreFocus: true })
    );
    dom.resetConfirmBtn.addEventListener("click", resetHistory);
    dom.resetConfirm.addEventListener("click", (event) => event.stopPropagation());
    document.addEventListener("click", (event) => {
      if (!dom.resetWrap.contains(event.target)) {
        closeResetConfirm();
      }
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        closeResetConfirm({ restoreFocus: true });
      }
    });

    dom.exportReportBtn.addEventListener("click", (event) => {
      if (state.total === 0) {
        event.preventDefault();
        showStatus("No report yet. Run sample traffic or upload a CSV.", "info");
      }
    });

    dom.browseFileBtn.addEventListener("click", () => {
      dom.csvFileInput.click();
    });

    dom.csvFileInput.addEventListener("change", (event) => {
      const file = event.target.files?.[0];
      if (file) {
        uploadTrafficCsv(file);
      }
    });

    document.querySelectorAll(".sort-btn").forEach((button) => {
      button.addEventListener("click", () => {
        const header = button.closest("th");
        const key = header?.dataset.sort;
        if (!key) return;

        if (state.sortKey === key) {
          state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
        } else {
          state.sortKey = key;
          state.sortDir = key === "time" ? "desc" : "asc";
        }
        renderAlertsTable();
      });
    });

    let dragDepth = 0;

    dom.dropzone.addEventListener("dragenter", (event) => {
      event.preventDefault();
      if (state.isBusy) return;
      dragDepth += 1;
      dom.dropzone.classList.add("is-dragover");
    });

    dom.dropzone.addEventListener("dragover", (event) => {
      event.preventDefault();
    });

    dom.dropzone.addEventListener("dragleave", () => {
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) {
        dom.dropzone.classList.remove("is-dragover");
      }
    });

    dom.dropzone.addEventListener("drop", (event) => {
      event.preventDefault();
      dragDepth = 0;
      dom.dropzone.classList.remove("is-dragover");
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

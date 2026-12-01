/**
 * DEFENSE-SOC: Client-Side Dashboard Controller & Interactivity
 * Handles API calls, dynamic table rendering, action buttons, modals, and toasts.
 */

// ------------------------------------------------------------------------------
// Toast Notification System
// ------------------------------------------------------------------------------
function showToast(message, type = "info") {
    const container = document.getElementById("toast-container");
    if (!container) return;

    const toast = document.createElement("div");
    toast.className = `soc-toast toast-${type}`;
    let icon = "ℹ️";
    if (type === "success") icon = "✅";
    if (type === "error") icon = "❌";
    if (type === "warning") icon = "⚠️";

    toast.innerHTML = `<span class="toast-icon">${icon}</span><span class="toast-msg">${message}</span>`;
    container.appendChild(toast);

    setTimeout(() => {
        toast.style.opacity = "0";
        toast.style.transform = "translateX(100%)";
        setTimeout(() => toast.remove(), 300);
    }, 4000);
}

// ------------------------------------------------------------------------------
// Modal Controller
// ------------------------------------------------------------------------------
function openModal(title, contentText) {
    const modal = document.getElementById("soc-modal");
    const mTitle = document.getElementById("modal-title");
    const mContent = document.getElementById("modal-content");
    if (modal && mTitle && mContent) {
        mTitle.textContent = title;
        mContent.textContent = contentText;
        modal.style.display = "flex";
    }
}

function closeModal() {
    const modal = document.getElementById("soc-modal");
    if (modal) modal.style.display = "none";
}

// Close modal when clicking outside of card
window.addEventListener("click", function(e) {
    const modal = document.getElementById("soc-modal");
    if (e.target === modal) closeModal();
});

// ------------------------------------------------------------------------------
// Global Action Button Listeners
// ------------------------------------------------------------------------------
document.addEventListener("DOMContentLoaded", function() {
    // 1. Refresh Button
    const btnRefresh = document.getElementById("btn-refresh");
    if (btnRefresh) {
        btnRefresh.addEventListener("click", function() {
            showToast("Refreshing metrics from disk...", "info");
            setTimeout(() => window.location.reload(), 400);
        });
    }

    // 2. Ingest Samples Button
    const btnParseSamples = document.getElementById("btn-parse-samples");
    if (btnParseSamples) {
        btnParseSamples.addEventListener("click", async function() {
            btnParseSamples.disabled = true;
            btnParseSamples.innerHTML = `<span class="btn-icon">⏳</span> Parsing...`;
            showToast("Running Bash log ingestion parser...", "info");

            try {
                const res = await fetch("/api/actions/parse-all", { method: "POST" });
                const json = await res.json();
                if (json.success) {
                    showToast(json.message, "success");
                    setTimeout(() => window.location.reload(), 800);
                } else {
                    showToast(json.message || "Log parsing failed", "error");
                }
            } catch (err) {
                showToast("Server request failed: " + err, "error");
            } finally {
                btnParseSamples.disabled = false;
                btnParseSamples.innerHTML = `<span class="btn-icon">📥</span> Ingest Samples`;
            }
        });
    }

    // 3. Run Tests Button
    const btnRunTests = document.getElementById("btn-run-tests");
    if (btnRunTests) {
        btnRunTests.addEventListener("click", async function() {
            btnRunTests.disabled = true;
            btnRunTests.innerHTML = `<span class="btn-icon">⏳</span> Testing...`;
            showToast("Executing automated test suite (15 test cases)...", "info");

            try {
                const res = await fetch("/api/actions/run-tests", { method: "POST" });
                const json = await res.json();
                openModal("Automated Test Suite Output (15/15 Tests)", json.output || "No output returned.");
                if (json.success) {
                    showToast("All automated tests completed successfully (100% Pass Rate)!", "success");
                } else {
                    showToast("Test suite encountered errors.", "error");
                }
            } catch (err) {
                showToast("Test execution failed: " + err, "error");
            } finally {
                btnRunTests.disabled = false;
                btnRunTests.innerHTML = `<span class="btn-icon">🧪</span> Run Tests`;
            }
        });
    }

    // 4. Generate Report Button (Header & Reports Page)
    const handleGenReport = async function(btn) {
        btn.disabled = true;
        const origHTML = btn.innerHTML;
        btn.innerHTML = `<span class="btn-icon">⏳</span> Generating...`;
        showToast("Generating timestamped TXT and CSV audit reports...", "info");

        try {
            const res = await fetch("/api/actions/generate-report", { method: "POST" });
            const json = await res.json();
            if (json.success) {
                showToast("Audit reports generated in reports/ directory!", "success");
                setTimeout(() => {
                    if (window.location.pathname.includes("/reports")) {
                        window.location.reload();
                    }
                }, 800);
            } else {
                showToast(json.message || "Report generation failed", "error");
            }
        } catch (err) {
            showToast("Report generation request error: " + err, "error");
        } finally {
            btn.disabled = false;
            btn.innerHTML = origHTML;
        }
    };

    const btnGenReport = document.getElementById("btn-gen-report");
    if (btnGenReport) {
        btnGenReport.addEventListener("click", () => handleGenReport(btnGenReport));
    }
    const btnGenReportPage = document.getElementById("btn-gen-report-page");
    if (btnGenReportPage) {
        btnGenReportPage.addEventListener("click", () => handleGenReport(btnGenReportPage));
    }
});

// ------------------------------------------------------------------------------
// Page 1: Dashboard Overview Initializer
// ------------------------------------------------------------------------------
async function initDashboardOverview() {
    renderDashboardCharts();

    // Load recent suspicious alerts
    const alertsContainer = document.getElementById("dashboard-alerts-container");
    if (!alertsContainer) return;

    try {
        const res = await fetch("/api/suspicious");
        const json = await res.json();

        if (!json.sources || json.sources.length === 0) {
            alertsContainer.innerHTML = `<div class="loading-placeholder">No active suspicious sources exceeding detection threshold. System is clean.</div>`;
            return;
        }

        let html = "";
        json.sources.forEach(src => {
            const botBadge = src.bot_analysis ? src.bot_analysis.confidence_badge : "LOW";
            const botText = src.bot_analysis ? src.bot_analysis.confidence_level : "Low Confidence";

            html += `
                <div class="suspicious-card ${src.risk_level === 'HIGH' ? 'high-border' : 'med-border'}" style="margin-bottom: 12px;">
                    <div class="s-card-header">
                        <div>
                            <span class="s-ip">${src.ip}</span>
                            <span class="pill pill-${src.services[0].toLowerCase()}">${src.services.join(', ')}</span>
                        </div>
                        <div>
                            <span class="pill pill-${src.risk_level.toLowerCase()}">${src.risk_level} RISK</span>
                            <span class="pill pill-${botBadge.toLowerCase()}">${botText}</span>
                        </div>
                    </div>
                    <div class="s-card-meta">
                        <span>Failed Attempts: <strong style="color: #f87171;">${src.fail_count}</strong></span>
                        <span>Active Window: <strong>${src.span_seconds}s</strong></span>
                        <span>Threat Score: <strong>${src.risk_score}/100</strong></span>
                    </div>
                    <div class="verdict-box">${src.risk_explanation}</div>
                </div>
            `;
        });
        alertsContainer.innerHTML = html;
    } catch (err) {
        alertsContainer.innerHTML = `<div class="loading-placeholder">Error loading security alerts: ${err}</div>`;
    }
}

// ------------------------------------------------------------------------------
// Page 2: Live Monitoring Table & Filtering
// ------------------------------------------------------------------------------
let monitoringDebounceTimer = null;

async function fetchAndRenderEvents() {
    const tbody = document.getElementById("events-tbody");
    const countDisplay = document.getElementById("displayed-count");
    if (!tbody) return;

    const service = document.getElementById("filter-service").value;
    const status = document.getElementById("filter-status").value;
    const risk = document.getElementById("filter-risk").value;
    const search = document.getElementById("filter-search").value;

    const params = new URLSearchParams();
    if (service) params.set("service", service);
    if (status) params.set("status", status);
    if (risk) params.set("risk", risk);
    if (search) params.set("search", search);

    try {
        const res = await fetch(`/api/events?${params.toString()}`);
        const data = await res.json();

        if (countDisplay) countDisplay.textContent = data.total;
        const totalCountDisplay = document.getElementById("total-count");
        if (totalCountDisplay && data.grand_total !== undefined) {
            totalCountDisplay.textContent = data.grand_total;
        }

        if (!data.events || data.events.length === 0) {
            tbody.innerHTML = `<tr><td colspan="8" class="text-center loading-cell">No authentication events matched the filter criteria.</td></tr>`;
            return;
        }

        let rowsHtml = "";
        data.events.forEach(e => {
            const statusClass = e.status === "SUCCESS" ? "pill-success" : "pill-danger";
            const srvClass = e.service === "SSH" ? "pill-ssh" : "pill-telnet";
            let riskClass = "pill-low";
            if (e.risk === "HIGH") riskClass = "pill-high";
            if (e.risk === "MEDIUM") riskClass = "pill-med";

            rowsHtml += `
                <tr>
                    <td style="font-family: var(--font-mono);">${e.timestamp}</td>
                    <td><span class="pill ${srvClass}">${e.service}</span></td>
                    <td><strong>${e.username}</strong></td>
                    <td style="font-family: var(--font-mono); color: #f8fafc;">${e.ip}</td>
                    <td style="color: var(--text-muted);">${e.port}</td>
                    <td><span class="pill ${statusClass}">${e.status}</span></td>
                    <td><span class="pill ${riskClass}">${e.risk}</span></td>
                    <td>${e.details}</td>
                </tr>
            `;
        });
        tbody.innerHTML = rowsHtml;
    } catch (err) {
        tbody.innerHTML = `<tr><td colspan="8" class="text-center loading-cell">Error loading event stream: ${err}</td></tr>`;
    }
}

function initMonitoringPage() {
    fetchAndRenderEvents();

    const searchInput = document.getElementById("filter-search");
    if (searchInput) {
        searchInput.addEventListener("input", function() {
            clearTimeout(monitoringDebounceTimer);
            monitoringDebounceTimer = setTimeout(fetchAndRenderEvents, 250);
        });
    }

    ["filter-service", "filter-status", "filter-risk"].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.addEventListener("change", fetchAndRenderEvents);
    });

    const btnReset = document.getElementById("btn-reset-filters");
    if (btnReset) {
        btnReset.addEventListener("click", function() {
            document.getElementById("filter-service").value = "";
            document.getElementById("filter-status").value = "";
            document.getElementById("filter-risk").value = "";
            document.getElementById("filter-search").value = "";
            fetchAndRenderEvents();
        });
    }
}

// ------------------------------------------------------------------------------
// Page 3: Suspicious Activity & Bot Analysis
// ------------------------------------------------------------------------------
async function initSuspiciousPage() {
    const container = document.getElementById("suspicious-container");
    if (!container) return;

    try {
        const res = await fetch("/api/suspicious");
        const json = await res.json();

        if (!json.sources || json.sources.length === 0) {
            container.innerHTML = `<div class="loading-placeholder">No suspicious authentication activity detected. All source IPs are below threshold.</div>`;
            return;
        }

        let html = "";
        json.sources.forEach(src => {
            const bot = src.bot_analysis;
            const borderClass = src.risk_level === "HIGH" ? "high-border" : "med-border";

            let heuristicsHtml = "";
            if (bot && bot.indicators) {
                const ind = bot.indicators;
                heuristicsHtml = `
                    <div class="h-item">
                        <span>1. Rapid Retries (&le; 2s):</span>
                        <span class="h-status ${ind.rapid_retries.triggered ? 'h-triggered' : 'h-cleared'}">
                            ${ind.rapid_retries.triggered ? 'TRIGGERED' : 'CLEARED'}
                        </span>
                    </div>
                    <div style="font-size: 10px; color: var(--text-muted); margin-bottom: 4px;">&rarr; ${ind.rapid_retries.evidence}</div>

                    <div class="h-item">
                        <span>2. High-Frequency Burst:</span>
                        <span class="h-status ${ind.high_frequency.triggered ? 'h-triggered' : 'h-cleared'}">
                            ${ind.high_frequency.triggered ? 'TRIGGERED' : 'CLEARED'}
                        </span>
                    </div>
                    <div style="font-size: 10px; color: var(--text-muted); margin-bottom: 4px;">&rarr; ${ind.high_frequency.evidence}</div>

                    <div class="h-item">
                        <span>3. Uniform Timing Jitter:</span>
                        <span class="h-status ${ind.uniform_timing.triggered ? 'h-triggered' : 'h-cleared'}">
                            ${ind.uniform_timing.triggered ? 'TRIGGERED' : 'CLEARED'}
                        </span>
                    </div>
                    <div style="font-size: 10px; color: var(--text-muted); margin-bottom: 4px;">&rarr; ${ind.uniform_timing.evidence}</div>

                    <div class="h-item">
                        <span>4. Username Spraying:</span>
                        <span class="h-status ${ind.username_spraying.triggered ? 'h-triggered' : 'h-cleared'}">
                            ${ind.username_spraying.triggered ? 'TRIGGERED' : 'CLEARED'}
                        </span>
                    </div>
                    <div style="font-size: 10px; color: var(--text-muted);">&rarr; ${ind.username_spraying.evidence}</div>
                `;
            }

            html += `
                <div class="suspicious-card ${borderClass}">
                    <div class="s-card-header">
                        <div>
                            <span class="s-ip">${src.ip}</span>
                            <span class="pill pill-ssh">${src.services.join(', ')}</span>
                        </div>
                        <div style="display: flex; gap: 6px;">
                            <span class="pill pill-${src.risk_level.toLowerCase()}">${src.risk_level} RISK</span>
                            <span class="pill pill-high">${src.risk_score}/100</span>
                        </div>
                    </div>

                    <div class="s-card-meta">
                        <span>Failed Count: <strong style="color: #f87171;">${src.fail_count}</strong></span>
                        <span>Active Span: <strong>${src.span_seconds}s</strong></span>
                        <span>Bot Confidence: <strong style="color: var(--accent-cyan);">${bot ? bot.confidence_level : 'N/A'}</strong></span>
                    </div>

                    <div class="heuristics-box">
                        <h5>HEURISTIC ATTACK VECTORS EVALUATION</h5>
                        <div class="heuristics-list">
                            ${heuristicsHtml}
                        </div>
                    </div>

                    <div class="verdict-box">
                        <strong>Threat Assessment:</strong> ${bot ? bot.verdict : src.risk_explanation}
                    </div>

                    <div style="display: flex; justify-content: flex-end; margin-top: 6px;">
                        <a href="/timeline?ip=${encodeURIComponent(src.ip)}" class="btn btn-secondary btn-sm">
                            ⏱️ View Faculty Timestamp Timeline &rarr;
                        </a>
                    </div>
                </div>
            `;
        });
        container.innerHTML = html;
    } catch (err) {
        container.innerHTML = `<div class="loading-placeholder">Error loading suspicious sources: ${err}</div>`;
    }
}

// ------------------------------------------------------------------------------
// Page 4: Faculty Timestamp Timeline Analysis
// ------------------------------------------------------------------------------
async function fetchTimelineForIp(targetIp) {
    if (!targetIp) return;

    const tbody = document.getElementById("timeline-tbody");
    if (!tbody) return;

    tbody.innerHTML = `<tr><td colspan="5" class="text-center loading-cell">Computing consecutive timestamp differences for ${targetIp}...</td></tr>`;

    try {
        const res = await fetch(`/api/timeline/${encodeURIComponent(targetIp)}`);
        const data = await res.json();

        if (data.error || !data.attempts || data.attempts.length === 0) {
            tbody.innerHTML = `<tr><td colspan="5" class="text-center loading-cell">${data.error || "No attempt timeline available for this source."}</td></tr>`;
            ["t-total-attempts", "t-intervals", "t-min-gap", "t-max-gap", "t-avg-gap", "t-rapid-cnt", "t-std-dev"].forEach(id => {
                const el = document.getElementById(id);
                if (el) el.textContent = "-";
            });
            const banner = document.getElementById("timeline-pattern-banner");
            if (banner) banner.style.display = "none";
            return;
        }

        // Update Summary Metric Cards
        document.getElementById("t-total-attempts").textContent = data.total_attempts;
        document.getElementById("t-intervals").textContent = data.intervals;
        document.getElementById("t-min-gap").textContent = `${data.min_gap}s`;
        document.getElementById("t-max-gap").textContent = `${data.max_gap}s`;
        document.getElementById("t-avg-gap").textContent = `${data.avg_gap}s`;
        document.getElementById("t-rapid-cnt").textContent = `${data.rapid_count} / ${data.intervals}`;
        document.getElementById("t-std-dev").textContent = `${data.std_dev}s`;

        // Update Pattern Verdict Banner
        const banner = document.getElementById("timeline-pattern-banner");
        const vTitle = document.getElementById("pattern-verdict");
        const vDesc = document.getElementById("pattern-desc");
        if (banner && vTitle && vDesc) {
            banner.style.display = "flex";
            if (data.is_uniform) {
                banner.style.borderColor = "rgba(239, 68, 68, 0.4)";
                banner.style.background = "rgba(239, 68, 68, 0.12)";
                vTitle.textContent = "UNIFORM MACHINE TIMING DETECTED";
                vDesc.textContent = `Standard deviation of gap timing is ${data.std_dev}s (<= 1.0s), confirming an automated scripted brute-force loop.`;
            } else {
                banner.style.borderColor = "rgba(0, 240, 255, 0.4)";
                banner.style.background = "rgba(0, 240, 255, 0.08)";
                vTitle.textContent = "VARIABLE / HUMAN-LIKE JITTER";
                vDesc.textContent = `Timing variance is ${data.std_dev}s, showing irregular delay consistent with human typing or non-uniform client retries.`;
            }
        }

        // Render Timeline Table
        let rowsHtml = "";
        data.attempts.forEach(row => {
            const rapidClass = row.is_rapid ? "rapid-row" : "";
            const gapBadge = row.is_rapid
                ? `<span class="pill pill-danger" style="font-size: 11px;">${row.gap_seconds}s (RAPID &le;2s)</span>`
                : `<span class="pill pill-low" style="font-size: 11px;">${row.gap_seconds}s</span>`;

            rowsHtml += `
                <tr class="${rapidClass}">
                    <td style="font-weight: 700;">Attempt ${row.attempt_num}</td>
                    <td style="font-family: var(--font-mono); color: #f8fafc;">${row.current_time}</td>
                    <td style="font-family: var(--font-mono); color: var(--text-muted);">${row.previous_time}</td>
                    <td>${gapBadge}</td>
                    <td style="color: ${row.is_rapid ? '#f87171' : 'var(--text-secondary)'}; font-weight: ${row.is_rapid ? '700' : '500'};">
                        ${row.observation}
                    </td>
                </tr>
            `;
        });
        tbody.innerHTML = rowsHtml;
    } catch (err) {
        tbody.innerHTML = `<tr><td colspan="5" class="text-center loading-cell">Error loading timeline: ${err}</td></tr>`;
    }
}

async function initTimelinePage(initialTargetIp) {
    const select = document.getElementById("timeline-ip-select");
    if (!select) return;

    try {
        const res = await fetch("/api/suspicious");
        const json = await res.json();

        select.innerHTML = "";
        if (json.sources && json.sources.length > 0) {
            json.sources.forEach(src => {
                const opt = document.createElement("option");
                opt.value = src.ip;
                opt.textContent = `${src.ip} (${src.fail_count} failed attempts, ${src.risk_level} Risk)`;
                select.appendChild(opt);
            });

            // Set initial IP from URL parameter or top attacking IP
            let activeIp = initialTargetIp;
            if (!activeIp || !json.sources.some(s => s.ip === activeIp)) {
                activeIp = json.sources[0].ip;
            }
            select.value = activeIp;
            fetchTimelineForIp(activeIp);
        } else {
            select.innerHTML = `<option value="">No attacking IPs with failed attempts recorded</option>`;
        }

        select.addEventListener("change", function() {
            if (this.value) fetchTimelineForIp(this.value);
        });
    } catch (err) {
        select.innerHTML = `<option value="">Error loading IP list</option>`;
    }
}

// ------------------------------------------------------------------------------
// Page 5: Threat Risk Matrix
// ------------------------------------------------------------------------------
async function initRiskPage() {
    const tbody = document.getElementById("risk-tbody");
    if (!tbody) return;

    try {
        const res = await fetch("/api/risk");
        const json = await res.json();

        if (!json.sources || json.sources.length === 0) {
            tbody.innerHTML = `<tr><td colspan="6" class="text-center loading-cell">No failed authentication records to classify.</td></tr>`;
            return;
        }

        let rowsHtml = "";
        json.sources.forEach(src => {
            let badgeClass = "pill-low";
            if (src.level === "HIGH") badgeClass = "pill-high";
            if (src.level === "MEDIUM") badgeClass = "pill-med";

            rowsHtml += `
                <tr>
                    <td style="font-family: var(--font-mono); font-weight: 700; color: #f8fafc;">${src.ip}</td>
                    <td><span class="pill ${badgeClass}">${src.level} RISK</span></td>
                    <td style="font-family: var(--font-mono); font-weight: 800; color: var(--accent-cyan);">${src.score}/100</td>
                    <td style="color: #f87171; font-weight: 700;">${src.fails}</td>
                    <td style="font-family: var(--font-mono); font-size: 11px;">${src.targeted_users.join(', ')}</td>
                    <td style="font-size: 12px; color: var(--text-primary);">${src.explanation}</td>
                </tr>
            `;
        });
        tbody.innerHTML = rowsHtml;
    } catch (err) {
        tbody.innerHTML = `<tr><td colspan="6" class="text-center loading-cell">Error loading risk classifications: ${err}</td></tr>`;
    }
}

// ------------------------------------------------------------------------------
// Page 6: Audit Reports Manager
// ------------------------------------------------------------------------------
async function initReportsPage() {
    const tbody = document.getElementById("reports-tbody");
    if (!tbody) return;

    try {
        const res = await fetch("/api/reports");
        const json = await res.json();

        if (!json.reports || json.reports.length === 0) {
            tbody.innerHTML = `<tr><td colspan="5" class="text-center loading-cell">No reports found in reports/ folder. Click "Generate Fresh Audit Report" above.</td></tr>`;
            return;
        }

        let rowsHtml = "";
        json.reports.forEach(r => {
            const badgeClass = r.type === "CSV" ? "pill-success" : "pill-low";

            rowsHtml += `
                <tr>
                    <td style="font-family: var(--font-mono); font-weight: 600; color: #f8fafc;">${r.filename}</td>
                    <td><span class="pill ${badgeClass}">${r.type}</span></td>
                    <td style="font-family: var(--font-mono);">${r.size_kb} KB</td>
                    <td style="color: var(--text-secondary);">${r.modified}</td>
                    <td class="text-right">
                        <button type="button" class="btn btn-secondary btn-sm" onclick="viewReportContent('${r.filename}')">
                            👁️ View
                        </button>
                        <a href="/api/reports/download/${encodeURIComponent(r.filename)}" class="btn btn-primary btn-sm" download>
                            ⬇️ Download
                        </a>
                    </td>
                </tr>
            `;
        });
        tbody.innerHTML = rowsHtml;
    } catch (err) {
        tbody.innerHTML = `<tr><td colspan="5" class="text-center loading-cell">Error loading reports list: ${err}</td></tr>`;
    }
}

async function viewReportContent(filename) {
    showToast(`Loading ${filename}...`, "info");
    try {
        const res = await fetch(`/api/reports/view/${encodeURIComponent(filename)}`);
        const json = await res.json();
        if (json.content) {
            openModal(`Report Preview: ${filename}`, json.content);
        } else {
            showToast("Failed to read report content", "error");
        }
    } catch (err) {
        showToast("Error retrieving report: " + err, "error");
    }
}

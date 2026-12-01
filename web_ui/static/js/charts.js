/**
 * DEFENSE-SOC: Visual Charts Renderer (Chart.js 4.4.2)
 * Handles dark cybersecurity theme charts for the SOC Dashboard.
 */

let chartsRegistry = {};

// Color Palettes
const CYBER_COLORS = {
    cyan: '#00f0ff',
    blue: '#0070f3',
    purple: '#a855f7',
    green: '#10b981',
    red: '#ef4444',
    yellow: '#f59e0b',
    orange: '#f97316',
    gray: '#64748b',
    border: '#1e293b',
    cardBg: '#0d1322'
};

// Common Chart.js Default Configs for Dark SOC Theme
function getCommonChartOptions(extraOptions = {}) {
    return {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
            legend: {
                labels: {
                    color: '#94a3b8',
                    font: { size: 11, family: "-apple-system, sans-serif" },
                    boxWidth: 12
                }
            },
            tooltip: {
                backgroundColor: '#131b2e',
                titleColor: '#00f0ff',
                bodyColor: '#f8fafc',
                borderColor: '#1e293b',
                borderWidth: 1,
                padding: 10,
                boxPadding: 4,
                cornerRadius: 6
            }
        },
        scales: {
            x: {
                grid: { color: 'rgba(30, 41, 59, 0.4)' },
                ticks: { color: '#64748b', font: { size: 10 } }
            },
            y: {
                grid: { color: 'rgba(30, 41, 59, 0.4)' },
                ticks: { color: '#64748b', font: { size: 10 }, precision: 0 }
            }
        },
        ...extraOptions
    };
}

function destroyChartIfExists(chartId) {
    if (chartsRegistry[chartId]) {
        chartsRegistry[chartId].destroy();
        delete chartsRegistry[chartId];
    }
}

// Fetch data from /api/charts and render all 6 charts
async function renderDashboardCharts() {
    try {
        const response = await fetch('/api/charts');
        if (!response.ok) throw new Error("Failed to load chart metrics");
        const data = await response.json();

        // 1. Status Doughnut Chart (Success vs. Failure)
        const ctxStatus = document.getElementById('chart-status');
        if (ctxStatus) {
            destroyChartIfExists('status');
            chartsRegistry['status'] = new Chart(ctxStatus, {
                type: 'doughnut',
                data: {
                    labels: data.status.labels,
                    datasets: [{
                        data: data.status.data,
                        backgroundColor: [CYBER_COLORS.green, CYBER_COLORS.red],
                        borderColor: '#0d1322',
                        borderWidth: 2,
                        hoverOffset: 4
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { position: 'bottom', labels: { color: '#94a3b8', font: { size: 11 } } },
                        tooltip: { backgroundColor: '#131b2e', titleColor: '#00f0ff', bodyColor: '#fff' }
                    },
                    cutout: '68%'
                }
            });
        }

        // 2. Service Doughnut Chart (SSH vs. Telnet)
        const ctxService = document.getElementById('chart-service');
        if (ctxService) {
            destroyChartIfExists('service');
            chartsRegistry['service'] = new Chart(ctxService, {
                type: 'doughnut',
                data: {
                    labels: data.service.labels,
                    datasets: [{
                        data: data.service.data,
                        backgroundColor: [CYBER_COLORS.cyan, CYBER_COLORS.yellow],
                        borderColor: '#0d1322',
                        borderWidth: 2,
                        hoverOffset: 4
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { position: 'bottom', labels: { color: '#94a3b8', font: { size: 11 } } },
                        tooltip: { backgroundColor: '#131b2e', titleColor: '#00f0ff', bodyColor: '#fff' }
                    },
                    cutout: '68%'
                }
            });
        }

        // 3. Risk Distribution Bar Chart
        const ctxRisk = document.getElementById('chart-risk');
        if (ctxRisk) {
            destroyChartIfExists('risk');
            chartsRegistry['risk'] = new Chart(ctxRisk, {
                type: 'bar',
                data: {
                    labels: data.risk.labels,
                    datasets: [{
                        label: 'Sources',
                        data: data.risk.data,
                        backgroundColor: [
                            'rgba(239, 68, 68, 0.75)',
                            'rgba(245, 158, 11, 0.75)',
                            'rgba(16, 185, 129, 0.75)'
                        ],
                        borderColor: [CYBER_COLORS.red, CYBER_COLORS.yellow, CYBER_COLORS.green],
                        borderWidth: 1,
                        borderRadius: 4
                    }]
                },
                options: getCommonChartOptions({
                    plugins: { legend: { display: false } }
                })
            });
        }

        // 4. Activity Over Time (Line / Area Chart)
        const ctxTimeline = document.getElementById('chart-timeline');
        if (ctxTimeline) {
            destroyChartIfExists('timeline');
            chartsRegistry['timeline'] = new Chart(ctxTimeline, {
                type: 'line',
                data: {
                    labels: data.timeline.labels,
                    datasets: [{
                        label: 'Events Count',
                        data: data.timeline.data,
                        borderColor: CYBER_COLORS.cyan,
                        backgroundColor: 'rgba(0, 240, 255, 0.1)',
                        fill: true,
                        tension: 0.35,
                        pointBackgroundColor: CYBER_COLORS.cyan,
                        pointBorderColor: '#000',
                        pointRadius: 4,
                        borderWidth: 2
                    }]
                },
                options: getCommonChartOptions({
                    plugins: { legend: { display: false } }
                })
            });
        }

        // 5. Top Attacking Source IPs (Horizontal Bar)
        const ctxTopIps = document.getElementById('chart-top-ips');
        if (ctxTopIps) {
            destroyChartIfExists('topIps');
            chartsRegistry['topIps'] = new Chart(ctxTopIps, {
                type: 'bar',
                data: {
                    labels: data.top_ips.labels,
                    datasets: [{
                        label: 'Failed Attempts',
                        data: data.top_ips.data,
                        backgroundColor: 'rgba(239, 68, 68, 0.65)',
                        borderColor: CYBER_COLORS.red,
                        borderWidth: 1,
                        borderRadius: 4
                    }]
                },
                options: {
                    indexAxis: 'y',
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        x: {
                            grid: { color: 'rgba(30, 41, 59, 0.4)' },
                            ticks: { color: '#64748b', precision: 0 }
                        },
                        y: {
                            grid: { display: false },
                            ticks: { color: '#f8fafc', font: { family: "'Consolas', monospace" } }
                        }
                    }
                }
            });
        }

        // 6. Most Targeted Usernames (Horizontal Bar)
        const ctxTopUsers = document.getElementById('chart-top-users');
        if (ctxTopUsers) {
            destroyChartIfExists('topUsers');
            chartsRegistry['topUsers'] = new Chart(ctxTopUsers, {
                type: 'bar',
                data: {
                    labels: data.top_users.labels,
                    datasets: [{
                        label: 'Attempts on User',
                        data: data.top_users.data,
                        backgroundColor: 'rgba(168, 85, 247, 0.65)',
                        borderColor: CYBER_COLORS.purple,
                        borderWidth: 1,
                        borderRadius: 4
                    }]
                },
                options: {
                    indexAxis: 'y',
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        x: {
                            grid: { color: 'rgba(30, 41, 59, 0.4)' },
                            ticks: { color: '#64748b', precision: 0 }
                        },
                        y: {
                            grid: { display: false },
                            ticks: { color: '#f8fafc', font: { family: "'Consolas', monospace" } }
                        }
                    }
                }
            });
        }

    } catch (err) {
        console.error("Error loading charts:", err);
    }
}

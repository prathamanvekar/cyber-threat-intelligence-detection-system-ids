/**
 * Chart.js configurations for IDS Dashboard
 */

let attackDistributionChart = null;
let attackTimelineChart = null;
let featureImportanceChart = null;

/**
 * Initialize all charts
 */
function initializeCharts() {
    initAttackDistributionChart();
    initAttackTimelineChart();
    initFeatureImportanceChart();
}

/**
 * Attack Distribution Pie Chart
 */
function initAttackDistributionChart() {
    const ctx = document.getElementById('attackDistributionChart');
    if (!ctx) return;

    attackDistributionChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['DOS', 'Probe', 'R2L', 'U2R'],
            datasets: [{
                data: [0, 0, 0, 0],
                backgroundColor: [
                    '#e74c3c',
                    '#f39c12',
                    '#9b59b6',
                    '#34495e'
                ],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        padding: 20,
                        usePointStyle: true
                    }
                }
            },
            cutout: '60%'
        }
    });
}

/**
 * Update Attack Distribution Chart
 */
function updateAttackDistributionChart(data) {
    if (!attackDistributionChart) return;

    attackDistributionChart.data.datasets[0].data = [
        data.DOS || 0,
        data.Probe || 0,
        data.R2L || 0,
        data.U2R || 0
    ];
    attackDistributionChart.update();
}

/**
 * Attack Timeline Line Chart
 */
function initAttackTimelineChart() {
    const ctx = document.getElementById('attackTimelineChart');
    if (!ctx) return;

    attackTimelineChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: [],
            datasets: [{
                label: 'Attacks',
                data: [],
                borderColor: '#e74c3c',
                backgroundColor: 'rgba(231, 76, 60, 0.1)',
                fill: true,
                tension: 0.4,
                pointRadius: 3,
                pointBackgroundColor: '#e74c3c'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: {
                        stepSize: 1
                    }
                },
                x: {
                    grid: {
                        display: false
                    }
                }
            },
            plugins: {
                legend: {
                    display: false
                }
            }
        }
    });
}

/**
 * Update Attack Timeline Chart
 */
function updateAttackTimelineChart(data) {
    if (!attackTimelineChart) return;

    const labels = data.map(d => {
        const date = new Date(d.hour);
        return date.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });
    });

    const values = data.map(d => d.count);

    attackTimelineChart.data.labels = labels;
    attackTimelineChart.data.datasets[0].data = values;
    attackTimelineChart.update();
}

/**
 * Feature Importance Horizontal Bar Chart
 */
function initFeatureImportanceChart() {
    const ctx = document.getElementById('featureImportanceChart');
    if (!ctx) return;

    featureImportanceChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: [],
            datasets: [{
                label: 'Importance',
                data: [],
                backgroundColor: '#3498db',
                borderRadius: 4
            }]
        },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: {
                    beginAtZero: true,
                    max: 0.3,
                    grid: {
                        display: false
                    }
                },
                y: {
                    grid: {
                        display: false
                    }
                }
            },
            plugins: {
                legend: {
                    display: false
                }
            }
        }
    });

    // Load feature importance data
    loadFeatureImportance();
}

/**
 * Load feature importance from API
 */
async function loadFeatureImportance() {
    try {
        const response = await apiCall('/api/feature-importance');
        if (response.features && featureImportanceChart) {
            const top10 = response.features.slice(0, 10);

            featureImportanceChart.data.labels = top10.map(f => f.feature.replace('_encoded', ''));
            featureImportanceChart.data.datasets[0].data = top10.map(f => f.avg_importance);
            featureImportanceChart.update();
        }
    } catch (error) {
        console.error('Failed to load feature importance:', error);
    }
}

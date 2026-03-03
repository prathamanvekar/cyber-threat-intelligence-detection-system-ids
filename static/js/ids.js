/**
 * Network IDS Dashboard JavaScript
 */

let isMonitoring = false;
let statsRefreshInterval = null;

// Initialize on page load
document.addEventListener('DOMContentLoaded', function() {
    // Initialize charts
    initializeCharts();

    // Load initial data
    loadStats();
    loadAlerts();
    loadBlockedIPs();

    // Set up event listeners
    setupEventListeners();

    // Start stats refresh
    statsRefreshInterval = setInterval(loadStats, 5000);
});

/**
 * Set up event listeners
 */
function setupEventListeners() {
    // Start capture button
    document.getElementById('btnStartCapture')?.addEventListener('click', startCapture);

    // Stop capture button
    document.getElementById('btnStopCapture')?.addEventListener('click', stopCapture);

    // Clear alerts button
    document.getElementById('btnClearAlerts')?.addEventListener('click', clearAlerts);

    // Block IP confirm button
    document.getElementById('btnConfirmBlock')?.addEventListener('click', confirmBlockIP);
}

/**
 * Start packet capture
 */
async function startCapture() {
    try {
        const response = await apiCall('/api/capture/start', 'POST');

        if (response.success) {
            isMonitoring = true;
            updateMonitoringStatus(true);
            showToast('Packet capture started', 'success');

            document.getElementById('btnStartCapture').disabled = true;
            document.getElementById('btnStopCapture').disabled = false;
        } else {
            showToast(response.message || 'Failed to start capture', 'error');
        }
    } catch (error) {
        showToast('Failed to start capture', 'error');
    }
}

/**
 * Stop packet capture
 */
async function stopCapture() {
    try {
        const response = await apiCall('/api/capture/stop', 'POST');

        if (response.success) {
            isMonitoring = false;
            updateMonitoringStatus(false);
            showToast('Packet capture stopped', 'success');

            document.getElementById('btnStartCapture').disabled = false;
            document.getElementById('btnStopCapture').disabled = true;
        } else {
            showToast(response.message || 'Failed to stop capture', 'error');
        }
    } catch (error) {
        showToast('Failed to stop capture', 'error');
    }
}

/**
 * Load statistics
 */
async function loadStats() {
    try {
        const response = await apiCall('/api/stats');

        if (response) {
            // Update stat cards
            const stats = response.dashboard_stats?.today || {};
            document.getElementById('statNormal').textContent = stats.normal_count || 0;
            document.getElementById('statDOS').textContent = stats.dos_count || 0;
            document.getElementById('statProbe').textContent = stats.probe_count || 0;
            document.getElementById('statOther').textContent =
                (stats.r2l_count || 0) + (stats.u2r_count || 0);

            // Update charts
            const attackStats = response.attack_stats || {};

            if (attackStats.category_counts) {
                updateAttackDistributionChart(attackStats.category_counts);
            }

            if (attackStats.hourly_distribution) {
                updateAttackTimelineChart(attackStats.hourly_distribution);
            }

            // Update top attackers
            if (attackStats.top_attackers) {
                updateTopAttackers(attackStats.top_attackers);
            }

            // Update monitoring status
            updateMonitoringStatus(response.is_monitoring);
            isMonitoring = response.is_monitoring;

            document.getElementById('btnStartCapture').disabled = isMonitoring;
            document.getElementById('btnStopCapture').disabled = !isMonitoring;
        }
    } catch (error) {
        console.error('Failed to load stats:', error);
    }
}

/**
 * Load alerts
 */
async function loadAlerts() {
    try {
        const response = await apiCall('/api/alerts');

        if (response.alerts) {
            renderAlerts(response.alerts);
            document.getElementById('alertCount').textContent = response.alerts.length;
        }
    } catch (error) {
        console.error('Failed to load alerts:', error);
    }
}

/**
 * Render alerts
 */
function renderAlerts(alerts) {
    const container = document.getElementById('alertsContainer');
    if (!container) return;

    if (alerts.length === 0) {
        container.innerHTML = `
            <div class="text-center text-muted py-5">
                <i class="bi bi-shield-check fs-1"></i>
                <p class="mt-2">No alerts yet. Start capture to monitor traffic.</p>
            </div>
        `;
        return;
    }

    container.innerHTML = alerts.map(alert => createAlertHTML(alert)).join('');
}

/**
 * Create alert HTML
 */
function createAlertHTML(alert) {
    const severityClass = alert.attack_category.toLowerCase();
    const time = formatTimestamp(alert.timestamp);
    const confidence = formatConfidence(alert.confidence);

    let featuresHTML = '';
    if (alert.top_features && alert.top_features.length > 0) {
        featuresHTML = `
            <div class="alert-features">
                <strong>Top Features:</strong>
                ${alert.top_features.map(f => `${f.feature}: ${f.value}`).join(', ')}
            </div>
        `;
    }

    return `
        <div class="alert-item" data-alert-id="${alert.id}">
            <div class="alert-severity ${severityClass}">
                <i class="bi bi-exclamation-triangle"></i>
            </div>
            <div class="alert-content">
                <div class="alert-header">
                    <span class="alert-type">
                        <span class="badge ${getAttackBadgeClass(alert.attack_category)}">${alert.attack_category}</span>
                        Attack from ${alert.source_ip}
                    </span>
                    <span class="alert-time">${time}</span>
                </div>
                <div class="alert-details">
                    Confidence: <strong>${confidence}</strong> |
                    Protocol: ${alert.protocol || 'N/A'} |
                    Service: ${alert.service || 'N/A'}
                    ${alert.is_blocked ? '<span class="badge bg-danger ms-2">BLOCKED</span>' : ''}
                </div>
                ${featuresHTML}
            </div>
            <div class="alert-actions">
                <button class="btn btn-sm btn-outline-danger" onclick="showBlockModal('${alert.source_ip}')" title="Block IP">
                    <i class="bi bi-slash-circle"></i>
                </button>
            </div>
        </div>
    `;
}

/**
 * Handle new alert from Socket.IO
 */
function handleNewAlert(alert) {
    // Update alert count
    const countEl = document.getElementById('alertCount');
    if (countEl) {
        countEl.textContent = parseInt(countEl.textContent) + 1;
    }

    // Add to alerts container
    const container = document.getElementById('alertsContainer');
    if (container) {
        // Remove empty state message if present
        const emptyState = container.querySelector('.text-center.text-muted');
        if (emptyState) {
            emptyState.remove();
        }

        // Add new alert at top
        container.insertAdjacentHTML('afterbegin', createAlertHTML(alert));

        // Add highlight animation
        const newAlertEl = container.firstElementChild;
        newAlertEl.classList.add('new');
    }

    // Update stats
    loadStats();

    // Show toast
    showToast(`${alert.attack_category} attack detected from ${alert.source_ip}`, 'warning');

    // If blocked, update blocked IPs
    if (alert.is_blocked) {
        loadBlockedIPs();
    }
}

/**
 * Clear alerts
 */
async function clearAlerts() {
    try {
        const response = await apiCall('/api/alerts/clear', 'POST');

        if (response.success) {
            loadAlerts();
            showToast('Alerts cleared', 'success');
        }
    } catch (error) {
        showToast('Failed to clear alerts', 'error');
    }
}

/**
 * Update top attackers list
 */
function updateTopAttackers(attackers) {
    const container = document.getElementById('topAttackers');
    if (!container) return;

    if (attackers.length === 0) {
        container.innerHTML = `
            <div class="text-center text-muted py-4">
                <small>No attacker data yet</small>
            </div>
        `;
        return;
    }

    container.innerHTML = attackers.slice(0, 5).map(attacker => `
        <div class="list-group-item d-flex justify-content-between align-items-center">
            <div>
                <strong>${attacker.source_ip}</strong>
                <br>
                <small class="text-muted">${attacker.attack_types}</small>
            </div>
            <div class="text-end">
                <span class="badge bg-danger">${attacker.attack_count}</span>
                <br>
                <button class="btn btn-sm btn-link p-0" onclick="showBlockModal('${attacker.source_ip}')">
                    Block
                </button>
            </div>
        </div>
    `).join('');
}

/**
 * Load blocked IPs
 */
async function loadBlockedIPs() {
    try {
        const response = await apiCall('/api/blocked-ips');

        if (response.blocked_ips) {
            renderBlockedIPs(response.blocked_ips);
            document.getElementById('blockedCount').textContent = response.blocked_ips.length;
        }
    } catch (error) {
        console.error('Failed to load blocked IPs:', error);
    }
}

/**
 * Render blocked IPs list
 */
function renderBlockedIPs(blockedIPs) {
    const container = document.getElementById('blockedIPs');
    if (!container) return;

    if (blockedIPs.length === 0) {
        container.innerHTML = `
            <div class="text-center text-muted py-4">
                <small>No blocked IPs</small>
            </div>
        `;
        return;
    }

    container.innerHTML = blockedIPs.slice(0, 5).map(ip => `
        <div class="list-group-item d-flex justify-content-between align-items-center">
            <div>
                <strong>${ip.ip_address}</strong>
                <br>
                <small class="text-muted">${ip.reason}</small>
            </div>
            <button class="btn btn-sm btn-outline-success" onclick="unblockIP('${ip.ip_address}')">
                Unblock
            </button>
        </div>
    `).join('');
}

/**
 * Show block IP modal
 */
function showBlockModal(ip) {
    document.getElementById('blockIP').value = ip || '';
    const modal = new bootstrap.Modal(document.getElementById('blockIPModal'));
    modal.show();
}

/**
 * Confirm block IP
 */
async function confirmBlockIP() {
    const ip = document.getElementById('blockIP').value;
    const reason = document.getElementById('blockReason').value;
    const duration = document.getElementById('blockDuration').value;
    const permanent = document.getElementById('blockPermanent').checked;

    if (!ip) {
        showToast('Please enter an IP address', 'error');
        return;
    }

    try {
        const response = await apiCall('/api/block-ip', 'POST', {
            ip_address: ip,
            reason: reason,
            duration_minutes: parseInt(duration),
            permanent: permanent
        });

        if (response.success) {
            showToast(response.message, 'success');
            bootstrap.Modal.getInstance(document.getElementById('blockIPModal')).hide();
            loadBlockedIPs();
        } else {
            showToast(response.message || 'Failed to block IP', 'error');
        }
    } catch (error) {
        showToast('Failed to block IP', 'error');
    }
}

/**
 * Unblock IP
 */
async function unblockIP(ip) {
    if (!confirm(`Are you sure you want to unblock ${ip}?`)) {
        return;
    }

    try {
        const response = await apiCall('/api/unblock-ip', 'POST', {
            ip_address: ip
        });

        if (response.success) {
            showToast(response.message, 'success');
            loadBlockedIPs();
        } else {
            showToast(response.message || 'Failed to unblock IP', 'error');
        }
    } catch (error) {
        showToast('Failed to unblock IP', 'error');
    }
}

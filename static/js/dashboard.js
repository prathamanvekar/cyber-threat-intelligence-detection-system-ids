/**
 * Dashboard Common JavaScript
 * Handles common functionality across all dashboards
 */

// Socket.IO connection
let socket = null;

// Initialize on page load
document.addEventListener('DOMContentLoaded', function() {
    // Update datetime
    updateDateTime();
    setInterval(updateDateTime, 1000);

    // Initialize Socket.IO
    initializeSocket();

    // Initialize tooltips
    const tooltipTriggerList = document.querySelectorAll('[data-bs-toggle="tooltip"]');
    tooltipTriggerList.forEach(el => new bootstrap.Tooltip(el));
});

/**
 * Initialize Socket.IO connection
 */
function initializeSocket() {
    socket = io();

    socket.on('connect', function() {
        console.log('Connected to server');
        updateSystemStatus(true);
    });

    socket.on('disconnect', function() {
        console.log('Disconnected from server');
        updateSystemStatus(false);
    });

    socket.on('new_alert', function(alert) {
        console.log('New alert received:', alert);
        // This will be handled by specific dashboard JS
        if (typeof handleNewAlert === 'function') {
            handleNewAlert(alert);
        }
    });
}

/**
 * Update current date/time display
 */
function updateDateTime() {
    const now = new Date();
    const options = {
        weekday: 'short',
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit'
    };
    const el = document.getElementById('currentDateTime');
    if (el) {
        el.textContent = now.toLocaleDateString('en-US', options);
    }
}

/**
 * Update system status indicator
 */
function updateSystemStatus(online) {
    const statusEl = document.getElementById('systemStatus');
    if (statusEl) {
        const dot = statusEl.querySelector('.status-dot');
        const text = statusEl.querySelector('.status-text');

        if (online) {
            dot.classList.remove('offline');
            dot.classList.add('online');
            text.textContent = 'System Online';
        } else {
            dot.classList.add('offline');
            dot.classList.remove('online');
            text.textContent = 'Disconnected';
        }
    }
}

/**
 * Update monitoring status badge
 */
function updateMonitoringStatus(isMonitoring) {
    const statusEl = document.getElementById('monitoringStatus');
    if (statusEl) {
        if (isMonitoring) {
            statusEl.innerHTML = `
                <span class="badge bg-success">
                    <i class="bi bi-broadcast"></i> Monitoring Active
                </span>
            `;
        } else {
            statusEl.innerHTML = `
                <span class="badge bg-secondary">
                    <i class="bi bi-pause-circle"></i> Not Monitoring
                </span>
            `;
        }
    }
}

/**
 * Show toast notification
 */
function showToast(message, type = 'info') {
    const container = document.getElementById('toastContainer');
    if (!container) return;

    const toastId = 'toast_' + Date.now();

    const bgClass = {
        'success': 'bg-success',
        'error': 'bg-danger',
        'warning': 'bg-warning',
        'info': 'bg-primary'
    }[type] || 'bg-primary';

    const iconClass = {
        'success': 'bi-check-circle',
        'error': 'bi-x-circle',
        'warning': 'bi-exclamation-triangle',
        'info': 'bi-info-circle'
    }[type] || 'bi-info-circle';

    const toastHTML = `
        <div id="${toastId}" class="toast ${bgClass} text-white" role="alert">
            <div class="toast-body d-flex align-items-center">
                <i class="bi ${iconClass} me-2"></i>
                ${message}
                <button type="button" class="btn-close btn-close-white ms-auto" data-bs-dismiss="toast"></button>
            </div>
        </div>
    `;

    container.insertAdjacentHTML('beforeend', toastHTML);

    const toastEl = document.getElementById(toastId);
    const toast = new bootstrap.Toast(toastEl, { delay: 5000 });
    toast.show();

    toastEl.addEventListener('hidden.bs.toast', function() {
        toastEl.remove();
    });
}

/**
 * Format timestamp
 */
function formatTimestamp(timestamp) {
    const date = new Date(timestamp);
    return date.toLocaleTimeString('en-US', {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit'
    });
}

/**
 * Format confidence as percentage
 */
function formatConfidence(confidence) {
    return (confidence * 100).toFixed(1) + '%';
}

/**
 * Get badge class for attack type
 */
function getAttackBadgeClass(attackType) {
    const classes = {
        'DOS': 'bg-danger',
        'Probe': 'bg-warning',
        'R2L': 'bg-info',
        'U2R': 'bg-dark',
        'Normal': 'bg-success'
    };
    return classes[attackType] || 'bg-secondary';
}

/**
 * API helper function
 */
async function apiCall(url, method = 'GET', data = null) {
    const options = {
        method: method,
        headers: {
            'Content-Type': 'application/json'
        }
    };

    if (data && method !== 'GET') {
        options.body = JSON.stringify(data);
    }

    try {
        const response = await fetch(url, options);
        return await response.json();
    } catch (error) {
        console.error('API call failed:', error);
        throw error;
    }
}

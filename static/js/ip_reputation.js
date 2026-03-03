/**
 * IP Reputation JavaScript
 */

let currentIP = null;
const recentChecks = [];

document.addEventListener('DOMContentLoaded', function() {
    setupIPCheckForm();
    setupQuickActions();
});

/**
 * Setup IP check form
 */
function setupIPCheckForm() {
    const ipForm = document.getElementById('ipCheckForm');

    if (ipForm) {
        ipForm.addEventListener('submit', async (e) => {
            e.preventDefault();

            const ipAddress = document.getElementById('ipAddress').value.trim();
            if (!ipAddress) return;

            await checkIPReputation(ipAddress);
        });
    }
}

/**
 * Setup quick action buttons
 */
function setupQuickActions() {
    document.getElementById('btnBlockFromResult')?.addEventListener('click', () => {
        if (currentIP) {
            blockIP(currentIP);
        }
    });

    document.getElementById('btnWhitelistFromResult')?.addEventListener('click', () => {
        if (currentIP) {
            whitelistIP(currentIP);
        }
    });
}

/**
 * Check IP reputation
 */
async function checkIPReputation(ip) {
    const resultContainer = document.getElementById('reputationResult');

    // Show loading
    resultContainer.innerHTML = `
        <div class="text-center py-5">
            <div class="spinner-border text-primary" role="status">
                <span class="visually-hidden">Checking...</span>
            </div>
            <p class="mt-2">Checking reputation for ${ip}...</p>
        </div>
    `;

    try {
        const response = await apiCall('/api/ip-reputation/check', 'POST', { ip_address: ip });

        displayReputationResult(response);
        currentIP = ip;

        // Enable action buttons
        document.getElementById('btnBlockFromResult').disabled = false;
        document.getElementById('btnWhitelistFromResult').disabled = false;

        // Add to recent checks
        addToRecentChecks(ip, response);

    } catch (error) {
        resultContainer.innerHTML = `
            <div class="alert alert-danger">
                <i class="bi bi-x-circle"></i> Failed to check IP reputation
            </div>
        `;
    }
}

/**
 * Display reputation result
 */
function displayReputationResult(result) {
    const container = document.getElementById('reputationResult');

    const score = result.overall_score || 50;
    const riskLevel = result.risk_level || 'Unknown';

    let scoreClass = 'low';
    if (score < 20) scoreClass = 'critical';
    else if (score < 50) scoreClass = 'high';
    else if (score < 80) scoreClass = 'medium';

    const abuseData = result.abuseipdb || {};

    container.innerHTML = `
        <div class="reputation-score">
            <div class="score-circle ${scoreClass}">
                ${score}
            </div>
            <h4>Risk Level: <span class="text-${scoreClass === 'low' ? 'success' : scoreClass === 'medium' ? 'warning' : 'danger'}">${riskLevel}</span></h4>
        </div>

        <hr>

        <h5><i class="bi bi-info-circle"></i> IP Information</h5>
        <table class="table table-sm">
            <tr>
                <td><strong>IP Address</strong></td>
                <td>${result.ip_address}</td>
            </tr>
            <tr>
                <td><strong>Country</strong></td>
                <td>${abuseData.countryName || 'Unknown'} ${abuseData.countryCode ? '(' + abuseData.countryCode + ')' : ''}</td>
            </tr>
            <tr>
                <td><strong>ISP</strong></td>
                <td>${abuseData.isp || 'Unknown'}</td>
            </tr>
            <tr>
                <td><strong>Domain</strong></td>
                <td>${abuseData.domain || 'Unknown'}</td>
            </tr>
            <tr>
                <td><strong>Usage Type</strong></td>
                <td>${abuseData.usageType || 'Unknown'}</td>
            </tr>
        </table>

        ${abuseData.abuseConfidenceScore !== undefined ? `
        <h5 class="mt-4"><i class="bi bi-shield-exclamation"></i> AbuseIPDB Report</h5>
        <table class="table table-sm">
            <tr>
                <td><strong>Abuse Confidence Score</strong></td>
                <td><span class="badge bg-${abuseData.abuseConfidenceScore > 50 ? 'danger' : 'success'}">${abuseData.abuseConfidenceScore}%</span></td>
            </tr>
            <tr>
                <td><strong>Total Reports</strong></td>
                <td>${abuseData.totalReports || 0}</td>
            </tr>
            <tr>
                <td><strong>Distinct Reporters</strong></td>
                <td>${abuseData.numDistinctUsers || 0}</td>
            </tr>
            <tr>
                <td><strong>Last Reported</strong></td>
                <td>${abuseData.lastReportedAt || 'Never'}</td>
            </tr>
            <tr>
                <td><strong>Is Tor Exit Node</strong></td>
                <td>${abuseData.isTor ? '<span class="badge bg-warning">Yes</span>' : 'No'}</td>
            </tr>
        </table>
        ` : ''}

        <div class="text-muted mt-3">
            <small>Checked at: ${new Date(result.checked_at).toLocaleString()}</small>
            ${result.from_cache ? '<span class="badge bg-secondary ms-2">Cached</span>' : ''}
        </div>
    `;
}

/**
 * Add to recent checks
 */
function addToRecentChecks(ip, result) {
    recentChecks.unshift({ ip, result, time: new Date() });
    if (recentChecks.length > 10) recentChecks.pop();

    renderRecentChecks();
}

/**
 * Render recent checks
 */
function renderRecentChecks() {
    const container = document.getElementById('recentChecks');
    if (!container) return;

    if (recentChecks.length === 0) {
        container.innerHTML = `
            <div class="text-center text-muted py-4">
                <small>No recent checks</small>
            </div>
        `;
        return;
    }

    container.innerHTML = recentChecks.map(check => {
        const scoreClass = check.result.overall_score >= 80 ? 'success' :
                          check.result.overall_score >= 50 ? 'warning' : 'danger';

        return `
            <a href="#" class="list-group-item list-group-item-action" onclick="checkIPReputation('${check.ip}'); return false;">
                <div class="d-flex justify-content-between align-items-center">
                    <span>${check.ip}</span>
                    <span class="badge bg-${scoreClass}">${check.result.overall_score}</span>
                </div>
                <small class="text-muted">${check.time.toLocaleTimeString()}</small>
            </a>
        `;
    }).join('');
}

/**
 * Block IP from result
 */
async function blockIP(ip) {
    if (!confirm(`Block IP ${ip}?`)) return;

    try {
        const response = await apiCall('/api/block-ip', 'POST', {
            ip_address: ip,
            reason: 'Blocked from IP reputation check'
        });

        if (response.success) {
            showToast(`IP ${ip} blocked successfully`, 'success');
        } else {
            showToast(response.message || 'Failed to block IP', 'error');
        }
    } catch (error) {
        showToast('Failed to block IP', 'error');
    }
}

/**
 * Whitelist IP from result
 */
async function whitelistIP(ip) {
    if (!confirm(`Add IP ${ip} to whitelist?`)) return;

    try {
        const response = await apiCall('/api/whitelist/add', 'POST', {
            ip_address: ip,
            reason: 'Added from IP reputation check'
        });

        if (response.success) {
            showToast(`IP ${ip} added to whitelist`, 'success');
        } else {
            showToast(response.message || 'Failed to whitelist IP', 'error');
        }
    } catch (error) {
        showToast('Failed to whitelist IP', 'error');
    }
}

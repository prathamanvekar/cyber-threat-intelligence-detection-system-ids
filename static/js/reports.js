/**
 * Reports JavaScript
 */

document.addEventListener('DOMContentLoaded', function() {
    setupReportForm();
    setDefaultDates();
});

/**
 * Setup report form
 */
function setupReportForm() {
    const reportForm = document.getElementById('reportForm');

    if (reportForm) {
        reportForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            await generateReport();
        });
    }
}

/**
 * Set default date range (last 7 days)
 */
function setDefaultDates() {
    const endDate = new Date();
    const startDate = new Date();
    startDate.setDate(startDate.getDate() - 7);

    document.getElementById('startDate').value = startDate.toISOString().split('T')[0];
    document.getElementById('endDate').value = endDate.toISOString().split('T')[0];
}

/**
 * Generate report
 */
async function generateReport() {
    const startDate = document.getElementById('startDate').value;
    const endDate = document.getElementById('endDate').value;
    const reportType = document.getElementById('reportType').value;

    // Get selected sections
    const sections = [];
    document.querySelectorAll('.section-check:checked').forEach(cb => {
        sections.push(cb.value);
    });

    // Show generating modal
    const modal = new bootstrap.Modal(document.getElementById('generatingModal'));
    modal.show();

    try {
        const response = await apiCall('/api/reports/generate', 'POST', {
            start_date: startDate,
            end_date: endDate,
            report_type: reportType,
            sections: sections
        });

        modal.hide();

        if (response.success) {
            showToast('Report generated successfully!', 'success');

            // Refresh reports list
            setTimeout(() => {
                window.location.reload();
            }, 1000);
        } else {
            showToast(response.error || 'Failed to generate report', 'error');
        }
    } catch (error) {
        modal.hide();
        showToast('Failed to generate report', 'error');
    }
}

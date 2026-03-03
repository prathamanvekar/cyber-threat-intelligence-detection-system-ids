/**
 * File Scanner JavaScript
 */

document.addEventListener("DOMContentLoaded", function () {
  setupUploadArea();
  setupPathScan();
  loadScanHistory();
});

let scanningModalInstance = null;

function forceCloseScanningModal() {
  const modalEl = document.getElementById("scanningModal");
  if (!modalEl) return;

  modalEl.classList.remove("show");
  modalEl.style.display = "none";
  modalEl.setAttribute("aria-hidden", "true");
  modalEl.removeAttribute("aria-modal");
  modalEl.removeAttribute("role");

  document
    .querySelectorAll(".modal-backdrop")
    .forEach((backdrop) => backdrop.remove());
  document.body.classList.remove("modal-open");
  document.body.style.removeProperty("padding-right");
}

/**
 * Setup file upload area
 */
function setupUploadArea() {
  const uploadArea = document.getElementById("uploadArea");
  const fileInput = document.getElementById("fileInput");

  if (!uploadArea || !fileInput) return;

  // Click to upload
  uploadArea.addEventListener("click", () => fileInput.click());

  // File selected
  fileInput.addEventListener("change", handleFileSelect);

  // Drag and drop
  uploadArea.addEventListener("dragover", (e) => {
    e.preventDefault();
    uploadArea.classList.add("dragover");
  });

  uploadArea.addEventListener("dragleave", () => {
    uploadArea.classList.remove("dragover");
  });

  uploadArea.addEventListener("drop", (e) => {
    e.preventDefault();
    uploadArea.classList.remove("dragover");

    const files = e.dataTransfer.files;
    if (files.length > 0) {
      scanFile(files[0]);
    }
  });
}

/**
 * Handle file selection
 */
function handleFileSelect(e) {
  const files = e.target.files;
  if (files.length > 0) {
    scanFile(files[0]);
  }
}

/**
 * Setup path-based scanning
 */
function setupPathScan() {
  const btnScanPath = document.getElementById("btnScanPath");

  if (btnScanPath) {
    btnScanPath.addEventListener("click", () => {
      const filepath = document.getElementById("filePath").value;
      if (filepath) {
        scanPath(filepath);
      } else {
        showToast("Please enter a file path", "warning");
      }
    });
  }
}

/**
 * Scan uploaded file
 */
async function scanFile(file) {
  showScanningModal(file.name);

  const formData = new FormData();
  formData.append("file", file);

  try {
    const response = await fetch("/api/scan/file", {
      method: "POST",
      body: formData,
    });

    const responseText = await response.text();
    let result;

    try {
      result = JSON.parse(responseText);
    } catch (parseError) {
      throw new Error(responseText || "Invalid response from server");
    }

    if (!response.ok) {
      throw new Error(
        result.error || result.message || `HTTP ${response.status}`,
      );
    }

    displayScanResult(result);
    loadScanHistory();
  } catch (error) {
    showToast("Scan failed: " + error.message, "error");
  } finally {
    hideScanningModal();
  }
}

/**
 * Scan file by path
 */
async function scanPath(filepath) {
  showScanningModal(filepath);

  try {
    const response = await apiCall("/api/scan/path", "POST", {
      filepath: filepath,
    });
    displayScanResult(response);
    loadScanHistory();
  } catch (error) {
    showToast("Scan failed: " + error.message, "error");
  } finally {
    hideScanningModal();
  }
}

/**
 * Display scan result
 */
function displayScanResult(result) {
  const container = document.getElementById("scanResultContainer");
  if (!container) return;

  if (!result.success && result.error) {
    container.innerHTML = `
            <div class="alert alert-danger">
                <i class="bi bi-x-circle"></i> ${result.error}
            </div>
        `;
    return;
  }

  const statusClass = result.is_malicious ? "danger" : "success";
  const statusIcon = result.is_malicious
    ? "bi-exclamation-triangle"
    : "bi-check-circle";
  const statusText = result.is_malicious ? "MALICIOUS" : "CLEAN";

  let matchedRulesHTML = "";
  if (result.matched_rules && result.matched_rules.length > 0) {
    matchedRulesHTML = `
            <div class="mt-3">
                <h6>Matched Rules:</h6>
                <ul class="list-unstyled">
                    ${result.matched_rules
                      .map(
                        (rule) => `
                        <li><i class="bi bi-exclamation-circle text-danger"></i> ${rule.rule}</li>
                    `,
                      )
                      .join("")}
                </ul>
            </div>
        `;
  }

  container.innerHTML = `
        <div class="text-center mb-4">
            <div class="scan-status-icon ${statusClass}">
                <i class="bi ${statusIcon}"></i>
            </div>
            <h3 class="text-${statusClass} mt-3">${statusText}</h3>
            <p class="text-muted">Confidence: ${(result.confidence * 100).toFixed(1)}%</p>
        </div>

        <table class="table">
            <tr>
                <td><strong>Filename</strong></td>
                <td>${result.filename || "N/A"}</td>
            </tr>
            <tr>
                <td><strong>File Size</strong></td>
                <td>${formatFileSize(result.file_size)}</td>
            </tr>
            <tr>
                <td><strong>MD5</strong></td>
                <td><code>${result.md5 || "N/A"}</code></td>
            </tr>
            <tr>
                <td><strong>SHA256</strong></td>
                <td><code style="word-break: break-all; font-size: 0.8em;">${result.sha256 || "N/A"}</code></td>
            </tr>
            ${
              result.threat_type
                ? `
            <tr>
                <td><strong>Threat Type</strong></td>
                <td><span class="badge bg-danger">${result.threat_type}</span></td>
            </tr>
            `
                : ""
            }
        </table>

        ${matchedRulesHTML}
    `;
}

/**
 * Load scan history
 */
async function loadScanHistory() {
  try {
    const response = await apiCall("/api/scan/history");

    if (response.scans) {
      renderScanHistory(response.scans);
    }
  } catch (error) {
    console.error("Failed to load scan history:", error);
  }
}

/**
 * Render scan history table
 */
function renderScanHistory(scans) {
  const tbody = document.getElementById("scanHistoryBody");
  if (!tbody) return;

  if (scans.length === 0) {
    tbody.innerHTML = `
            <tr>
                <td colspan="6" class="text-center text-muted">No scan history</td>
            </tr>
        `;
    return;
  }

  tbody.innerHTML = scans
    .map((scan) => {
      const statusClass = scan.is_malicious ? "danger" : "success";
      const statusText = scan.is_malicious ? "Malicious" : "Clean";

      return `
            <tr>
                <td>${scan.filename}</td>
                <td><code style="font-size: 0.7em;">${scan.file_hash_sha256 ? scan.file_hash_sha256.substring(0, 16) + "..." : "N/A"}</code></td>
                <td><span class="badge bg-${statusClass}">${statusText}</span></td>
                <td>${scan.threat_type || "N/A"}</td>
                <td>${(scan.confidence * 100).toFixed(1)}%</td>
                <td>${new Date(scan.scan_time).toLocaleString()}</td>
            </tr>
        `;
    })
    .join("");
}

/**
 * Show scanning modal
 */
function showScanningModal(filename) {
  document.getElementById("scanningFilename").textContent = filename;
  const modalEl = document.getElementById("scanningModal");
  modalEl.classList.remove("fade");
  scanningModalInstance = bootstrap.Modal.getOrCreateInstance(modalEl);
  scanningModalInstance.show();
}

/**
 * Hide scanning modal
 */
function hideScanningModal() {
  const modalEl = document.getElementById("scanningModal");
  scanningModalInstance = bootstrap.Modal.getOrCreateInstance(modalEl);
  scanningModalInstance.hide();

  setTimeout(() => {
    forceCloseScanningModal();
  }, 250);
}

/**
 * Format file size
 */
function formatFileSize(bytes) {
  if (!bytes) return "N/A";

  const units = ["B", "KB", "MB", "GB"];
  let size = bytes;
  let unitIndex = 0;

  while (size >= 1024 && unitIndex < units.length - 1) {
    size /= 1024;
    unitIndex++;
  }

  return `${size.toFixed(2)} ${units[unitIndex]}`;
}

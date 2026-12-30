"use strict";

const MAX_ARCHIVE_BYTES = 25 * 1024 * 1024;
const state = { file: null, result: null, filter: "all", controller: null };

const byId = (id) => document.getElementById(id);
const fileInput = byId("fileInput");
const dropZone = byId("dropZone");
const scanButton = byId("scanButton");
const cancelButton = byId("cancelButton");
const statusLine = byId("statusLine");
const progress = byId("progress");
const resultsSection = byId("results");
const findingList = byId("findingList");
const exportButton = byId("exportButton");

function setStatus(message, tone = "") {
  statusLine.textContent = message;
  statusLine.className = "status-line" + (tone ? " " + tone : "");
}

function humanBytes(value) {
  if (value < 1024) return value + " B";
  if (value < 1024 * 1024) return (value / 1024).toFixed(1) + " KB";
  return (value / (1024 * 1024)).toFixed(1) + " MB";
}

function chooseFile(file) {
  if (!file || state.controller) return;
  if (!file.name.toLowerCase().endsWith(".zip")) {
    setStatus("Choose a .zip archive. Other file types are not accepted.", "error");
    return;
  }
  if (file.size === 0) {
    setStatus("The selected archive is empty.", "error");
    return;
  }
  if (file.size > MAX_ARCHIVE_BYTES) {
    setStatus("The archive exceeds the 25 MB limit.", "error");
    return;
  }
  state.file = file;
  byId("fileName").textContent = file.name;
  byId("fileSize").textContent = humanBytes(file.size);
  byId("fileRow").hidden = false;
  scanButton.disabled = false;
  resultsSection.hidden = true;
  setStatus("Archive selected. Ready for a local scan.");
}

function clearFile() {
  if (state.controller) return;
  state.file = null;
  fileInput.value = "";
  byId("fileRow").hidden = true;
  scanButton.disabled = true;
  setStatus("Waiting for a project archive.");
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function renderSummary(result) {
  const grid = byId("summaryGrid");
  grid.replaceChildren();
  const summary = result.summary || {};
  for (const severity of ["critical", "high", "medium", "low", "info"]) {
    const cell = element("div", "summary-cell " + severity);
    cell.append(element("span", "summary-count", summary[severity] || 0));
    cell.append(element("span", "summary-label", severity));
    grid.append(cell);
  }
}

function renderProjectMap(projectMap) {
  const stats = byId("projectMapStats");
  const modules = byId("projectMapModules");
  stats.replaceChildren();
  modules.replaceChildren();

  if (!projectMap || !projectMap.summary) {
    byId("projectMapMeta").textContent = "Python structure index unavailable.";
    stats.append(element("div", "empty-state", "No Python project map was returned."));
    return;
  }

  const summary = projectMap.summary;
  byId("projectMapMeta").textContent =
    (projectMap.scanned_files || 0) + " Python files inspected · " +
    (projectMap.warnings || []).length + " mapping warnings";

  for (const [label, key] of [
    ["Modules", "modules"],
    ["Classes", "classes"],
    ["Functions", "functions"],
    ["Call sites", "calls"],
    ["Imports", "imports"]
  ]) {
    const tile = element("div", "project-map-stat");
    tile.append(element("span", "project-map-count", summary[key] || 0));
    tile.append(element("span", "project-map-label", label));
    stats.append(tile);
  }

  const indexed = projectMap.modules || [];
  if (!indexed.length) {
    modules.append(element("div", "empty-state", "No parseable Python modules were found in this archive."));
    return;
  }

  const heading = element("div", "project-map-list-heading", "INDEXED MODULES");
  modules.append(heading);
  const visible = indexed.slice(0, 12);
  for (const module of visible) {
    const row = element("div", "project-module");
    const name = element("strong", "project-module-name", module.path || module.module);
    const counts = element("span", "project-module-counts",
      (module.symbols || []).filter(item => item.kind === "class").length + " classes · " +
      (module.symbols || []).filter(item => item.kind === "function" || item.kind === "async_function").length + " functions · " +
      (module.calls || []).length + " calls");
    row.append(name, counts);
    modules.append(row);
  }
  if (indexed.length > visible.length) {
    modules.append(element("div", "project-map-more",
      "And " + (indexed.length - visible.length) + " more module(s). Export JSON for the full index."));
  }
  if ((projectMap.warnings || []).length) {
    modules.append(element("div", "project-map-warning",
      (projectMap.warnings || []).length + " module warning(s). Check the scan warnings below."));
  }
}

function renderFinding(finding) {
  const card = element("article", "finding-card " + finding.severity);
  const top = element("div", "finding-top");
  top.append(element("span", "finding-rule", finding.rule_id));
  top.append(element("span", "severity " + finding.severity, finding.severity));
  card.append(top);
  card.append(element("h3", "", finding.title));
  card.append(element("div", "finding-location", finding.path + ":" + finding.line + ":" + finding.column));
  card.append(element("p", "finding-message", finding.message));
  card.append(element("div", "evidence-label", "REDACTED SOURCE EVIDENCE"));
  card.append(element("pre", "evidence", finding.evidence || "No snippet available"));
  const fix = element("div", "remediation");
  fix.append(element("strong", "", "REMEDIATION"));
  fix.append(document.createTextNode(" " + finding.remediation));
  card.append(fix);
  return card;
}

function renderFindings() {
  findingList.replaceChildren();
  if (!state.result) return;
  const all = state.result.findings || [];
  const visible = state.filter === "all" ? all : all.filter((item) => item.severity === state.filter);
  if (!visible.length) {
    findingList.append(element("div", "empty-state", all.length ? "No findings match this filter." : "No findings matched the current rules. This is not a security certification."));
    return;
  }
  for (const finding of visible) findingList.append(renderFinding(finding));
}

function renderWarnings(errors) {
  const box = byId("warnings");
  box.replaceChildren();
  box.hidden = !errors || !errors.length;
  if (!box.hidden) {
    box.append(element("strong", "", "Scan warnings"));
    const list = document.createElement("ul");
    for (const error of errors) list.append(element("li", "", error));
    box.append(list);
  }
}


function renderDependencyAudit(report) {
  const stats = byId("dependencyStats");
  const findings = byId("dependencyFindings");
  const packages = byId("dependencyPackages");
  stats.replaceChildren();
  findings.replaceChildren();
  packages.replaceChildren();

  if (!report) {
    byId("dependencyMeta").textContent = "Dependency inventory was not returned.";
    byId("dependencyMode").textContent = "UNAVAILABLE";
    return;
  }

  byId("dependencyMode").textContent = report.online ? "OSV ONLINE" : "OFFLINE";
  byId("dependencyMeta").textContent =
    report.lockfiles_read + " lockfile(s) read · " +
    report.dependency_count + " resolved package version(s) · " +
    (report.online ? "OSV.dev lookup was requested" : "no network vulnerability lookup was made");

  const counts = [
    ["Lockfiles", report.lockfiles_read || 0],
    ["Packages", report.dependency_count || 0],
    ["Advisories", (report.findings || []).length],
    ["Warnings", (report.errors || []).length]
  ];
  for (const [label, value] of counts) {
    const tile = element("div", "project-map-stat");
    tile.append(element("span", "project-map-count", value));
    tile.append(element("span", "project-map-label", label));
    stats.append(tile);
  }

  const advisories = report.findings || [];
  if (!advisories.length) {
    const message = report.online
      ? "No OSV advisory matches were returned for the resolved versions checked. This is not a guarantee of safety."
      : "Offline inventory only. Enable the optional OSV.dev check before scanning to look up known vulnerability advisories.";
    findings.append(element("div", "empty-state", message));
  } else {
    for (const finding of advisories) {
      const card = element("article", "finding-card");
      const top = element("div", "finding-top");
      top.append(element("span", "finding-rule", finding.id));
      top.append(element("span", "severity medium", "ADVISORY"));
      card.append(top);
      card.append(element("h3", "", finding.ecosystem + " · " + finding.package + "@" + finding.version));
      card.append(element("p", "finding-message", finding.summary || "OSV advisory matched this package version. Review the advisory details."));
      if ((finding.severity_vectors || []).length) {
        card.append(element("div", "finding-location", "CVSS: " + finding.severity_vectors.join(" · ")));
      }
      const link = element("a", "dependency-advisory-link", "Open advisory ↗");
      link.href = finding.url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      card.append(link);
      card.append(element("div", "finding-location", "Lockfile: " + (finding.sources || []).join(", ")));
      findings.append(card);
    }
  }

  if (report.errors && report.errors.length) {
    const warning = element("div", "project-map-warning", report.errors.join(" · "));
    packages.append(warning);
  }

  const dependencies = report.dependencies || [];
  if (!dependencies.length) {
    packages.append(element("div", "empty-state", "No supported locked dependency versions were found."));
    return;
  }
  packages.append(element("div", "project-map-list-heading", "RESOLVED DEPENDENCY INVENTORY"));
  for (const item of dependencies.slice(0, 40)) {
    const row = element("div", "project-module");
    row.append(element("strong", "project-module-name", item.ecosystem + " · " + item.name));
    row.append(element("span", "project-module-counts", item.version));
    packages.append(row);
  }
  if (dependencies.length > 40) {
    packages.append(element("div", "project-map-more",
      "Showing 40 of " + dependencies.length + " packages. Export the JSON report for the complete inventory."));
  }
}

function showResult(result) {
  state.result = result;
  state.filter = "all";
  byId("scanMeta").textContent = (result.scanned_files || 0) + " files analyzed · " + (result.skipped_files || 0) + " skipped";
  renderSummary(result);
  renderProjectMap(result.project_map);
  renderDependencyAudit(result.dependency_audit);
  renderFindings();
  renderWarnings(result.errors || []);
  for (const button of byId("filters").querySelectorAll("button")) {
    const active = button.dataset.filter === "all";
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", active ? "true" : "false");
  }
  resultsSection.hidden = false;
  resultsSection.scrollIntoView({ behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
}

async function runScan() {
  if (!state.file || state.controller) return;
  state.controller = new AbortController();
  scanButton.disabled = true;
  cancelButton.hidden = false;
  progress.hidden = false;
  dropZone.setAttribute("aria-disabled", "true");
  byId("removeFile").disabled = true;
  setStatus(byId("dependencyOnline").checked
    ? "Scanning locally; optional OSV lookup sends package coordinates only. Source files stay on this device."
    : "Scanning locally. Uploaded source files are not executed; dependency inventory stays offline.");
  try {
    const scanUrl = byId("dependencyOnline").checked ? "/api/scan?online-dependencies=1" : "/api/scan";
    const response = await fetch(scanUrl, {
      method: "POST",
      headers: apiHeaders("application/zip"),
      body: state.file,
      signal: state.controller.signal,
      cache: "no-store",
      credentials: "same-origin",
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "Scan request failed (" + response.status + ").");
    showResult(payload);
    setStatus("Scan complete. Review each finding and validate it in context.", "success");
  } catch (error) {
    if (error.name === "AbortError") {
      setStatus("Scan cancelled. No report was saved.");
    } else {
      setStatus(error.message || "The local scan failed.", "error");
    }
  } finally {
    state.controller = null;
    scanButton.disabled = !state.file;
    cancelButton.hidden = true;
    progress.hidden = true;
    dropZone.removeAttribute("aria-disabled");
    byId("removeFile").disabled = false;
  }
}

function cancelScan() {
  if (state.controller) state.controller.abort();
}

function exportReport() {
  if (!state.result) return;
  const blob = new Blob([JSON.stringify(state.result, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "aegisforge-report.json";
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

dropZone.addEventListener("click", () => { if (!state.controller) fileInput.click(); });
dropZone.addEventListener("keydown", (event) => {
  if (!state.controller && (event.key === "Enter" || event.key === " ")) {
    event.preventDefault();
    fileInput.click();
  }
});
dropZone.addEventListener("dragover", (event) => {
  event.preventDefault();
  if (state.controller) return;
  dropZone.classList.add("dragging");
});
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragging"));
dropZone.addEventListener("drop", (event) => {
  event.preventDefault();
  dropZone.classList.remove("dragging");
  if (!state.controller) chooseFile(event.dataTransfer.files && event.dataTransfer.files[0]);
});
fileInput.addEventListener("change", () => chooseFile(fileInput.files && fileInput.files[0]));
byId("removeFile").addEventListener("click", clearFile);
scanButton.addEventListener("click", runScan);
cancelButton.addEventListener("click", cancelScan);
exportButton.addEventListener("click", exportReport);
byId("filters").addEventListener("click", (event) => {
  const button = event.target.closest("button[data-filter]");
  if (!button) return;
  state.filter = button.dataset.filter;
  for (const item of byId("filters").querySelectorAll("button")) {
    const active = item === button;
    item.classList.toggle("active", active);
    item.setAttribute("aria-pressed", active ? "true" : "false");
  }
  renderFindings();
});


// Additional local-only assessment tools.
const stateTools = { financeFile: null, financeResult: null, scopeResult: null, siteResult: null };
const financeInput = byId("financeFile");
const financeButton = byId("financeAuditButton");
const scopeEditor = byId("scopeManifest");
const scopePlanButton = byId("scopePlanButton");
const defaultScopeManifest = scopeEditor.value;

function apiHeaders(contentType) {
  const headers = contentType ? { "Content-Type": contentType } : {};
  const input = byId("siteAccessToken");
  const token = input ? input.value.trim() : "";
  if (token) headers.Authorization = "Bearer " + token;
  return headers;
}

function setToolStatus(id, message, tone = "") {
  const node = byId(id);
  node.textContent = message;
  node.className = "tool-status" + (tone ? " " + tone : "");
}

function downloadJson(payload, filename) {
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function renderSiteAudit(result) {
  const summary = byId("siteSummary");
  const checks = byId("siteChecks");
  summary.replaceChildren();
  checks.replaceChildren();
  const totals = [
    ["Checks", result.summary.checks || 0],
    ["Findings", result.summary.findings || 0],
    ["Review", result.summary.reviews || 0],
    ["Passed", result.summary.passed || 0]
  ];
  for (const [label, value] of totals) {
    const cell = element("div", "summary-cell");
    cell.append(element("span", "summary-count", value));
    cell.append(element("span", "summary-label", label));
    summary.append(cell);
  }
  byId("siteMeta").textContent =
    result.final_url + " · HTTP " + (result.http_status || "redirect blocked") +
    " · " + (result.redirect_count || 0) + " same-host redirect(s)";
  for (const item of result.checks || []) {
    const card = element("article", "site-check " + item.status);
    const top = element("div", "site-check-top");
    top.append(element("span", "finding-rule", item.code));
    top.append(element("span", "site-check-status " + item.status, item.status));
    card.append(top);
    card.append(element("h3", "", item.title));
    card.append(element("p", "site-check-detail", item.detail));
    const recommendation = element("p", "site-check-recommendation", "Review: " + item.recommendation);
    card.append(recommendation);
    checks.append(card);
  }
  byId("siteResults").hidden = false;
}

byId("siteAuditButton").addEventListener("click", async () => {
  const url = byId("siteUrl").value.trim();
  const basis = byId("siteAuthorizationBasis").value;
  const confirmed = byId("siteAuthorize").checked;
  if (!url) {
    setToolStatus("siteStatus", "Enter a public website URL.", "error");
    return;
  }
  if (!basis || !confirmed) {
    setToolStatus("siteStatus", "Choose the authorization basis and confirm that the target is within your authorized scope.", "error");
    return;
  }
  const button = byId("siteAuditButton");
  button.disabled = true;
  byId("siteExportButton").disabled = true;
  byId("siteResults").hidden = true;
  setToolStatus("siteStatus", "Sending one bounded, read-only request to the selected public page…");
  try {
    const headers = apiHeaders("application/json");
    const response = await fetch("/api/site-audit", {
      method: "POST",
      headers,
      body: JSON.stringify({
        url,
        authorization: { confirmed: true, basis }
      }),
      cache: "no-store",
      credentials: "same-origin",
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "Website audit failed (" + response.status + ").");
    stateTools.siteResult = payload;
    renderSiteAudit(payload);
    byId("siteExportButton").disabled = false;
    setToolStatus("Read-only website review completed. Review each signal; this is not a penetration test.", "success");
  } catch (error) {
    setToolStatus("siteStatus", error.message || "Website audit could not be completed.", "error");
  } finally {
    button.disabled = false;
  }
});

byId("siteExportButton").addEventListener("click", () => {
  if (stateTools.siteResult) downloadJson(stateTools.siteResult, "aegisforge-website-audit.json");
});

function selectTool(name) {
  const ids = { website: "tool-site", source: "tool-source", finance: "tool-finance", scope: "tool-scope" };
  for (const [key, id] of Object.entries(ids)) byId(id).hidden = key !== name;
  resultsSection.hidden = name !== "source" || !state.result;
  for (const button of document.querySelectorAll(".tool-tab")) {
    const active = button.dataset.tool === name;
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", active ? "true" : "false");
  }
}

for (const button of document.querySelectorAll(".tool-tab")) {
  button.addEventListener("click", () => selectTool(button.dataset.tool));
}

financeInput.addEventListener("change", () => {
  const file = financeInput.files && financeInput.files[0];
  stateTools.financeFile = file || null;
  byId("financeFileName").textContent = file ? file.name + " · " + humanBytes(file.size) : "No file selected";
  financeButton.disabled = !file;
  byId("financeResults").hidden = true;
  setToolStatus("financeStatus", file ? "CSV selected. Ready for a read-only audit." : "No file has been selected.");
});

function renderFinanceResult(result) {
  const summary = byId("financeSummary");
  const findings = byId("financeFindings");
  summary.replaceChildren();
  findings.replaceChildren();
  for (const severity of ["critical", "high", "medium", "low", "info"]) {
    const cell = element("div", "summary-cell " + severity);
    cell.append(element("span", "summary-count", result.summary[severity] || 0));
    cell.append(element("span", "summary-label", severity));
    summary.append(cell);
  }
  byId("financeMeta").textContent = result.rows_analyzed + " rows inspected · " + Object.keys(result.columns_recognized || {}).length + " field types recognized";
  if (!result.findings.length) {
    findings.append(element("div", "empty-state", "No anomalies matched these checks. This is not proof that the financial data is correct."));
  } else {
    for (const finding of result.findings) {
      const card = element("article", "finding-card " + finding.severity);
      const top = element("div", "finding-top");
      top.append(element("span", "finding-rule", finding.code));
      top.append(element("span", "severity " + finding.severity, finding.severity));
      card.append(top);
      card.append(element("h3", "", finding.title));
      card.append(element("div", "finding-location", finding.row ? "CSV row " + finding.row : "Journal-level finding"));
      card.append(element("p", "finding-message", finding.detail));
      const recommendation = element("div", "remediation");
      recommendation.append(element("strong", "", "REVIEW"));
      recommendation.append(document.createTextNode(" " + finding.recommendation));
      card.append(recommendation);
      findings.append(card);
    }
  }
  byId("financeResults").hidden = false;
}

financeButton.addEventListener("click", async () => {
  const file = stateTools.financeFile;
  if (!file) return;
  if (file.size === 0 || file.size > 20 * 1024 * 1024) {
    setToolStatus("financeStatus", "Select a non-empty CSV no larger than 20 MB.", "error");
    return;
  }
  financeButton.disabled = true;
  setToolStatus("financeStatus", "Auditing the selected export locally. No account or institution is contacted.");
  try {
    const response = await fetch("/api/finance-audit", {
      method: "POST",
      headers: apiHeaders("text/csv"),
      body: file,
      cache: "no-store",
      credentials: "same-origin",
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "Financial audit failed (" + response.status + ").");
    stateTools.financeResult = payload;
    renderFinanceResult(payload);
    setToolStatus("financeStatus", "Audit complete. Review each candidate anomaly against the original evidence.", "success");
  } catch (error) {
    setToolStatus("financeStatus", error.message || "Financial audit failed.", "error");
  } finally {
    financeButton.disabled = !stateTools.financeFile;
  }
});

byId("financeExportButton").addEventListener("click", () => {
  if (stateTools.financeResult) downloadJson(stateTools.financeResult, "aegisforge-financial-audit.json");
});

function renderAssessmentPlan(plan) {
  const container = byId("scopeAssets");
  container.replaceChildren();
  byId("scopeResultTitle").textContent = plan.scope || "Assessment plan";
  byId("scopeMeta").textContent = plan.assets.length + " declared asset(s) · owner: " + plan.authorization.owner + " · basis: " + plan.authorization.basis;
  for (const asset of plan.assets) {
    const card = element("article", "scope-asset-card");
    const header = element("div", "scope-asset-heading");
    header.append(element("div", "eyebrow", asset.type_label));
    header.append(element("h3", "", asset.name));
    card.append(header);
    card.append(element("p", "scope-focus", "Focus: " + asset.focus_areas.join(" · ")));
    card.append(element("p", "scope-focus", "Declared interfaces: " + (asset.interfaces_declared.join(", ") || "none")));
    const list = element("div", "scope-test-list");
    for (const test of asset.tests) {
      const row = element("div", "scope-test");
      const testTitle = element("strong", "", test.id + " · " + test.title);
      row.append(testTitle);
      row.append(element("p", "", test.hypothesis));
      row.append(element("span", "scope-method", test.method.replaceAll("_", " ") + " · human approval required"));
      list.append(row);
    }
    card.append(list);
    container.append(card);
  }
  byId("scopeResults").hidden = false;
}

scopePlanButton.addEventListener("click", async () => {
  let manifest;
  try {
    manifest = JSON.parse(scopeEditor.value);
  } catch (error) {
    setToolStatus("scopeStatus", "The manifest is not valid JSON: " + error.message, "error");
    return;
  }
  scopePlanButton.disabled = true;
  setToolStatus("scopeStatus", "Validating authorization and preparing target-specific checks…");
  try {
    const response = await fetch("/api/assessment-plan", {
      method: "POST",
      headers: apiHeaders("application/json"),
      body: JSON.stringify(manifest),
      cache: "no-store",
      credentials: "same-origin",
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "Assessment plan could not be generated.");
    stateTools.scopeResult = payload;
    renderAssessmentPlan(payload);
    setToolStatus("scopeStatus", "Plan generated. No target was contacted and no test was executed.", "success");
  } catch (error) {
    setToolStatus("scopeStatus", error.message || "Assessment plan failed.", "error");
  } finally {
    scopePlanButton.disabled = false;
  }
});

byId("scopeResetButton").addEventListener("click", () => {
  scopeEditor.value = defaultScopeManifest;
  stateTools.scopeResult = null;
  byId("scopeResults").hidden = true;
  setToolStatus("scopeStatus", "The example is intentionally unapproved.");
});

byId("scopeExportButton").addEventListener("click", () => {
  if (stateTools.scopeResult) downloadJson(stateTools.scopeResult, "aegisforge-assessment-plan.json");
});

selectTool("website");

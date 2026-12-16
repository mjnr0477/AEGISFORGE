"use strict";

const MAX_ARCHIVE_BYTES = 8 * 1024 * 1024;
const state = { file: null, result: null, filter: "all", controller: null, cancelScan: null, financeFile: null, financeResult: null, scopeResult: null };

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
  state.file = null;
  scanButton.disabled = true;
  byId("fileRow").hidden = true;
  resultsSection.hidden = true;
  if (!file.name.toLowerCase().endsWith(".zip")) {
    setStatus("Choose a .zip archive. Other file types are not accepted.", "error");
    return;
  }
  if (file.size === 0) {
    setStatus("The selected archive is empty.", "error");
    return;
  }
  if (file.size > MAX_ARCHIVE_BYTES) {
    setStatus("The archive exceeds the 8 MB browser limit.", "error");
    return;
  }
  state.file = file;
  byId("fileName").textContent = file.name;
  byId("fileSize").textContent = humanBytes(file.size);
  byId("fileRow").hidden = false;
  scanButton.disabled = false;
  setStatus("Archive selected. Ready for a browser scan.");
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
    ["Imports", "imports"],
    ["Internal links", "dependency_edges"],
    ["Cross-file calls", "cross_file_calls"],
    ["Cycle groups", "circular_dependency_groups"]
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

  const dependencies = projectMap.dependencies || [];
  modules.append(element("div", "project-map-list-heading", "INTERNAL DEPENDENCIES"));
  if (!dependencies.length) {
    modules.append(element("div", "empty-state", "No imports resolved to another indexed Python module."));
  } else {
    for (const dependency of dependencies.slice(0, 24)) {
      const row = element("div", "project-dependency");
      const relation = dependency.resolution === "possible_submodule" ? "possible submodule" : "direct import";
      row.append(element("strong", "project-dependency-path",
        dependency.source_module + " → " + dependency.target_module));
      row.append(element("span", "project-dependency-meta",
        "line " + dependency.line + " · " + relation));
      modules.append(row);
    }
    if (dependencies.length > 24) {
      modules.append(element("div", "project-map-more",
        "And " + (dependencies.length - 24) + " more dependency edge(s). Export JSON for the full graph."));
    }
  }

  const crossCalls = projectMap.cross_file_calls || [];
  modules.append(element("div", "project-map-list-heading", "CROSS-FILE CALLS"));
  if (!crossCalls.length) {
    modules.append(element("div", "empty-state", "No calls could be resolved confidently across indexed modules."));
  } else {
    for (const call of crossCalls.slice(0, 24)) {
      const row = element("div", "project-dependency");
      row.append(element("strong", "project-dependency-path",
        call.source_module + "." + call.caller + " → " + call.target_module + "." + call.target_symbol));
      const resolution = call.resolution === "direct" ? "direct import" :
        call.resolution === "possible_submodule" ? "possible submodule" : "ambiguous import";
      row.append(element("span", "project-dependency-meta",
        "line " + call.line + " · " + resolution));
      modules.append(row);
    }
    if (crossCalls.length > 24) {
      modules.append(element("div", "project-map-more",
        "And " + (crossCalls.length - 24) + " more cross-file call(s). Export JSON for the full graph."));
    }
  }

  const cycles = projectMap.circular_dependencies || [];
  modules.append(element("div", "project-map-list-heading", "CIRCULAR IMPORT GROUPS"));
  if (!cycles.length) {
    modules.append(element("div", "empty-state", "No circular import groups were found."));
  } else {
    for (const cycle of cycles.slice(0, 16)) {
      const row = element("div", "project-dependency");
      row.append(element("strong", "project-dependency-path", cycle.modules.join(" ↔ ")));
      const details = cycle.resolution === "direct" ? "definite cycle" : "possible cycle";
      row.append(element("span", "project-dependency-meta",
        details + " · " + cycle.edge_count + " edge(s)" +
        (cycle.possible_edges ? " · " + cycle.possible_edges + " uncertain" : "")));
      for (const edge of (cycle.edges || []).slice(0, 8)) {
        const imported = edge.imported_name ? " " + edge.imported_name : "";
        row.append(element("span", "project-dependency-meta",
          edge.source_module + " → " + edge.target_module +
          " · line " + edge.line + " · " + edge.import_kind + imported));
      }
      if ((cycle.edges || []).length > 8) {
        row.append(element("span", "project-dependency-meta",
          "And " + ((cycle.edges || []).length - 8) + " more import edge(s)."));
      }
      modules.append(row);
    }
    if (cycles.length > 16) {
      modules.append(element("div", "project-map-more",
        "And " + (cycles.length - 16) + " more circular group(s). Export JSON for the full index."));
    }
  }

  if ((projectMap.warnings || []).length) {
    modules.append(element("div", "project-map-warning",
      (projectMap.warnings || []).length + " module warning(s). Check the scan warnings below."));
  }
}


async function osvRequest(url, options = {}) {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 18000);
  try {
    const response = await fetch(url, {
      ...options,
      mode: "cors",
      credentials: "omit",
      cache: "no-store",
      signal: controller.signal,
    });
    if (!response.ok) throw new Error("OSV returned HTTP " + response.status);
    return await response.json();
  } finally {
    window.clearTimeout(timeout);
  }
}

async function queryOsvDependencies(dependencies) {
  const findings = [];
  const errors = [];
  const advisoryCache = new Map();
  const batchSize = 1000;
  const maxPages = 10;
  const maxDetails = 150;
  const maxFindings = 20000;

  for (let offset = 0; offset < dependencies.length; offset += batchSize) {
    const batch = dependencies.slice(offset, offset + batchSize);
    let pending = batch.map((dependency, index) => ({ dependency, index, token: null, seen: new Set() }));
    for (let page = 1; page <= maxPages && pending.length; page += 1) {
      const queries = pending.map(item => {
        const query = {
          package: { name: item.dependency.name, ecosystem: item.dependency.ecosystem },
          version: item.dependency.version,
        };
        if (item.token) query.page_token = item.token;
        return query;
      });
      const response = await osvRequest("https://api.osv.dev/v1/querybatch", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify({ queries }),
      });
      const results = response && response.results;
      if (!Array.isArray(results) || results.length !== pending.length) {
        errors.push("OSV returned a result count that did not match the submitted package batch.");
        break;
      }
      const nextPending = [];
      for (let index = 0; index < pending.length; index += 1) {
        const item = pending[index];
        const result = results[index];
        if (!result || typeof result !== "object") {
          errors.push("OSV returned an invalid result for " + item.dependency.name + "@" + item.dependency.version);
          continue;
        }
        const vulns = Array.isArray(result.vulns) ? result.vulns : [];
        for (const vuln of vulns) {
          const id = vuln && vuln.id;
          if (typeof id !== "string" || !/^[A-Za-z0-9._-]{1,120}$/.test(id) || item.seen.has(id)) continue;
          item.seen.add(id);
          let record = advisoryCache.get(id);
          if (!record && !advisoryCache.has(id) && advisoryCache.size < maxDetails) {
            try {
              record = await osvRequest("https://api.osv.dev/v1/vulns/" + encodeURIComponent(id), {
                headers: { "Accept": "application/json" },
              });
              advisoryCache.set(id, record);
            } catch (error) {
              advisoryCache.set(id, null);
              errors.push("Could not load advisory " + id + ": " + (error.message || String(error)));
            }
          }
          if (!record) record = {};
          if (record.withdrawn) continue;
          const severity = Array.isArray(record.severity)
            ? record.severity.filter(item => item && typeof item.score === "string").map(item => item.score).slice(0, 3)
            : [];
          const references = Array.isArray(record.references)
            ? record.references.filter(item => item && typeof item.url === "string").map(item => item.url).slice(0, 4)
            : [];
          findings.push({
            ecosystem: item.dependency.ecosystem,
            package: item.dependency.name,
            version: item.dependency.version,
            sources: item.dependency.sources || [item.dependency.source || ""],
            id,
            summary: typeof record.summary === "string" ? record.summary.slice(0, 500) : "",
            modified: typeof vuln.modified === "string" ? vuln.modified : "",
            severity_vectors: severity,
            references,
            url: "https://osv.dev/vulnerability/" + encodeURIComponent(id),
          });
          if (findings.length >= maxFindings) {
            errors.push("OSV finding limit reached (" + maxFindings + "). Results may be incomplete.");
            return { findings, errors };
          }
        }
        if (result.next_page_token) {
          if (typeof result.next_page_token !== "string" || result.next_page_token.length > 2048 || /[\\r\\n\\0]/.test(result.next_page_token)) {
            errors.push("OSV returned an invalid pagination token for " + item.dependency.name + ".");
          } else {
            nextPending.push({ ...item, token: result.next_page_token });
          }
        }
      }
      pending = nextPending;
      if (pending.length && page === maxPages) {
        errors.push("OSV pagination stopped at the " + maxPages + "-page safety limit; results may be incomplete.");
      }
    }
  }
  return { findings, errors };
}

function renderDependencyAudit(report) {
  const stats = byId("dependencyStats");
  const findings = byId("dependencyFindings");
  const packages = byId("dependencyPackages");
  stats.replaceChildren();
  findings.replaceChildren();
  packages.replaceChildren();
  if (!report) {
    byId("dependencyMeta").textContent = "Dependency inventory unavailable.";
    byId("dependencyMode").textContent = "UNAVAILABLE";
    return;
  }
  byId("dependencyMode").textContent = report.online ? "OSV ONLINE" : "OFFLINE";
  const modeCopy = report.online
    ? (report.lookup_status === "failed" ? "OSV lookup failed" : report.lookup_status === "incomplete" ? "OSV lookup incomplete" : "OSV lookup completed")
    : "no network lookup was made";
  byId("dependencyMeta").textContent =
    (report.lockfiles_read || 0) + " lockfile(s) read · " +
    (report.dependency_count || 0) + " resolved package version(s) · " + modeCopy;
  for (const [label, value] of [
    ["Lockfiles", report.lockfiles_read || 0],
    ["Packages", report.dependency_count || 0],
    ["Advisories", (report.findings || []).length],
    ["Warnings", (report.errors || []).length],
  ]) {
    const tile = element("div", "project-map-stat");
    tile.append(element("span", "project-map-count", value));
    tile.append(element("span", "project-map-label", label));
    stats.append(tile);
  }
  const advisories = report.findings || [];
  if (!advisories.length) {
    let message = report.online
      ? "No OSV advisory matches were returned. Review warnings before interpreting this result."
      : "Offline inventory only. Enable the optional OSV.dev lookup before scanning to check known vulnerability advisories.";
    if (report.lookup_status === "failed" || report.lookup_status === "incomplete") {
      message = "The online lookup did not complete. Treat vulnerability status as unknown, not clean.";
    }
    findings.append(element("div", "empty-state", message));
  } else {
    for (const item of advisories) {
      const card = element("article", "finding-card");
      const top = element("div", "finding-top");
      top.append(element("span", "finding-rule", item.id));
      top.append(element("span", "severity", "ADVISORY"));
      card.append(top);
      card.append(element("h3", "", item.ecosystem + " · " + item.package + "@" + item.version));
      card.append(element("p", "finding-message", item.summary || "OSV advisory matched this resolved package version. Review the advisory record."));
      if ((item.severity_vectors || []).length) {
        card.append(element("div", "finding-location", "CVSS: " + item.severity_vectors.join(" · ")));
      }
      const link = element("a", "dependency-advisory-link", "Open advisory ↗");
      link.href = item.url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      card.append(link);
      card.append(element("div", "finding-location", "Lockfile: " + (item.sources || []).join(", ")));
      findings.append(card);
    }
  }
  if ((report.errors || []).length) {
    packages.append(element("div", "project-map-warning", report.errors.join(" · ")));
  }
  const dependencies = report.dependencies || [];
  packages.append(element("div", "project-map-list-heading", "RESOLVED DEPENDENCY INVENTORY"));
  if (!dependencies.length) {
    packages.append(element("div", "empty-state", "No supported resolved lockfile versions were found."));
    return;
  }
  for (const item of dependencies.slice(0, 40)) {
    const row = element("div", "project-module");
    row.append(element("strong", "project-module-name", item.ecosystem + " · " + item.name));
    row.append(element("span", "project-module-counts", item.version));
    packages.append(row);
  }
  if (dependencies.length > 40) {
    packages.append(element("div", "project-map-more",
      "Showing 40 of " + dependencies.length + " packages. Export JSON for the complete inventory."));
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


function runPythonJob(payload, transfer = [], onStatus = () => {}) {
  return new Promise((resolve, reject) => {
    let worker;
    let settled = false;
    try {
      worker = new Worker("./scan-worker.mjs", { type: "module" });
    } catch (error) {
      reject(error);
      return;
    }
    state.controller = worker;

    const finish = () => {
      if (state.controller === worker) state.controller = null;
      if (state.cancelScan === cancel) state.cancelScan = null;
      worker.terminate();
    };
    const cancel = () => {
      if (settled) return;
      settled = true;
      finish();
      reject(new DOMException("Task cancelled.", "AbortError"));
    };
    state.cancelScan = cancel;

    worker.onmessage = (event) => {
      const data = event.data || {};
      if (data.status) {
        onStatus(data.status);
        return;
      }
      if (settled) return;
      settled = true;
      finish();
      if (data.error) reject(new Error(data.error));
      else resolve(data.result);
    };
    worker.onerror = (event) => {
      if (settled) return;
      settled = true;
      finish();
      reject(new Error(event.message || "Browser Python worker failed."));
    };

    try {
      worker.postMessage(payload, transfer);
    } catch (error) {
      if (!settled) {
        settled = true;
        finish();
        reject(error);
      }
    }
  });
}

async function runScan() {
  if (!state.file || state.controller) return;
  scanButton.disabled = true;
  cancelButton.hidden = false;
  progress.hidden = false;
  dropZone.setAttribute("aria-disabled", "true");
  byId("removeFile").disabled = true;
  setStatus("Starting the browser Python engine. Your project ZIP stays on this device.");
  try {
    const archive = await state.file.arrayBuffer();
    const result = await runPythonJob({ type: "scan", archive }, [archive], setStatus);
    if (byId("dependencyOnline").checked && result.dependency_audit) {
      setStatus("Checking package coordinates against OSV.dev. No source code or ZIP content is sent.");
      result.dependency_audit.online = true;
      result.dependency_audit.database = "OSV.dev";
      try {
        const osv = await queryOsvDependencies(result.dependency_audit.dependencies || []);
        result.dependency_audit.findings = osv.findings;
        result.dependency_audit.errors = [
          ...(result.dependency_audit.errors || []),
          ...osv.errors,
        ];
        result.dependency_audit.lookup_status = osv.errors.length ? "incomplete" : "complete";
      } catch (error) {
        result.dependency_audit.lookup_status = "failed";
        result.dependency_audit.errors = [
          ...(result.dependency_audit.errors || []),
          "OSV lookup failed; vulnerability status is unknown: " + (error.message || String(error)),
        ];
      }
    }
    showResult(result);
    if (result.dependency_audit?.lookup_status === "failed") {
      setStatus("Source scan complete; OSV lookup failed. Review the dependency warning.", "error");
    } else if (result.dependency_audit?.lookup_status === "incomplete") {
      setStatus("Source scan complete; OSV lookup incomplete. Review the dependency warnings.", "error");
    } else {
      setStatus("Scan complete. Your project archive stayed in this browser. Review findings in context.", "success");
    }
  } catch (error) {
    if (error.name === "AbortError") setStatus("Scan cancelled. No project files were uploaded or saved.");
    else setStatus(error.message || "The browser scan failed.", "error");
  } finally {
    if (state.controller) {
      state.controller.terminate();
      state.controller = null;
    }
    state.cancelScan = null;
    scanButton.disabled = !state.file;
    cancelButton.hidden = true;
    progress.hidden = true;
    dropZone.removeAttribute("aria-disabled");
    byId("removeFile").disabled = false;
  }
}

function cancelScan() {
  if (state.cancelScan) state.cancelScan();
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


const financeInput = byId("financeFile");
const financeButton = byId("financeRunButton");
const scopeEditor = byId("scopeManifest");
const scopeButton = byId("scopePlanButton");
const defaultScopeManifest = scopeEditor.value;

function toolStatus(id, message, tone = "") {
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

function selectTool(name) {
  byId("tool-software").hidden = name !== "software";
  byId("tool-finance").hidden = name !== "finance";
  byId("tool-scope").hidden = name !== "scope";
  byId("results").hidden = name !== "software" || !state.result;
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
  state.financeFile = file || null;
  byId("financeFileName").textContent = file ? file.name + " · " + humanBytes(file.size) : "No file selected";
  financeButton.disabled = !file;
  byId("financeResults").hidden = true;
  toolStatus("financeStatus", file ? "CSV selected. Ready for a read-only browser audit." : "Select a CSV export to begin.");
});

function renderFinanceResult(result) {
  const summary = byId("financeSummary");
  const findings = byId("financeFindings");
  summary.replaceChildren();
  findings.replaceChildren();
  for (const severity of ["critical", "high", "medium", "low", "info"]) {
    const tile = element("div", "summary-cell " + severity);
    tile.append(element("span", "summary-count", result.summary[severity] || 0));
    tile.append(element("span", "summary-label", severity));
    summary.append(tile);
  }
  byId("financeMeta").textContent = result.rows_analyzed + " rows inspected · " +
    Object.keys(result.columns_recognized || {}).length + " field types recognized";
  if (!result.findings.length) {
    findings.append(element("div", "empty-state", "No anomalies matched these checks. This is not proof that the financial data is correct."));
  } else {
    for (const item of result.findings) {
      const card = element("article", "finding-card " + item.severity);
      const top = element("div", "finding-top");
      top.append(element("span", "finding-rule", item.code));
      top.append(element("span", "severity " + item.severity, item.severity));
      card.append(top);
      card.append(element("h3", "", item.title));
      card.append(element("div", "finding-location", item.row ? "CSV row " + item.row : "Journal-level finding"));
      card.append(element("p", "finding-message", item.detail));
      const recommendation = element("div", "remediation");
      recommendation.append(element("strong", "", "REVIEW"));
      recommendation.append(document.createTextNode(" " + item.recommendation));
      card.append(recommendation);
      findings.append(card);
    }
  }
  byId("financeResults").hidden = false;
}

async function runFinanceAudit() {
  const file = state.financeFile;
  if (!file || state.controller) return;
  if (file.size === 0 || file.size > 20 * 1024 * 1024) {
    toolStatus("financeStatus", "Choose a non-empty CSV no larger than 20 MB.", "error");
    return;
  }
  financeButton.disabled = true;
  toolStatus("financeStatus", "Starting the browser Python engine. The CSV is not uploaded.");
  try {
    const csv = await file.arrayBuffer();
    const report = await runPythonJob({ type: "finance", csv }, [csv],
      message => toolStatus("financeStatus", message));
    state.financeResult = report;
    renderFinanceResult(report);
    toolStatus("financeStatus", "Financial audit completed in this browser. Review every anomaly against original records.", "success");
  } catch (error) {
    toolStatus("financeStatus", error.message || "Financial audit failed.", "error");
  } finally {
    financeButton.disabled = !state.financeFile;
  }
}
financeButton.addEventListener("click", runFinanceAudit);
byId("financeExportButton").addEventListener("click", () => {
  if (state.financeResult) downloadJson(state.financeResult, "aegisforge-financial-audit.json");
});

function renderAssessmentPlan(plan) {
  const container = byId("scopeAssets");
  container.replaceChildren();
  byId("scopeResultTitle").textContent = plan.scope || "Assessment plan";
  byId("scopeMeta").textContent = plan.assets.length + " declared asset(s) · owner: " +
    plan.authorization.owner + " · basis: " + plan.authorization.basis;
  for (const asset of plan.assets) {
    const card = element("article", "scope-asset-card");
    const heading = element("div", "scope-asset-heading");
    heading.append(element("div", "eyebrow", asset.type_label));
    heading.append(element("h3", "", asset.name));
    card.append(heading);
    card.append(element("p", "scope-focus", "Focus: " + asset.focus_areas.join(" · ")));
    card.append(element("p", "scope-focus", "Declared interfaces: " + (asset.interfaces_declared.join(", ") || "none")));
    const list = element("div", "scope-test-list");
    for (const test of asset.tests) {
      const row = element("div", "scope-test");
      row.append(element("strong", "", test.id + " · " + test.title));
      row.append(element("p", "", test.hypothesis));
      row.append(element("span", "scope-method", test.method.replaceAll("_", " ") + " · human approval required"));
      list.append(row);
    }
    card.append(list);
    container.append(card);
  }
  byId("scopeResults").hidden = false;
}

async function runAssessmentPlan() {
  let manifest;
  try {
    manifest = JSON.parse(scopeEditor.value);
  } catch (error) {
    toolStatus("scopeStatus", "The manifest is not valid JSON: " + error.message, "error");
    return;
  }
  scopeButton.disabled = true;
  toolStatus("scopeStatus", "Starting the browser Python engine and validating the authorization boundary.");
  try {
    const plan = await runPythonJob({ type: "scope", manifest: JSON.stringify(manifest) },
      [], message => toolStatus("scopeStatus", message));
    state.scopeResult = plan;
    renderAssessmentPlan(plan);
    toolStatus("scopeStatus", "Plan generated. No target was contacted and no test was executed.", "success");
  } catch (error) {
    toolStatus("scopeStatus", error.message || "Assessment plan could not be generated.", "error");
  } finally {
    scopeButton.disabled = false;
  }
}
scopeButton.addEventListener("click", runAssessmentPlan);
byId("scopeResetButton").addEventListener("click", () => {
  scopeEditor.value = defaultScopeManifest;
  state.scopeResult = null;
  byId("scopeResults").hidden = true;
  toolStatus("scopeStatus", "The example is intentionally unapproved.");
});
byId("scopeExportButton").addEventListener("click", () => {
  if (state.scopeResult) downloadJson(state.scopeResult, "aegisforge-assessment-plan.json");
});

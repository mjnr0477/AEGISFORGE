"use strict";

const API = "https://aegisforge-agent.onrender.com";
const $ = (id) => document.getElementById(id);
const state = { lane: "all", targets: [], busy: false };

async function api(path, timeout = 120000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const response = await fetch(API + path, {
      method: "GET",
      headers: { "Accept": "application/json" },
      signal: controller.signal,
      mode: "cors",
      credentials: "omit"
    });
    let data;
    try { data = await response.json(); }
    catch { throw new Error("The agent returned an unreadable response."); }
    if (!response.ok) throw new Error(data.error || ("Agent request failed (" + response.status + ")."));
    return data;
  } catch (error) {
    if (error.name === "AbortError") throw new Error("The hosted agent took too long to respond. It may be waking from its free-service sleep.");
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

function setStatus(id, message, tone = "") {
  const node = $(id);
  node.textContent = message;
  node.className = "discovery-status" + (tone ? " " + tone : "");
}

function setBusy(value) {
  state.busy = value;
  document.body.classList.toggle("loading", value);
  $("discoverAll").disabled = value;
  $("siteCheckButton").disabled = value;
}

function node(tag, className, text) {
  const item = document.createElement(tag);
  if (className) item.className = className;
  if (text !== undefined) item.textContent = String(text);
  return item;
}

function formatStars(value) {
  const number = Number(value || 0);
  return number >= 1000 ? (number / 1000).toFixed(1).replace(/\.0$/, "") + "k stars" : number + " stars";
}

function renderTargets(targets) {
  const grid = $("targetGrid");
  grid.replaceChildren();
  if (!targets.length) {
    grid.append(node("div", "empty-state", "No results were returned for this category. Try discovery again later."));
    return;
  }
  for (const target of targets) {
    const card = node("article", "target-card");
    const top = node("div", "target-top");
    top.append(node("span", "target-lane", target.lane_label || target.lane));
    top.append(node("span", "target-stars", formatStars(target.stars)));
    card.append(top);
    card.append(node("h3", "", target.repository || target.name));
    card.append(node("p", "", target.description || "No public description."));
    const meta = node("div", "target-meta");
    meta.append(node("span", "", target.language || "Language not specified"));
    if (target.updated_at) meta.append(node("span", "", "Updated " + String(target.updated_at).slice(0, 10)));
    card.append(meta);
    const actions = node("div", "target-actions");
    const inspect = node("button", "mini-button primary", "Inspect source");
    inspect.type = "button";
    inspect.addEventListener("click", () => inspectRepo(target));
    actions.append(inspect);
    if (target.homepage) {
      const site = node("button", "mini-button", "Check linked website");
      site.type = "button";
      site.addEventListener("click", () => inspectSite(target.homepage));
      actions.append(site);
    }
    const source = node("a", "mini-button", "Open repository ↗");
    source.href = target.repository_url || ("https://github.com/" + encodeURIComponent(target.repository));
    source.target = "_blank";
    source.rel = "noopener noreferrer";
    actions.append(source);
    card.append(actions);
    grid.append(card);
  }
}

async function discover(lane = state.lane) {
  if (state.busy) return;
  setBusy(true);
  setStatus("discoveryStatus", "Searching public projects across " + (lane === "all" ? "all four areas" : lane) + ". The agent is gathering live repository candidates…");
  $("targetGrid").replaceChildren(node("div", "empty-state", "Discovery in progress…"));
  try {
    const result = await api("/api/discover?lane=" + encodeURIComponent(lane), 90000);
    state.targets = result.targets || [];
    renderTargets(state.targets);
    setStatus("discoveryStatus", "Discovery complete. " + state.targets.length + " public project candidates found from " + (result.source || "public sources") + ".", "success");
  } catch (error) {
    renderTargets([]);
    setStatus("discoveryStatus", error.message, "error");
  } finally {
    setBusy(false);
  }
}

function renderFindingList(container, findings) {
  const list = node("div", "finding-list");
  if (!findings || !findings.length) {
    list.append(node("div", "empty-state", "No matching findings were produced by this assessment. That is not a security certification."));
    container.append(list);
    return;
  }
  for (const finding of findings) {
    const severity = String(finding.severity || "info").toLowerCase();
    const card = node("article", "finding " + severity);
    const title = node("h4");
    title.append(node("span", "severity", severity));
    title.append(document.createTextNode(finding.title || finding.id || finding.rule_id || "Finding"));
    card.append(title);
    if (finding.message) card.append(node("p", "", finding.message));
    if (finding.path) card.append(node("p", "", finding.path + (finding.line ? ":" + finding.line : "")));
    if (finding.evidence) card.append(node("p", "", "Evidence: " + finding.evidence));
    if (finding.remediation) card.append(node("p", "", "Suggested fix: " + finding.remediation));
    list.append(card);
  }
  container.append(list);
}

function addStats(parent, summary) {
  const values = [
    ["Critical", summary.critical || 0], ["High", summary.high || 0],
    ["Medium", summary.medium || 0], ["Low", summary.low || 0]
  ];
  const stats = node("div", "report-stats");
  for (const [label, value] of values) {
    const item = node("div", "stat");
    item.append(node("strong", "", value));
    item.append(node("span", "", label));
    stats.append(item);
  }
  parent.append(stats);
}

function showReport(title, subtitle, builder) {
  $("reportTitle").textContent = title;
  $("reportSub").textContent = subtitle || "";
  const body = $("reportBody");
  body.replaceChildren();
  builder(body);
  $("reportPanel").hidden = false;
  $("reportPanel").scrollIntoView({ behavior: "smooth", block: "start" });
}

async function inspectRepo(target) {
  if (state.busy) return;
  const repository = typeof target === "string" ? target : target.repository;
  const metadata = typeof target === "string" ? {} : target;
  const params = new URLSearchParams({
    repo: repository,
    branch: metadata.default_branch || "main",
    homepage: metadata.homepage || "",
    description: metadata.description || "",
    language: metadata.language || ""
  });
  setBusy(true);
  setStatus("discoveryStatus", "Inspecting public source for " + repository + ". Downloading a bounded archive, then running static and dependency analysis…");
  try {
    const result = await api("/api/inspect?" + params.toString(), 180000);
    showReport("Source assessment · " + result.repository,
      (result.language || "Mixed source") + " · " + result.source_files_inspected + " supported files inspected · " + (result.stars || 0) + " stars",
      (body) => {
        const analysis = result.static_analysis || {};
        addStats(body, analysis.summary || {});
        const headline = node("div", "report-note", "Static analysis: " + (analysis.complete ? "completed without traversal warnings" : "incomplete or warning-bearing") + ". Scanned " + (analysis.scanned_files || 0) + " source files. No project code was executed.");
        body.append(headline);
        body.append(node("h3", "", "Code findings"));
        renderFindingList(body, analysis.findings || []);
        const dependency = result.dependency_audit || {};
        body.append(node("h3", "", "Dependency intelligence"));
        body.append(node("p", "report-note", (dependency.dependency_count || 0) + " resolved dependencies inspected. OSV lookup " + (dependency.online ? "was requested." : "was not available.") + " Advisory matches require version and reachability review."));
        renderFindingList(body, dependency.findings || []);
        const plan = node("section", "fix-plan");
        plan.append(node("h3", "", "Remediation pathways"));
        if (!(result.fix_plan || []).length) {
          plan.append(node("p", "report-note", "No automatic fix proposal was generated by the supported rules. A clean static report does not establish that the project is secure."));
        } else {
          for (const action of result.fix_plan.slice(0, 60)) {
            const row = node("div", "fix-item");
            row.append(node("strong", "", (action.severity || "review").toUpperCase() + " · " + (action.finding || "Recommended action")));
            if (action.location) row.append(node("p", "", "Location: " + action.location));
            row.append(node("p", "", action.recommended_change || "Review the advisory and prepare a maintainer-approved patch."));
            row.append(node("p", "report-note", action.execution === "proposal_only" ? "Proposal only — target files were not changed." : ""));
            plan.append(row);
          }
        }
        body.append(plan);
        body.append(node("p", "report-note", result.assessment_boundary || ""));
        body.append(node("p", "report-note", "No remote files were modified and no pull request was submitted. The repository is publicly visible, but that does not authorize AegisForge to change it."));
      });
    setStatus("discoveryStatus", "Assessment finished for " + repository + ". Review the evidence and remediation plan below.", "success");
  } catch (error) {
    setStatus("discoveryStatus", error.message, "error");
  } finally {
    setBusy(false);
  }
}

async function inspectSite(url) {
  if (state.busy) return;
  setBusy(true);
  setStatus("siteStatus", "Performing one passive TLS and HTTP header check for " + url + "…");
  try {
    const result = await api("/api/site-check?url=" + encodeURIComponent(url), 50000);
    $("siteAddress").value = result.url || url;
    showReport("Website check · " + (result.hostname || url),
      "HTTP " + (result.http_status || result.status || "not available") + (result.tls ? " · " + result.tls : ""),
      (body) => {
        addStats(body, (result.findings || []).reduce((counts, finding) => {
          const key = String(finding.severity || "low").toLowerCase();
          counts[key] = (counts[key] || 0) + 1;
          return counts;
        }, {}));
        renderFindingList(body, result.findings || []);
        body.append(node("p", "report-note", result.assessment || "Passive check only."));
        if (result.redirect_location) body.append(node("p", "report-note", "Redirect observed but not followed: " + result.redirect_location));
        for (const limit of result.limitations || []) body.append(node("p", "report-note", "Limit: " + limit));
      });
    setStatus("siteStatus", "Website review completed. This is a passive hardening review, not an exploitation test.", "success");
  } catch (error) {
    setStatus("siteStatus", error.message, "error");
  } finally {
    setBusy(false);
  }
}

async function checkHealth() {
  try {
    const result = await api("/health", 45000);
    $("healthDot").className = "status-dot online";
    $("healthTitle").textContent = "AegisForge agent is online";
    $("healthMessage").textContent = "Discovery and analysis service ready · " + (result.version || "hosted");
  } catch (error) {
    $("healthDot").className = "status-dot offline";
    $("healthTitle").textContent = "Agent is waking or unreachable";
    $("healthMessage").textContent = error.message;
  }
}

$("discoverAll").addEventListener("click", () => discover("all"));
document.querySelectorAll(".lane").forEach((button) => {
  button.addEventListener("click", () => {
    document.querySelectorAll(".lane").forEach((item) => {
      const active = item === button;
      item.classList.toggle("active", active);
      item.setAttribute("aria-pressed", active ? "true" : "false");
    });
    state.lane = button.dataset.lane;
    discover(state.lane);
  });
});
$("siteCheckButton").addEventListener("click", () => {
  const value = $("siteAddress").value.trim();
  if (!value) {
    setStatus("siteStatus", "Enter a public website address, or choose a discovered project with a linked homepage.", "error");
    return;
  }
  inspectSite(value);
});
$("siteAddress").addEventListener("keydown", (event) => {
  if (event.key === "Enter") $("siteCheckButton").click();
});
$("closeReport").addEventListener("click", () => { $("reportPanel").hidden = true; });
async function startAgent() {
  await checkHealth();
  await discover("all");
}
startAgent();

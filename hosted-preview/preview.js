"use strict";

const REPORTS = {
  "payment-api": {
    name: "Payment API",
    description: "An illustrative Python webhook project",
    scannedFiles: 8,
    skippedFiles: 1,
    modules: 4,
    classes: 3,
    functions: 12,
    imports: 9,
    findings: [
      {rule_id:"AF-FLOW-003",severity:"high",title:"Untrusted input reaches SQL query text",path:"payments/store.py",line:42,column:9,message:"A value derived from a request field flows into the SQL query string passed to execute().",evidence:"query = f\"SELECT * FROM payments WHERE reference = '{reference}'\"\ndb.execute(query)",remediation:"Keep SQL text constant and pass untrusted values separately through parameterized query arguments."},
      {rule_id:"AF-PY-002",severity:"high",title:"Subprocess shell enabled",path:"payments/export.py",line:28,column:5,message:"A subprocess call enables a command shell. This can turn untrusted command fragments into executable shell syntax.",evidence:"subprocess.run(command, shell=True, check=True)",remediation:"Pass an argument list and keep shell=False. Validate each argument."},
      {rule_id:"AF-PAY-001",severity:"medium",title:"Webhook signature uses ordinary equality",path:"payments/webhooks.py",line:31,column:5,message:"A received signature appears to be compared with an expected signature using ordinary equality.",evidence:"if received_signature == expected_signature:",remediation:"Use hmac.compare_digest over the exact raw request-body signature before trusting payment or webhook fields."},
      {rule_id:"AF-CFG-001",severity:"medium",title:"Debug mode enabled",path:"config.py",line:7,column:1,message:"A configuration line appears to enable debug mode.",evidence:"DEBUG = True",remediation:"Disable debug mode in production and avoid exposing detailed errors."}
    ],
    structure: [
      ["payments/api.py","3 functions · 2 imports"],
      ["payments/store.py","2 functions · 1 class"],
      ["payments/webhooks.py","4 functions · 1 class"],
      ["payments/export.py","3 functions · 1 class"]
    ],
    dependencies: 6
  },
  "container-stack": {
    name: "Container stack",
    description: "Illustrative Docker, Kubernetes and Terraform configuration",
    scannedFiles: 11,
    skippedFiles: 2,
    modules: 0,
    classes: 0,
    functions: 0,
    imports: 0,
    findings: [
      {rule_id:"AF-CON-001",severity:"high",title:"Privileged container mode enabled",path:"k8s/worker.yaml",line:24,column:1,message:"A container configuration enables privileged mode, granting broader host-level access than a typical workload needs.",evidence:"securityContext:\n  privileged: true",remediation:"Disable privileged mode and grant only required Linux capabilities."},
      {rule_id:"AF-CON-002",severity:"high",title:"Host filesystem path mounted",path:"k8s/worker.yaml",line:31,column:1,message:"A hostPath volume exposes a node filesystem path to the container.",evidence:"volumes:\n  - name: host-root\n    hostPath:\n      path: /",remediation:"Prefer scoped persistent volumes and read-only mounts."},
      {rule_id:"AF-TF-001",severity:"high",title:"Public remote-administration ingress",path:"infra/network.tf",line:18,column:1,message:"A security-group ingress rule appears to expose SSH or RDP to all IPv4 or IPv6 addresses.",evidence:"from_port   = 22\nto_port     = 22\ncidr_blocks = [\"0.0.0.0/0\"]",remediation:"Restrict administrative access to a trusted CIDR, VPN, bastion, or identity-aware access path."}
    ],
    structure: [],
    dependencies: 0
  },
  "frontend-app": {
    name: "Frontend app",
    description: "Illustrative JavaScript and TypeScript project",
    scannedFiles: 14,
    skippedFiles: 3,
    modules: 0,
    classes: 0,
    functions: 0,
    imports: 0,
    findings: [
      {rule_id:"AF-JS-001",severity:"high",title:"Dynamic JavaScript evaluation",path:"src/runtime.js",line:54,column:1,message:"eval() or the Function constructor dynamically evaluates JavaScript.",evidence:"const result = eval(userExpression);",remediation:"Avoid dynamic evaluation; use explicit operations and treat input as data."},
      {rule_id:"AF-JS-002",severity:"medium",title:"Potential unsafe HTML injection",path:"src/components/notice.js",line:19,column:1,message:"Code assigns to innerHTML, which may interpret untrusted markup.",evidence:"notice.innerHTML = message;",remediation:"Prefer textContent or safe DOM APIs; sanitize intentionally supported HTML."}
    ],
    structure: [],
    dependencies: 0
  }
};

const state = { selected: "payment-api", filter: "all" };
const byId = (id) => document.getElementById(id);

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = String(text);
  return element;
}

function summaryCounts(findings) {
  const counts = {critical:0,high:0,medium:0,low:0,info:0};
  for (const finding of findings) counts[finding.severity] = (counts[finding.severity] || 0) + 1;
  return counts;
}

function renderSummary(report) {
  const target = byId("summaryGrid");
  target.replaceChildren();
  const counts = summaryCounts(report.findings);
  for (const level of ["critical","high","medium","low","info"]) {
    const tile = node("div","summary-cell " + level);
    tile.append(node("strong","summary-count",counts[level]));
    tile.append(node("span","summary-label",level));
    target.append(tile);
  }
}

function renderFinding(finding) {
  const card = node("article","finding-card " + finding.severity);
  const top = node("div","finding-top");
  top.append(node("span","finding-rule",finding.rule_id));
  top.append(node("span","severity " + finding.severity,finding.severity));
  card.append(top);
  card.append(node("h3","",finding.title));
  card.append(node("div","finding-location",finding.path + ":" + finding.line + ":" + finding.column));
  card.append(node("p","finding-message",finding.message));
  card.append(node("div","evidence-label","ILLUSTRATIVE SOURCE EVIDENCE"));
  card.append(node("pre","evidence",finding.evidence));
  const fix = node("p","remediation");
  fix.append(node("strong","","REMEDIATION "));
  fix.append(document.createTextNode(finding.remediation));
  card.append(fix);
  return card;
}

function renderFindings(report) {
  const target = byId("findingList");
  target.replaceChildren();
  const visible = state.filter === "all" ? report.findings : report.findings.filter(item => item.severity === state.filter);
  if (!visible.length) {
    target.append(node("p","empty","No sample findings match this filter."));
    return;
  }
  for (const finding of visible) target.append(renderFinding(finding));
}

function renderStructure(report) {
  const stats = byId("structureStats");
  const modules = byId("moduleList");
  stats.replaceChildren();
  modules.replaceChildren();
  for (const [label,value] of [
    ["Modules",report.modules],["Classes",report.classes],["Functions",report.functions],
    ["Imports",report.imports],["Internal links",report.dependencies]
  ]) {
    const item = node("div","structure-stat");
    item.append(node("strong","",value));
    item.append(node("span","",label));
    stats.append(item);
  }
  if (!report.structure.length) {
    modules.append(node("p","empty","This sample focuses on configuration findings; the Python structure mapper is not represented in this fixture."));
    return;
  }
  for (const [path,description] of report.structure) {
    const item = node("div","module-row");
    item.append(node("strong","",path));
    item.append(node("span","",description));
    modules.append(item);
  }
}

function render(report) {
  byId("report-title").textContent = report.name;
  byId("reportMeta").textContent = report.scannedFiles + " sample files · " + report.skippedFiles + " skipped · static example only";
  renderSummary(report);
  renderFindings(report);
  renderStructure(report);
  byId("report").hidden = false;
  byId("report").scrollIntoView({behavior:window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth",block:"start"});
}

function selectSample(id) {
  const report = REPORTS[id];
  if (!report) return;
  state.selected = id;
  state.filter = "all";
  for (const button of document.querySelectorAll("[data-sample]")) {
    const active = button.dataset.sample === id;
    button.classList.toggle("selected",active);
    button.setAttribute("aria-pressed",active ? "true" : "false");
  }
  byId("selectedName").textContent = report.name;
  byId("selectedDescription").textContent = report.description;
  for (const button of document.querySelectorAll("[data-filter]")) {
    const active = button.dataset.filter === "all";
    button.classList.toggle("active",active);
    button.setAttribute("aria-pressed",active ? "true" : "false");
  }
  byId("report").hidden = true;
}

function exportSample() {
  const report = REPORTS[state.selected];
  if (!report) return;
  const payload = {
    preview:"AegisForge static demonstration fixture",
    live_scan:false,
    disclaimer:"Illustrative sample data only. This file is not a scan of a user project.",
    project:report.name,
    scanned_files:report.scannedFiles,
    skipped_files:report.skippedFiles,
    summary:summaryCounts(report.findings),
    findings:report.findings,
    project_map:{
      summary:{
        modules:report.modules,classes:report.classes,functions:report.functions,
        imports:report.imports,dependency_edges:report.dependencies
      },
      modules:report.structure.map(([path,description])=>({path,description}))
    }
  };
  const blob = new Blob([JSON.stringify(payload,null,2)],{type:"application/json"});
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "aegisforge-sample-report.json";
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

document.querySelectorAll("[data-sample]").forEach(button => {
  button.addEventListener("click",() => selectSample(button.dataset.sample));
});
document.querySelectorAll("[data-filter]").forEach(button => {
  button.addEventListener("click",() => {
    state.filter = button.dataset.filter;
    document.querySelectorAll("[data-filter]").forEach(item => {
      const active = item === button;
      item.classList.toggle("active",active);
      item.setAttribute("aria-pressed",active ? "true" : "false");
    });
    renderFindings(REPORTS[state.selected]);
  });
});
byId("showReport").addEventListener("click",() => render(REPORTS[state.selected]));
byId("exportReport").addEventListener("click",exportSample);
selectSample(state.selected);

const assert = require("node:assert/strict");
const playwrightModule = process.env.PLAYWRIGHT_MODULE;
if (!playwrightModule) {
  throw new Error("PLAYWRIGHT_MODULE must point to the installed Playwright package.");
}
const { chromium } = require(playwrightModule);

const API = "https://aegisforge-agent.onrender.com";
const repositories = {
  all: [
    { lane: "web", lane_label: "Websites & web applications", repository: "sample/web-app", repository_url: "https://github.com/sample/web-app", name: "web-app", description: "Sample web application", language: "JavaScript", stars: 250, updated_at: "2026-12-17T00:00:00Z", default_branch: "main", homepage: "https://web.example.test/" },
    { lane: "software", lane_label: "Software", repository: "sample/core-tool", repository_url: "https://github.com/sample/core-tool", name: "core-tool", description: "Sample software project", language: "Python", stars: 700, updated_at: "2026-12-16T00:00:00Z", default_branch: "main", homepage: null },
    { lane: "ai", lane_label: "AI & machine learning", repository: "sample/ai-engine", repository_url: "https://github.com/sample/ai-engine", name: "ai-engine", description: "Sample machine-learning project", language: "Python", stars: 500, updated_at: "2026-12-15T00:00:00Z", default_branch: "main", homepage: null },
    { lane: "robotics", lane_label: "Robotics", repository: "sample/robot-controller", repository_url: "https://github.com/sample/robot-controller", name: "robot-controller", description: "Sample C++ robotics controller", language: "C++", stars: 120, updated_at: "2026-12-14T00:00:00Z", default_branch: "main", homepage: "https://robot.example.test/" }
  ],
  robotics: [
    { lane: "robotics", lane_label: "Robotics", repository: "sample/robot-controller", repository_url: "https://github.com/sample/robot-controller", name: "robot-controller", description: "Sample C++ robotics controller", language: "C++", stars: 120, updated_at: "2026-12-14T00:00:00Z", default_branch: "main", homepage: "https://robot.example.test/" }
  ]
};

function jsonResponse(body) {
  return {
    status: 200,
    contentType: "application/json",
    headers: { "Access-Control-Allow-Origin": "*" },
    body: JSON.stringify(body)
  };
}

async function main() {
  const browser = await chromium.launch({
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"]
  });
  const page = await browser.newPage();
  const pageErrors = [];
  const failedRequests = [];
  const calls = [];
  page.on("pageerror", error => pageErrors.push(error.message));
  page.on("requestfailed", request => {
    failedRequests.push(request.method() + " " + request.url() + ": " + request.failure()?.errorText);
  });

  await page.route(API + "/**", async route => {
    const requestUrl = new URL(route.request().url());
    calls.push(requestUrl.pathname + requestUrl.search);
    if (requestUrl.pathname === "/health") {
      return route.fulfill(jsonResponse({
        service: "AegisForge hosted agent",
        status: "ready",
        version: "0.7.0-agent",
        capabilities: ["public-target-discovery", "source-static-analysis", "passive-website-check"]
      }));
    }
    if (requestUrl.pathname === "/api/discover") {
      const lane = requestUrl.searchParams.get("lane") || "all";
      const targets = repositories[lane] || repositories.all.filter(item => item.lane === lane);
      return route.fulfill(jsonResponse({
        lane,
        count: targets.length,
        targets,
        source: "GitHub public repository search"
      }));
    }
    if (requestUrl.pathname === "/api/inspect") {
      assert.equal(requestUrl.searchParams.get("repo"), "sample/robot-controller");
      assert.equal(requestUrl.searchParams.get("branch"), "main");
      return route.fulfill(jsonResponse({
        repository: "sample/robot-controller",
        repository_url: "https://github.com/sample/robot-controller",
        description: "Sample C++ robotics controller",
        language: "C++",
        default_branch: "main",
        stars: 120,
        source_files_inspected: 12,
        static_analysis: {
          complete: true,
          scanned_files: 12,
          skipped_files: 0,
          summary: { critical: 0, high: 1, medium: 1, low: 0, info: 0 },
          findings: [{
            rule_id: "AF-C-001",
            severity: "medium",
            title: "Potential unsafe C/C++ memory API",
            message: "An unbounded string operation needs review.",
            path: "firmware/controller.cpp",
            line: 44,
            evidence: "strcpy(buffer, command);",
            remediation: "Use a bounded operation and validate destination capacity."
          }]
        },
        dependency_audit: { online: true, dependency_count: 3, findings: [], errors: [] },
        fix_plan: [{
          source: "static-analysis",
          finding: "Potential unsafe C/C++ memory API",
          severity: "medium",
          location: "firmware/controller.cpp:44",
          recommended_change: "Use a bounded operation and validate destination capacity.",
          execution: "proposal_only"
        }],
        assessment_boundary: "Read-only static assessment. Findings require review."
      }));
    }
    if (requestUrl.pathname === "/api/site-check") {
      return route.fulfill(jsonResponse({
        url: "https://robot.example.test/",
        hostname: "robot.example.test",
        http_status: 200,
        tls: "TLSv1.3",
        findings: [{
          rule_id: "WEB_CSP_MISSING",
          severity: "medium",
          title: "Content Security Policy is not advertised",
          evidence: "Content-Security-Policy response header is absent.",
          remediation: "Define a restrictive Content-Security-Policy."
        }],
        finding_count: 1,
        assessment: "Passive HEAD and TLS review only.",
        limitations: ["No crawling or application testing was performed."]
      }));
    }
    return route.fulfill({ status: 404, body: "Not found" });
  });

  try {
    const response = await page.goto("http://127.0.0.1:8765/", {
      waitUntil: "domcontentloaded",
      timeout: 30000
    });
    assert.equal(response.status(), 200, "discovery homepage should load");
    assert.match(await page.title(), /AEGISFORGE/);

    await page.waitForFunction(
      () => document.querySelector("#targetGrid")?.children.length === 4,
      null,
      { timeout: 15000 }
    );
    assert.match(await page.locator("#healthTitle").textContent(), /agent is online/i);
    assert.match(await page.locator("#discoveryStatus").textContent(), /4 public project candidates/);
    assert.equal(await page.locator("#targetGrid .target-card").count(), 4);
    assert.equal(await page.locator("#targetGrid").getByText("sample/robot-controller").count(), 1);
    assert.equal(await page.locator("#fileInput").count(), 0, "discovery home must not ask for an upload");

    await page.locator('[data-lane="robotics"]').click();
    await page.waitForFunction(
      () => document.querySelector("#discoveryStatus")?.textContent.includes("Discovery complete"),
      null,
      { timeout: 10000 }
    );
    assert.equal(await page.locator("#targetGrid .target-card").count(), 1);
    assert.match(await page.locator("#targetGrid").textContent(), /Robotics/);
    await page.locator(".target-card .mini-button.primary").click();
    await page.waitForFunction(
      () => document.querySelector("#reportTitle")?.textContent.includes("sample/robot-controller"),
      null,
      { timeout: 15000 }
    );
    assert.equal(await page.locator("#reportPanel").isVisible(), true);
    assert.match(await page.locator("#reportBody").textContent(), /AF-C-001|Potential unsafe C\/C\+\+ memory API/);
    assert.match(await page.locator("#reportBody").textContent(), /Remediation pathways/);
    assert.match(await page.locator("#reportBody").textContent(), /Proposal only/);

    await page.locator("#closeReport").click();
    await page.locator(".target-card .mini-button").filter({ hasText: "Check linked website" }).click();
    await page.waitForFunction(
      () => document.querySelector("#reportTitle")?.textContent.includes("robot.example.test"),
      null,
      { timeout: 15000 }
    );
    assert.match(await page.locator("#reportBody").textContent(), /Content Security Policy is not advertised/);

    assert.ok(calls.some(value => value.startsWith("/api/discover?lane=all")));
    assert.ok(calls.some(value => value.startsWith("/api/discover?lane=robotics")));
    assert.ok(calls.some(value => value.startsWith("/api/inspect?")));
    assert.ok(calls.some(value => value.startsWith("/api/site-check?")));
    assert.deepEqual(failedRequests, [], "all mocked agent API calls should succeed");
    assert.deepEqual(pageErrors, [], "mission-control page should have no uncaught errors");
    process.stdout.write(
      "PASS: AegisForge automatically discovered four target categories, filtered robotics, assessed C++ findings, displayed remediation pathways, and performed the linked website-check flow without any uploads or target changes.\n"
    );
  } finally {
    await browser.close();
  }
}

main().catch(error => {
  process.stderr.write(String(error.stack || error) + "\n");
  process.exitCode = 1;
});

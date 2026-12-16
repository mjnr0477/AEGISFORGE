const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const playwrightModule = process.env.PLAYWRIGHT_MODULE;
if (!playwrightModule) {
  throw new Error("PLAYWRIGHT_MODULE must point to the installed Playwright package.");
}
const { chromium } = require(playwrightModule);

async function main() {
  const archivePath = process.argv[2];
  if (!archivePath || !fs.existsSync(archivePath)) {
    throw new Error("A generated smoke-test ZIP archive is required.");
  }

  const browser = await chromium.launch({
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  const page = await browser.newPage({ acceptDownloads: true });
  const pageErrors = [];
  const failedRequests = [];
  const uploadRequests = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));
  page.on("request", (request) => {
    if (request.method() !== "GET") uploadRequests.push(request.method() + " " + request.url());
  });
  page.on("requestfailed", (request) => {
    failedRequests.push(request.method() + " " + request.url() + ": " + request.failure()?.errorText);
  });

  try {
    const response = await page.goto("http://127.0.0.1:8765/scan.html", {
      waitUntil: "domcontentloaded",
      timeout: 30000,
    });
    assert.equal(response.status(), 200, "scanner page should load");
    assert.match(await page.title(), /Browser Security Scanner/);

    const fileInput = page.locator("#fileInput");
    await fileInput.setInputFiles(archivePath);
    await page.locator("#scanButton").click();

    await page.waitForFunction(
      () => document.querySelector("#statusLine")?.textContent.includes("Scan complete"),
      null,
      { timeout: 240000 },
    );

    assert.equal(await page.locator("#results").isVisible(), true, "results panel should be visible");
    assert.match(await page.locator("#scanMeta").textContent(), /2 files analyzed/);
    assert.match(await page.locator("#findingList").textContent(), /AF-PY-001/);
    assert.match(await page.locator("#projectMapModules").textContent(), /project(?:\.|\/)main/);
    assert.match(await page.locator("#projectMapModules").textContent(), /project(?:\.|\/)service/);
    assert.equal(await page.locator("#warnings").isVisible(), false, "valid fixture should have no scan warnings");

    const downloadPromise = page.waitForEvent("download", { timeout: 15000 });
    await page.locator("#exportButton").click();
    const download = await downloadPromise;
    const reportPath = path.join(path.dirname(archivePath), "aegisforge-browser-e2e-report.json");
    await download.saveAs(reportPath);
    const report = JSON.parse(fs.readFileSync(reportPath, "utf8"));
    assert.equal(report.scanned_files, 2);
    assert.equal(report.root, "uploaded-project");
    assert.ok(report.findings.some((item) => item.rule_id === "AF-PY-001"));
    assert.equal(report.errors.length, 0);
    fs.unlinkSync(reportPath);

    await fileInput.setInputFiles({
      name: "not-a-zip.zip",
      mimeType: "application/zip",
      buffer: Buffer.from("this is not a ZIP archive"),
    });
    await page.locator("#scanButton").click();
    await page.waitForFunction(
      () => /not a valid ZIP archive/i.test(document.querySelector("#statusLine")?.textContent || ""),
      null,
      { timeout: 30000 },
    );
    assert.equal(await page.locator("#scanButton").isEnabled(), true);
    assert.equal(await page.locator("#cancelButton").isVisible(), false);

    await fileInput.setInputFiles({
      name: "too-large.zip",
      mimeType: "application/zip",
      buffer: Buffer.alloc(8 * 1024 * 1024 + 1),
    });
    assert.match(await page.locator("#statusLine").textContent(), /8 MB browser limit/);
    assert.equal(await page.locator("#scanButton").isEnabled(), false);

    assert.deepEqual(failedRequests, [], "browser runtime and same-origin assets should all load");
    assert.deepEqual(uploadRequests, [], "the browser scanner must not upload source files to any server");
    assert.deepEqual(pageErrors, [], "browser page should not raise uncaught exceptions");
    process.stdout.write(
      "PASS: browser loaded Pyodide, scanned a ZIP, found AF-PY-001, mapped two Python modules, exported JSON, rejected invalid/oversized archives, and reported no browser errors.\n",
    );
  } finally {
    await browser.close();
  }
}

main().catch((error) => {
  process.stderr.write(String(error.stack || error) + "\n");
  process.exitCode = 1;
});

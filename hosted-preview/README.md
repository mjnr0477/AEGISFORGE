# AegisForge hosted browser workbench — 0.6.0

This directory is deployed as a **Render static site**. The application is delivered by Render, while software and financial evidence is analyzed inside the visitor's browser using Pyodide (CPython compiled to WebAssembly). There is no Python server, local Termux command, archive upload endpoint, hosted database or paid AI API.

## Hosted experience

- `index.html` is the real browser workbench. `scan.html` is an equivalent direct route.
- `showcase.html` contains illustrative sample reports and is explicitly marked as sample data.
- Software scanning reads the selected ZIP in a browser Web Worker. The archive is never uploaded to Render.
- Python source is parsed, not imported or executed. ZIP extraction is temporary within the browser's WebAssembly filesystem.
- The scan includes source/configuration checks, Python structure mapping, Solidity source-pattern checks and offline resolved-dependency inventory.
- The optional OSV.dev check sends only package ecosystem, package name and exact resolved version. Source files, archive bytes, credentials and local file names are not sent.
- The financial CSV auditor and authorization-based assessment planner also run in the browser. They do not contact financial institutions, declared targets or devices.
- Reports remain in browser memory and are saved only when the user explicitly exports them.

## Runtime and resource boundaries

- Pinned Pyodide runtime: `https://cdn.jsdelivr.net/pyodide/v314.0.8/full/`.
- The first analysis downloads the Python WebAssembly runtime and matching engine modules. The uploaded ZIP itself stays on the device.
- Browser archive bound: 8 MB compressed; 1,500 entries; 1 MB per file; 24 MB total uncompressed; compression ratio at most 200.
- Financial CSV: 20 MB and 250,000 rows maximum.
- Dependency inventory is bounded by lockfile count/bytes and 5,000 resolved package versions.
- OSV lookup is explicit opt-in with bounded batches, pagination and advisory-detail caps. Failed or incomplete lookup is shown as unknown, not as a clean result.
- Browser resource requirements depend on the device. Older or low-memory phones may run out of memory; a modern browser with WebAssembly support is required.

## Render deployment

- Static Render service: `aegisforge-preview`
- URL: https://aegisforge-preview.onrender.com/
- Repository: `mjnr0477/AEGISFORGE`
- Deployment branch: `release/aegisforge-0.5.0` (legacy branch name retained for the existing Render service connection)
- Publish directory: `hosted-preview`
- No build command, backend service, database, persistent disk or paid inference runtime is required.
- The Render service auto-deploys commits pushed to its configured branch.

## Engine mirror

The files under `engine/aegisforge/` are the exact Python modules loaded by the browser worker. CI checks that every mirrored module matches the package source.

## Safety and scope

This is a read-only static-analysis and evidence-review product, not a universal autonomous controller. Findings require human validation. A clean report is not a security certification. Only assess systems and data you own or are explicitly authorized to review.

# AegisForge browser scanner and public preview

This directory is deployed as a **static site** on Render. It contains two distinct
experiences:

1. \`index.html\` is an interactive showcase using fixed illustrative report data.
2. \`scan.html\` runs the real AegisForge static scanner inside the browser using
   Pyodide (CPython compiled to WebAssembly).

## Browser scanner privacy and limits

- The selected ZIP file is read by the browser and transferred to a browser
  Web Worker. It is **not uploaded** to Render or sent to the Pyodide CDN.
- The pinned Pyodide runtime is downloaded from
  \`https://cdn.jsdelivr.net/pyodide/v314.0.8/full/\`. This download is required
  for the first scan; runtime caching is controlled by the browser.
- The matching AegisForge Python modules are served as static assets from this
  same site and loaded into the WebAssembly Python environment.
- The scan uses AegisForge's existing \`scan_archive_bytes\` and project mapper.
  Uploaded source is parsed/read as data; it is never executed, dependency-
  installed, repaired, or sent to a remote API.
- Temporary ZIP and extracted working files are removed from the browser's
  virtual filesystem after scanning. The report exists only in the browser
  memory until the page is closed; export is an explicit local download.
- Archive bounds: 8 MB compressed upload; up to 1,500 entries; 1 MB per file;
  24 MB total uncompressed content; maximum compression ratio 200.
- A clean report is not a security certification. Static checks can miss
  problems and can produce false positives. Findings require human review.
- Do not upload secrets, credentials, private certificates, customer data or
  source you are not authorized to assess.
- The Pyodide runtime is substantial and the initial load can take time or fail
  on older/low-memory phones. Use a current browser with WebAssembly support.
  Scanning happens on the device and depends on that device's CPU and memory.

## Static deployment

- Repository: \`mjnr0477/AEGISFORGE\`
- Branch: \`release/aegisforge-0.5.0\`
- Render service: \`aegisforge-preview\`
- Build command: none
- Publish directory: \`hosted-preview\`
- No extra web-service instance, API, database, persistent disk or paid runtime
  is required.

## Engine mirror

The files under \`engine/aegisforge/\` are the exact scanner modules consumed by
the browser worker. The CI tests compare those files against the package source
so future scanner changes must update the browser mirror in the same commit.

## Local scanner

The normal Python package remains the full local-first release. Its loopback
workbench, approvals, file repair and test-running features remain separate from
the limited browser-only scanner.

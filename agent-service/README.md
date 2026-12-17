# AegisForge hosted agent

This service powers the discovery-first AegisForge deployment. It runs on Render and uses the existing AegisForge static-analysis and dependency-audit engine.

## Public API

- \`GET /health\` — liveness and capability check.
- \`GET /api/discover?lane=all\` — discover public GitHub repositories across web, software, AI and robotics.
- \`GET /api/discover?lane=ai\` — discover one category (\`web\`, \`software\`, \`ai\`, or \`robotics\`).
- \`GET /api/inspect?repo=owner/name\` — fetch a bounded public source archive, statically inspect supported files without running source, and query OSV.dev using dependency coordinates.
- \`GET /api/site-check?url=https://example.com\` — perform one passive TLS/HTTP HEAD check and review response hardening headers.

## Safety and operating limits

- Repository scans only read public source archives. They never execute repository code or firmware.
- Source coverage includes Python, JavaScript/TypeScript, Go, Java, C#, PHP, Ruby, Solidity, C/C++, Arduino sketches, Rust, and selected project/robotics configuration formats. This is static rule coverage, not a full compiler, symbolic executor or hardware safety certification.
- Website checks make one HEAD request after checking DNS results are public. They do not crawl, fuzz, enumerate ports, submit forms, log in, exploit, or modify the site.
- No target files, packages, firmware or live systems are changed. The API returns evidence and remediation plans only.
- An actual change to a repository or site requires explicit authorization and a verified owner-controlled integration. Public visibility is not authorization.
- Source archives are size-limited, filtered to supported source/configuration/lockfiles, processed in a temporary directory, and discarded after analysis.
- Dependency advisory checks send package ecosystem, name and resolved version to OSV.dev; source code and local files are not sent.
- Discovery is a sample of public GitHub repositories, not a complete index of the internet. Scanner findings are review leads, not proof of exploitability.

## Render

Runtime: Python. Build command: \`python -m compileall -q .\`. Start command: \`python app.py\`. Health-check path: \`/health\`. No paid AI model, database, GPU or persistent disk is required.

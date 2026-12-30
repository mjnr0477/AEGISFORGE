# AegisForge

**Scope-bound system discovery and security assessment workbench.** AegisForge is being expanded beyond source scanning to build target-specific investigation plans for financial systems, payment flows, crypto exchanges, smart contracts, brokers, servers, network appliances, IoT devices and robots. It analyzes locally supplied evidence, produces findings and test hypotheses, and keeps every assessment inside a declared authorization boundary. It remains local-first and does not require an external AI API, telemetry service or cloud model.

## Development build: 0.6.1

The repository includes the source/configuration scanner, Python project mapper and deterministic repair runner, an authorization-scoped assessment planner, a financial-ledger CSV auditor, a Solidity source-pattern auditor, and a dependency inventory with optional OSV.dev advisory lookup. The dependency inventory works offline; online vulnerability lookup is an explicit opt-in. Other planning and audit commands do not interact with live banks, brokerages, wallets, devices or networks.

### Included checks

- Python dynamic code evaluation, shell-enabled subprocess calls, disabled TLS verification, unsafe pickle/YAML deserialization, formatted SQL, weak hash functions, and ordinary webhook-signature comparisons.
- Intra-function flows from common request/input sources through simple local assignments into dynamic evaluation, shell-enabled subprocess calls, and SQL query text.
- Credential-like literals and private-key markers, with evidence redaction.
- Debug configuration, wildcard CORS combined with credentials, JavaScript dynamic evaluation and innerHTML assignments.
- Container privileged mode, privilege escalation, hostPath mounts, Docker root user, and public SSH/RDP ingress in AWS security-group Terraform resources.

Rules are conservative signals, not proof of exploitability. They can produce false positives and miss issues.

## Install and use

### Android / Termux quick start

AegisForge has no external Python runtime dependencies. On Termux, install Python and Git, then install the package directly from the public repository:

~~~bash
pkg update
pkg install python git
python -m pip install "git+https://github.com/mjnr0477/AEGISFORGE.git"
aegisforge --version
aegisforge serve
~~~

Keep the Termux session running and open `http://127.0.0.1:8765` in the browser on the same phone. The local workbench binds only to loopback; it is not exposed to the public internet. Stop it with Ctrl+C in Termux.

Python 3.10 or newer is required. Runtime scanning and the local workbench use the Python standard library.

~~~bash
python -m pip install .
aegisforge --version
aegisforge rules
aegisforge scan ./path-to-your-project
aegisforge scan ./path-to-your-project --format json --output report.json
aegisforge scan ./path-to-your-project --format sarif --output report.sarif
~~~

### Multi-system assessment planning

Create a scope manifest:

~~~bash
aegisforge scope init assessment.json
~~~

Edit the manifest. Set `authorization.approved` to `true` only after the asset owner has granted written permission. List each asset, its type and the interfaces/evidence you are authorized to review. Supported profiles include web apps, APIs, banking systems, payment flows, crypto exchanges, smart contracts, brokers, servers, network appliances, IoT devices and robots.

Generate a tailored plan:

~~~bash
aegisforge scope plan assessment.json
aegisforge scope plan assessment.json --format json --output assessment-plan.json
~~~

The planner generates target-specific security questions and evidence requirements. It is planning, not autonomous live testing: every proposed test is marked for human approval, and the command makes no network requests or changes to a target.

### Financial-flow audit

~~~bash
aegisforge finance-audit transactions.csv
aegisforge finance-audit transactions.csv --format json --output finance-report.json
~~~

This command reviews a local CSV export for candidate issues such as duplicate transaction IDs, repeated references with matching amounts/currencies, missing identity/amount/currency/status evidence, malformed amounts, negative or excessive fees, inconsistent event times, mixed currencies inside a journal group and unbalanced debit/credit totals. It is a read-only heuristic check. It does not connect to a bank, exchange or broker, and it does not change accounts, balances, orders or transactions.

### Dependency inventory and vulnerability lookup

~~~bash
aegisforge deps-audit ./my-project
aegisforge deps-audit ./my-project --format json --output dependencies.json
aegisforge deps-audit ./my-project --online
~~~

The default command is offline and inventories resolved versions from supported lockfiles: pinned Python requirements, Poetry/Pipfile, npm, Cargo, Go, Composer, RubyGems and Gradle. It does not install, resolve or modify packages. Add `--online` to query the public OSV.dev vulnerability database. That opt-in request sends only package ecosystem, name and resolved version; it does not upload source code, local paths, secrets or lockfile contents. Vulnerability matches are advisory leads, not proof that vulnerable code is reachable or exploitable. Unsupported lockfile formats and unpinned manifest ranges are not silently guessed.

### Smart-contract source review

~~~bash
aegisforge contract-audit ./contracts
aegisforge contract-audit ./contracts --format json --output contract-report.json
~~~

The Solidity source review flags selected patterns for manual investigation, including `tx.origin`, `delegatecall`, destruction primitives, value-bearing low-level calls, unchecked arithmetic and potentially unguarded initializers. It does not execute EVM bytecode, access an RPC endpoint, use a wallet or submit transactions. Findings are review leads, not proof of a vulnerability.

### Understand a Python project

~~~bash
aegisforge map ./my-project
aegisforge map ./my-project --format json
~~~

The project map indexes Python modules, imports, classes, functions, and syntactic call sites. It uses the AST without importing or executing project code. If a Python file cannot be parsed, the map records a warning and returns exit code 2 rather than silently treating that file as fully analyzed. This is a structural index, not a complete semantic call graph.

### Discover an unfamiliar project

~~~bash
aegisforge inspect ./my-project
aegisforge inspect ./my-project --format json --output inventory.json
~~~

Project discovery inventories common manifests for Python, JavaScript/TypeScript, Rust, Go, Java/Kotlin, Dart/Flutter, PHP, Ruby and .NET. It also reports likely entrypoints, test directories, CI workflows, container definitions, infrastructure folders and names of package scripts. It never runs scripts, imports project code, installs dependencies or modifies files. Traversal is bounded and uses descriptor-relative no-follow operations; symlinks and special files are skipped. Platforms without those filesystem safety primitives are rejected rather than scanned with weaker guarantees. This is an inventory, not a semantic understanding of every language or a build/test runner.

### Local data-flow checks

The scanner follows common Flask, ASGI and Django request expressions, `input()`, and `sys.argv` through simple local assignments and supported async iteration. It checks whether those values reach the actual code, command, or SQL query-text argument of `eval`/`exec`, shell-enabled subprocess calls, and `execute()`. Findings include the input source line and sink location. Lambda definitions are not treated as executed return values, although sinks inside lambda bodies are inspected. It deliberately does not flag tainted values used only as parameterized SQL values. The analyzer does not track flows across function boundaries, prove sanitizer correctness, or cover every framework and source/sink. Treat results as review candidates, not proof of exploitability.

The source-scan panel also inventories supported dependency lockfiles from the uploaded ZIP. By default this remains an offline inventory. Its **Check dependencies against OSV.dev** checkbox is the explicit opt-in for an online advisory lookup; only package coordinates are transmitted.

### Local browser assessment tools

Start the browser workbench on the device that contains the files:

~~~bash
aegisforge serve
~~~

Alongside the original source scanner, the browser workbench includes **Financial audit** and **Assessment planner** tools. Financial audit accepts a local CSV export and returns candidate ledger/payment anomalies without changing the file. The planner accepts a JSON manifest, requires an explicit authorization approval, and creates a tailored test checklist for the declared asset types. Neither tool contacts a live bank, broker, exchange, network or device. Reports can be exported as JSON.

### Local browser workbench

Run on the same phone or computer that contains the archive:

~~~bash
aegisforge serve
~~~

Open http://127.0.0.1:8765 in that device's browser. Choose a ZIP archive (maximum 25 MB). The server binds only to 127.0.0.1 or ::1, rejects cross-origin requests, validates ZIP paths and symlinks, enforces extraction limits, scans supported source files in a temporary directory, and removes that directory after the scan. Results include security findings plus a Python project-structure panel showing modules, classes, functions, imports and call sites. Temporary directory names and absolute source roots are not included in the browser report. The archive is not sent to a remote host.


### Passive public website audit

The **Website audit** tab accepts one clean HTTP or HTTPS page URL for a first-pass, read-only review. It sends a bounded unauthenticated GET request for that page only, reads response headers, and does not download the page body. It checks visible transport, security-header, cookie-attribute and CORS signals. The operator must affirm that the site is owned, covered by written permission, or part of an approved lab. That self-attestation is not independently verified.

The audit refuses localhost, private/reserved IP addresses, non-standard ports, URL credentials, query strings and fragments. DNS answers are checked and the connection is pinned to a validated public IP. Redirects are limited to the same hostname; HTTPS-to-HTTP and cross-host redirects are blocked. No crawling, login attempts, brute force, exploit payloads, form submissions, code execution or state changes are performed. Findings are signals for human review, not proof of exploitable vulnerabilities. A clean result is not a security certification.

### Protected Render hosting

AegisForge can run as a protected Render web service using the repository's `render.yaml` blueprint. Public binding is refused unless a strong `AEGISFORGE_ACCESS_TOKEN` (at least 32 characters) and an allowed public hostname are configured. Render provides `RENDER_EXTERNAL_HOSTNAME`; custom hostnames can be added as comma-separated values in `AEGISFORGE_ALLOWED_HOSTS`. Set the access token as a secret environment variable in the hosting dashboard; do not put it in Git, a URL, or a source file. Browser API requests require HTTPS same-origin plus the bearer token. The status endpoint is public but returns only a basic health status.

Hosted ZIP scans are processed in temporary storage and removed after each request; AegisForge does not persist uploaded archives or reports. The service is an early protected workbench, not a continuously crawling scanner or an autonomous vulnerability-fixing service. Automatic repairs remain limited to explicitly supported local code changes and require a separate human approval.

### Baselines, repairs and missions

~~~bash
aegisforge baseline create ./my-project
aegisforge baseline compare ./my-project --input ./my-project/.aegisforge/baseline.json
aegisforge repair ./my-project
aegisforge repair ./my-project --apply
aegisforge tools --format json
aegisforge mission audit ./my-project --format json
aegisforge mission audit ./my-project --apply-supported-repairs
~~~

Baseline comparison reports new, known, and resolved findings. Repair mode previews supported changes by default; --apply is explicit, writes backups under .aegisforge/backups, rescans the project, and restores originals if the targeted finding remains.

The mission runner is a deterministic local workflow engine, not a general AI model. It maps the Python structure, scans the project, prepares supported repair proposals, and pauses for approval before any file changes. Its report separates built-in repair proposals from findings that still need manual security review. If a mission fails or becomes incomplete, it returns all remaining findings to the manual-review list. --apply-supported-repairs is the explicit approval switch; the mission then runs a fresh verification scan.

A scan returns exit code 1 when a finding meets the selected --fail-on threshold (high by default), 0 when no threshold is met, and 2 for an operational error or incomplete scan. Mission runs return 2 when the workflow fails or cannot complete its scan.

## Safety model

- Only scan source code and systems you own or are explicitly authorized to assess.
- Source files are read and Python is parsed with the AST; scanned code is never imported or executed.
- Malformed Python files are reported as incomplete AST analysis, not silently reported as clean.
- Symlinks are rejected; individual-file, aggregate-byte, file-count, directory-count and entry-count limits bound scanning.
- Browser uploads are accepted only by the loopback server and are never forwarded to another service.
- The local tool registry exposes only explicit built-in tools; mutating calls require explicit approval.
- Evidence is redacted before it enters reports.
- A clean report is not a security certification. Validate findings in context.

See [SECURITY.md](SECURITY.md), [DESIGN.md](DESIGN.md), and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Development

~~~bash
python -m unittest discover -s tests -v
python -m pip install -e .
aegisforge --help
~~~

GitHub Actions runs the unit suite on Python 3.10, 3.11, 3.12, and 3.13; it also validates the browser JavaScript and checks that built wheels contain the UI assets.

## Roadmap

Next: add passive asset inventory, evidence ingestion for more financial and device formats, and isolated, explicitly authorized adapters with read-only defaults and approval-gated actions. AegisForge is not yet a general autonomous intelligence or a universal system controller. It cannot infer access to an arbitrary target from a name alone; each environment needs a safe, technically supported interface.

## License

MIT. See [LICENSE](LICENSE).

# AegisForge

**A hosted discovery and security-assessment agent backed by a deterministic engineering engine.** AegisForge searches public software projects across web, AI and robotics, inspects public source and pinned dependencies, checks linked websites for common security-hardening gaps, and turns evidence into remediation plans. It does not require a paid AI API, GPU, or user-uploaded project archive.

## Current repository build: 0.6.0

The repository includes static analyzers, a bounded scanner, a read-only Python project map, conservative Python data-flow checks, text/Markdown/JSON/SARIF reports, local finding baselines, preview-first repairs, a loopback-only browser workbench, a deterministic mission runner, and a default-deny authority kernel.

### Included checks

- Python dynamic code evaluation, shell-enabled subprocess calls, disabled TLS verification, unsafe pickle/YAML deserialization, formatted SQL, weak hash functions, and ordinary webhook-signature comparisons.
- Local and bounded interprocedural flows from common request/input sources through local assignments and unambiguous synchronous module-level helper calls into dynamic evaluation, shell-enabled subprocess calls, and SQL query text.
- Credential-like literals and private-key markers, with evidence redaction.
- Debug configuration, wildcard CORS combined with credentials, JavaScript dynamic evaluation and innerHTML assignments.
- Container privileged mode, privilege escalation, hostPath mounts, Docker root user, and public SSH/RDP ingress in AWS security-group Terraform resources.

Rules are conservative signals, not proof of exploitability. They can produce false positives and miss issues.

## Install and use

Python 3.10 or newer is required. Runtime scanning and the local workbench use the Python standard library.

~~~bash
python -m pip install .
aegisforge --version
aegisforge doctor
aegisforge rules
aegisforge scan ./path-to-your-project
aegisforge scan ./path-to-your-project --format json --output report.json
aegisforge scan ./path-to-your-project --format sarif --output report.sarif
~~~

### Verify installation and integration

Run the read-only health check after installation:

~~~bash
aegisforge doctor
aegisforge doctor --format json
~~~

The doctor checks the Python runtime, packaged browser assets, explicit local tool registry, default-deny authority behavior, and the scanner-to-project-map pipeline using a disposable temporary project. It also reports whether descriptor-relative no-follow reads and safe atomic repair/edit filesystem primitives are available. Unsupported optional platform capabilities are shown as warnings; mutation/recovery operations must fail closed when their required primitives are unavailable. Doctor does not modify the project you are working on, execute scanned code, or contact a network service. A successful required check set exits with code 0; a failed required check exits with code 2 and identifies the failing subsystem.


### Android Termux

A no-root Android setup and smoke-test procedure is documented in [docs/TERMUX_TESTING.md](docs/TERMUX_TESTING.md). Termux compatibility is not considered verified until the install, doctor, scanner, mapper and local browser workbench have been exercised on a real device.

### Understand a Python project

~~~bash
aegisforge map ./my-project
aegisforge map ./my-project --format json
~~~

The project map indexes Python modules, imports, classes, functions, and syntactic call sites, and resolves import references to modules present inside the scanned project. It includes package-relative and namespace-package paths; from-imports can produce a clearly labelled possible-submodule edge because static analysis cannot know whether a name is a package attribute or a submodule. It also builds conservative cross-file call edges through module-scope imports of functions, classes and modules. Imports declared inside functions and conditional module blocks remain visible in the index but are not used as unconditional module-wide call bindings. Calls are skipped when an alias is shadowed or rebound, imported module attributes are mutated, duplicate import bindings exist, or a wildcard import makes the binding uncertain. Package data attributes are not mistaken for same-named submodules; callable package-symbol/submodule collisions remain labelled ambiguous. Dynamic imports and unresolved call targets are not guessed. External packages are not reported as internal dependencies. The map uses the AST without importing or executing project code. If a Python file cannot be parsed, the map records a warning and returns exit code 2 rather than silently treating that file as fully analyzed. The map also reports strongly connected circular-import groups, including the import edges, source lines, import forms and resolution labels that connect each group. Groups formed entirely by direct imports are labelled definite; groups that require a possible-submodule edge are labelled possible and need manual review. This is a structural dependency and call view, not a complete semantic call graph.

### Local data-flow checks

The scanner follows common Flask, ASGI and Django request expressions, `input()`, and `sys.argv` through local assignments and supported async iteration. It checks whether those values reach the actual code, command, or SQL query-text argument of `eval`/`exec`, shell-enabled subprocess calls, and `execute()`. A bounded, fixed-point summary pass also propagates tainted arguments and returned values through unambiguous synchronous module-level helper functions in the same file; the pass stops after at most 12 rounds. Findings include the input source line and sink location. Lambda definitions are not treated as executed return values, although sinks inside lambda bodies are inspected. It deliberately does not flag tainted values used only as parameterized SQL values. Helper summaries do not cover async helper functions, methods, nested functions, dynamic dispatch, star-argument binding, or cross-file helper calls. The analyzer does not prove sanitizer correctness or cover every framework and source/sink. Treat results as review candidates, not proof of exploitability.

### Produce a shareable project review

Run the combined project map, local security scan, and supported-repair preview in one command:

~~~bash
aegisforge mission audit ./my-project --format markdown --output ./aegisforge-review.md
~~~

The Markdown report includes the current findings, source locations, evidence, suggested remediation, Python structure summary, review steps, and any built-in repair diffs. It deliberately uses the project folder name instead of the machine's full absolute path. The default mission is preview-only: it does not apply proposed repairs. Review the report and diffs before separately authorizing any changes. A report with no findings is not a security certification.

### Hosted discovery agent

The live discovery-first application is [AegisForge on Render](https://aegisforge-preview.onrender.com/). Its static frontend is served from `hosted-preview/`; the public agent API is deployed separately from `agent-service/`.

The agent discovers public GitHub repositories across four lanes: websites/web applications, general software, AI/machine learning, and robotics. It can retrieve a bounded archive of a selected public repository, inspect supported source/configuration files without executing them, check pinned dependencies against OSV.dev, and return a remediation plan. For a linked homepage or another public URL, it performs a passive TLS/HTTP header check.

The hosted agent does not ask visitors to upload files. Its repository assessment is read-only: it does not change public projects, run their code or firmware, contact their application APIs, create issues, or submit pull requests. Its website assessment performs one passive HEAD request and TLS handshake; it does not crawl, fuzz, exploit, log in, scan ports, or alter the site. A public target is not automatically an authorized target for active testing or modification. Any real repair to another party's system requires explicit permission and a verified owner-controlled integration.

The Render web service uses the free plan and no persistent database or GPU. Free web services may sleep when idle and take time to wake. Discovery is based on public GitHub search, not a complete index of every internet host. Findings are review leads, not proof of exploitability.

### Local browser workbench

Run on the same phone or computer that contains the archive:

~~~bash
aegisforge serve
~~~

Open http://127.0.0.1:8765 in that device's browser. Choose a ZIP archive (maximum 25 MB). The server binds only to 127.0.0.1 or ::1, rejects cross-origin requests, validates ZIP paths and symlinks, enforces extraction limits, scans supported source files in a temporary directory, and removes that directory after the scan. Results include security findings plus a Python project-structure panel showing modules, classes, functions, imports, call sites, resolved internal import links, conservative cross-file calls and circular-import groups. Temporary directory names and absolute source roots are not included in the browser report. The archive is not sent to a remote host.

### Baselines, repairs and missions

~~~bash
aegisforge baseline create ./my-project
aegisforge baseline compare ./my-project --input ./my-project/.aegisforge/baseline.json
aegisforge repair ./my-project
aegisforge repair ./my-project --apply
aegisforge repair ./my-project --recover --dry-run
aegisforge repair ./my-project --recover
aegisforge tools --format json
aegisforge mission audit ./my-project --format json
aegisforge mission audit ./my-project --apply-supported-repairs
aegisforge plan ./my-project
aegisforge test ./my-project
aegisforge test ./my-project --run
aegisforge mission trial ./my-project
aegisforge mission trial ./my-project --plan trial.json --format json

aegisforge authority check --policy ./authority-policy.json \
  --audit-log ./.aegisforge/authority.jsonl \
  --subject operator --capability project.inspect \
  --resource project:/absolute/path/to/my-project
aegisforge authority audit --audit-log ./.aegisforge/authority.jsonl
~~~

Baseline comparison reports new, known, and resolved findings. Repair mode previews supported changes by default; --apply is explicit, creates exclusive backups under .aegisforge/backups, writes through descriptor-relative temporary files and atomic replacement, rescans the project, and restores originals only when the target still matches the repair's output. A bounded, fsynced transaction journal is created before source replacement; after an interrupted batch, run `aegisforge repair ./my-project --recover` to restore files that still match the transaction's replacement digest. Files with unrelated concurrent changes are left untouched and reported for manual reconciliation. Preview the same recovery decisions without changing files or journals by adding `--dry-run`. Apply and recovery operations share a private per-project advisory lock; hard-linked or non-private lock files are refused. Mutation and recovery fail closed on platforms without the required descriptor-relative filesystem and locking support.

The mission runner is a deterministic local workflow engine, not a general AI model. It maps the Python structure, scans the project, prepares supported repair proposals, and pauses for approval before any file changes. Its report separates built-in repair proposals from findings that still need manual security review. If a mission fails or becomes incomplete, it returns all remaining findings to the manual-review list. --apply-supported-repairs is the explicit approval switch; the mission then runs a fresh verification scan.

A scan returns exit code 1 when a finding meets the selected --fail-on threshold (high by default), 0 when no threshold is met, and 2 for an operational error or incomplete scan. Mission runs return 2 when the workflow fails or cannot complete its scan.

### Engineering plans and guarded test execution

Project discovery inventories bounded supported files, language and manifest markers, likely entrypoints, and recognized Python unittest suites without importing or executing project code. The planner produces a deterministic dependency-ordered task list and marks any test-execution task as approval-required.

~~~bash
aegisforge plan ./my-project
aegisforge plan ./my-project --format json
aegisforge test ./my-project
aegisforge test ./my-project --test-id 'python-unittest:tests'
aegisforge test ./my-project --run
~~~

The test command previews discovered standard-library `unittest` suites by default. `--run` is an explicit instruction to execute the selected project tests; multiple suites require `--test-id`. Execution has a 1–300 second timeout, a 64 KiB output cap, a reduced child environment, and process-group cleanup on POSIX. **This is not a sandbox:** tests run with the current user's filesystem and network permissions and can cause side effects. Only run tests from projects you own or trust. When invoked through the autonomous local tool registry, execution additionally requires the `project.test.execute` capability, an exact project-scope grant, and a one-time approval token issued after host-authenticated consent. The host must explicitly select a discovered `test_id` and include that ID and `timeout_seconds` in both `authorization_request()` and `call_authorized()`; implicit suite selection is refused.

### Controlled engineering trials

Use a trial to evaluate proposed text replacements in a disposable copy of a project:

~~~bash
aegisforge mission trial ./my-project
aegisforge mission trial ./my-project --plan trial.json --format json
~~~

Without a plan file, AegisForge tests its built-in conservative repair proposals. A supplied plan must contain only relative file paths, expected SHA-256 hashes, and replacement text. The engine rejects stale hashes, traversal paths, duplicate paths, oversized inputs, and unknown plan fields. It scans a temporary snapshot before and after the replacements; it never imports or executes candidate code or shell commands and never modifies the original project. Results are `accepted`, `review`, `rejected`, or `no_changes`. Acceptance is limited to the configured static rules and is not proof of functional correctness; a human must review and explicitly apply any accepted change.

### Controlled source editing

AEGISFORGE can apply bounded, exact-match text edits to supported UTF-8 project files. Every edit includes the file's expected SHA-256, a unique search string, and replacement text. Previewing never writes files. Applying requires the explicit `--approve` flag; the transaction engine creates original-file backups, writes a durable journal before replacement, uses descriptor-relative atomic writes, verifies the exact result, and rolls back on failure. Interrupted operations can be inspected or recovered with the repair recovery command.

Create a strict JSON plan (replace the example SHA-256 with the actual 64-character lowercase digest of the original file):

~~~json
{
  "schema_version": 1,
  "edits": [
    {
      "path": "src/app.py",
      "expected_sha256": "REPLACE_WITH_THE_ORIGINAL_FILE_SHA256",
      "find": "return 41",
      "replace": "return 42"
    }
  ]
}
~~~

Preview the diff first, then apply only after reviewing it:

~~~bash
aegisforge edit preview ./my-project --plan edit-plan.json
aegisforge edit apply ./my-project --plan edit-plan.json
aegisforge edit apply ./my-project --plan edit-plan.json --approve
~~~

The apply command without `--approve` remains preview-only. Plans are rejected for stale hashes, traversal or non-canonical paths, symlinked/hard-linked/non-regular files, binary or invalid UTF-8 data, unsupported extensions, duplicate paths, ambiguous matches, excessive size, or invalid resulting Python/JSON syntax. A single edit must match exactly once. The editor never imports or executes the edited project and does not provide arbitrary shell commands. The autonomous ToolRegistry exposes `preview_text_edits` as read-only and `apply_text_edits` as mutating capability `project.edit.apply`; hosts must show the diff and authenticate the approver before issuing a one-time approval token.

### Scoped authority checks

The authority kernel evaluates a policy; it does not execute the requested operation. Policies use exact subject, capability, and resource matches, with an expiry on every grant. Unknown capabilities, missing grants, and expired grants are denied. Wildcards and implicit inheritance are not supported.

The read-only `aegisforge authority audit --audit-log PATH` command verifies the saved hash chain before displaying events and unresolved executions. A missing or tampered log is an operational error; an execution start without a result is shown as outcome-unknown and is never retried by the command.

The Python mission API can enforce the policy before every registered operation. The tool registry derives each project resource from the actual target argument, so callers cannot authorize one path and pass another path to the handler:

~~~python
from aegisforge.authority import AuthorityKernel, DEFAULT_CAPABILITIES
from aegisforge.autonomy import run_audit_mission

kernel = AuthorityKernel.from_policy_file(
    DEFAULT_CAPABILITIES,
    "authority-policy.json",
    audit_path=".aegisforge/authority.jsonl",
)
preview = run_audit_mission(
    "./my-project",
    authority=kernel,
    subject="authenticated-user-id",  # supplied by the authenticated host
)
~~~

For a repair, the host must first authenticate the approver and obtain explicit consent. It then issues an approval for the exact target scope and passes the short-lived token to a separate mission call:

~~~python
from pathlib import Path

from aegisforge.autonomy import create_local_registry, run_audit_mission

target = Path("./my-project").expanduser().resolve()
subject = "authenticated-user-id"
registry = create_local_registry()

# First run the read-only workflow to produce the exact repair proposals.
preview = run_audit_mission(
    target, registry=registry, authority=kernel, subject=subject
)
if preview.status == "approval_required":
    # Present these exact proposals/diffs to the authenticated approver.
    binding = registry.authorization_request(
        "apply_supported_repairs", target, preview.proposed_repairs, None
    )
    token = kernel.issue_approval(
        subject=subject,
        approver="authenticated-approver-id",
        **binding,
    )
    result = run_audit_mission(
        target,
        apply_supported_repairs=True,
        registry=registry,
        authority=kernel,
        subject=subject,
        approval_token=token,
    )
~~~

A token is single-use and must be newly issued after a fresh approval. The host remains responsible for authentication, policy-file protection, and presenting the proposed diff to the approver. The legacy CLI mission mode remains available for local workflows; it does not authenticate users and is not a substitute for the host-integrated Authority Kernel path.

Example policy file:

~~~json
{
  "version": 1,
  "grants": [
    {
      "subject": "operator",
      "capability": "project.inspect",
      "resource": "project:/absolute/path/to/my-project",
      "expires_at": "2030-01-01T00:00:00Z"
    }
  ]
}
~~~

The capability vocabulary is `project.inspect`, `project.repair`, `service.inspect`, `service.restart`, `device.inspect`, and `device.control`. This release includes only an in-memory simulator for service inspection/restart and simulated device-mode changes. It does not ship live service/device connectors or arbitrary command execution.

Run the interactive local simulator with `aegisforge-sim-demo` after installation, or `python examples/simulation_demo.py` from a source checkout. It demonstrates the read path and asks for a separate confirmation before each simulated mutation. Its fixed subject/approver labels are demo placeholders, not authentication; a real host must authenticate both identities before issuing an approval token. The demo writes its decision ledger to `.aegisforge/simulation-audit.jsonl`.

Python integrations can route a registered local tool through `ToolRegistry.call_authorized`, which checks the tool's declared capability and mutation classification before invoking its handler. The legacy `ToolRegistry.call()` method is read-only; its old `approve_mutation` boolean no longer grants write access, and mutation calls are rejected unless they use the authority-gated method. That path snapshots supported input containers before scope resolution and passes the same immutable snapshot to the handler, preventing caller-side list/dictionary changes between authorization and execution. Capabilities marked as mutating need an active grant plus a short-lived, single-use approval token bound to a canonical SHA-256 digest of the exact operation, resource, and normalized arguments. `ToolRegistry.authorization_request()` supplies the binding; the host must display the matching operation/diff and authenticate the approver before issuing the token. A token for a different payload is rejected even when the capability and project are unchanged. The host must authenticate the caller identity and the approver, protect the policy file from untrusted writes, and obtain explicit human consent before calling the Python API's `issue_approval` method. The kernel and CLI do not authenticate identities; the CLI's `--subject` value is only an asserted label for policy evaluation. `issue_approval` is not an authentication system and must never be exposed directly to unauthenticated clients. The CLI check intentionally cannot manufacture or pass mutation approvals, so it denies mutating checks with `approval_required`.

When an audit path is configured (and always for the CLI), approvals and authorization decisions append to a local JSONL hash chain. Authorized adapter and local-tool invocations also append an execution_started event before the handler and a linked execution_result event afterward, with succeeded/failed/timed_out outcome, elapsed milliseconds, and exception class only (not raw output or exception text). Python callers that omit an audit path retain events only in process memory; production hosts should configure a persistent path. Detected edits, reordering, truncation after the process has loaded the log, oversized files (over 16 MiB), append attempts that would exceed the cap, or write failures block authorization or the next execution phase. A handler that raises may have performed partial side effects. A start without a result means the operation's final outcome is unknown; hosts can list these records with `AuthorityKernel.pending_executions()` and must reconcile the target before retrying. If the final result cannot be recorded, the authorized caller receives a reconciliation error rather than a normal success response. The hash chain is tamper-evident, not tamper-proof against a privileged attacker who can rewrite the entire log. Use one process per audit log. The CLI returns exit code 0 for allow, 1 for deny, and 2 for an operational or policy error.


## Safety model

- Public source archives may be inspected read-only; active testing and all remote changes require explicit authorization.
- Website discovery checks are passive only; source files are read and Python is parsed with the AST; scanned code is never imported or executed.
- Malformed Python files are reported as incomplete AST analysis, not silently reported as clean.
- Symlinks are rejected; individual-file, aggregate-byte, file-count, directory-count and entry-count limits bound scanning.
- The hosted discovery application does not accept project-file uploads. The optional local browser workbench accepts archives only on loopback and never forwards them to another service.
- The local tool registry exposes only explicit built-in tools; mutating calls require explicit approval.
- The authority kernel defaults to deny, matches exact resource scopes, requires expiring grants, and requires a one-time human approval token for mutating capability decisions.
- Evidence is redacted before it enters reports.
- A clean report is not a security certification. Validate findings in context.

See [SECURITY.md](SECURITY.md), [DESIGN.md](DESIGN.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and the [adapter engineering contract](docs/ADAPTERS.md). See the [0.5.0 integration acceptance checklist](docs/RELEASE_ACCEPTANCE.md) for end-to-end verification and release boundaries.

## Development

~~~bash
python -m unittest discover -s tests -v
python -m pip install -e .
aegisforge --help
~~~

GitHub Actions runs the unit suite on Python 3.10, 3.11, 3.12, 3.13, and 3.14; it validates the browser JavaScript, builds the wheel with the pinned setuptools backend, and checks that built wheels contain the UI assets and simulator entry point.

## Roadmap

The adapter boundary and an in-memory simulator are now included. Adapter calls accept bounded JSON-only arguments (deeply frozen before validation, scope resolution and handler execution); adapter handlers and operation declarations are snapshotted at registration. The simulator offers status inspection, simulated service restart, and simulated mode changes, with separate capabilities and one-time approval for state changes. It has no operating-system, network, live-service, or physical-device access. Next: build one narrowly scoped, real integration behind that boundary only after its authentication, resource identity, failure modes, and rollback behavior are independently reviewed and tested. AegisForge is not a general autonomous intelligence or a universal system controller.

## License

MIT. See [LICENSE](LICENSE).

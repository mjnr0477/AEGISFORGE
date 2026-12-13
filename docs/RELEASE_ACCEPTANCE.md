# AegisForge 0.5.0 integration acceptance

This document is the integration checklist for the 0.5.0 product line. It separates capabilities that are implemented from capabilities that remain intentionally outside the release boundary.

## Installation and first-run verification

From a clean Python 3.10+ environment:

~~~bash
python -m pip install .
aegisforge --version
aegisforge doctor
aegisforge --help
~~~

The doctor command is read-only with respect to the user's projects. It checks the runtime version, packaged browser assets, explicit local tool registry, default-deny authority behavior, and a scanner-to-project-map smoke test in a disposable temporary directory.

## Platform capability reporting

`aegisforge doctor` must report both `safe_scan_file_open` and `safe_mutation_primitives`. These are optional platform capability checks: the overall doctor result remains healthy when the read-only core passes but an optional capability is unavailable. The text output must label unavailable optional capabilities as `WARN`, not `PASS`. Repair/edit/recovery must fail closed when `safe_mutation_primitives` is unavailable; no fallback write path may be introduced to make the check appear green.

## Android Termux validation

The no-root manual procedure is documented in [TERMUX_TESTING.md](TERMUX_TESTING.md). Until it has been run on a real Android device, do not claim Termux compatibility. Record Android/Termux/Python versions, safe filesystem capability results, installation, doctor, scan, map, plan, and local browser workbench outcomes. This check is separate from Ubuntu CI.

## Core workflows

Run a local inspection:

~~~bash
aegisforge map ./project
aegisforge scan ./project --format json --output report.json
aegisforge mission audit ./project --format json
aegisforge plan ./project
aegisforge test ./project
aegisforge test ./project --run
aegisforge mission trial ./project
aegisforge edit preview ./project --plan edit-plan.json
aegisforge edit apply ./project --plan edit-plan.json --approve
~~~

A controlled trial evaluates a built-in repair plan in a disposable copy. A custom plan must be strict JSON with relative paths and expected SHA-256 values. Confirm the original project remains byte-for-byte unchanged after accepted, review, or rejected outcomes.

Preview a supported repair before applying it:

~~~bash
aegisforge repair ./project
~~~

Only apply after reviewing the diff:

~~~bash
aegisforge repair ./project --apply
~~~

If a process was interrupted during a repair batch, inspect recovery first:

~~~bash
aegisforge repair ./project --recover --dry-run
aegisforge repair ./project --recover
~~~

The recovery path must preserve unrelated concurrent edits and refuse ambiguous or corrupted journals/backups rather than guessing.

## Python source-to-sink data flow

- Verify module and function-local import aliases for Flask request sources, subprocess/OS command sinks, dynamic evaluation, TLS verification, and related rules.
- Verify local assignments, function parameters, lambda parameters, class namespace boundaries, and alias shadowing do not produce known false positives.
- Verify bounded synchronous module-level helper summaries propagate taint through positional/keyword arguments and return values, with source-line provenance.
- Keep the 12-round summary bound and explicitly test/document unsupported async helpers, methods, nested functions, dynamic dispatch, star arguments, and cross-file flows.
- Confirm all source analysis is AST-based and never imports or executes scanned project code.

## Python project graph

Run the structural mapper and verify the JSON report includes `dependencies`, `cross_file_calls`, and `circular_dependencies` in addition to module metadata. Confirm possible-submodule edges are labelled as possible, ambiguous package attributes are not silently resolved, and cycles retain source-line provenance. The browser workbench must render these graph fields as text and must not interpret project-controlled names as HTML.

## Engineering discovery and test execution

Verify deterministic planning without executing project content:

~~~bash
aegisforge plan ./project
aegisforge plan ./project --format json
~~~

Preview supported Python unittest suites:

~~~bash
aegisforge test ./project
~~~

Only execute tests from a project you own or trust, using the explicit approval flag:

~~~bash
aegisforge test ./project --run
~~~

Test execution is not sandboxed and runs with the current user's filesystem and network permissions. It is bounded by a 1–300 second timeout and a 64 KiB captured-output limit. The autonomous registry additionally requires the exact-scope `project.test.execute` grant and a single-use approval token issued after host-authenticated consent. The host must pass an explicit discovered test ID and timeout to both the approval-binding request and the authorized call.
Test discovery produces non-overlapping approval suites. A parent `unittest discover` suite owns nested test files only when every descendant directory is an importable package with a regular `__init__.py`; non-package nested test directories remain independent suites. The reported `test_files` for each suite must match the files that its command can actually discover, so one approval ID cannot silently include tests assigned to another ID.
Automated integration tests must prove that execution does not occur without approval, a token for one project cannot execute tests in another project, and a consumed token cannot execute a second test run.

## Authority and adapter workflows

The authority kernel uses exact subject/capability/resource grants and defaults to deny. Mutating capabilities require an active grant plus a short-lived, exact-scope, single-use approval token. The host application—not the kernel—must authenticate the subject and approver and obtain explicit human consent.
The persisted audit reader requires sequence values to be JSON integers (not booleans or floats), verifies the previous-hash type and value, rejects duplicate keys, and checks each canonical entry hash before exposing the ledger.

Inspect a persistent audit ledger:

~~~bash
aegisforge authority audit --audit-log ./.aegisforge/authority.jsonl
~~~

The bundled simulation demo is intentionally in-memory:

~~~bash
aegisforge-sim-demo
~~~

It does not restart a real service, control hardware, execute arbitrary commands, or access a network. Its fixed identity labels are demonstration placeholders, not authentication.

## Public static preview

The hosted preview under `hosted-preview/` is a separate, static, sample-data-only interface. Verify the HTML, CSS and JavaScript are self-contained; the page must have no upload controls, forms, scanner endpoint, remote fetch/websocket/EventSource/beacon behavior, or unsafe HTML rendering. Its Content Security Policy must retain `connect-src 'none'`. Sample exports must identify themselves as fixtures and set `live_scan: false`.

Deploy it only as a static site from the repository root, with no build command and publish directory `hosted-preview`. Do not deploy the loopback workbench server as a public web service. Real project scanning remains local.

## Browser workbench

Start the local browser workbench on the same device that holds the source archive:

~~~bash
aegisforge serve
~~~

The server is loopback-only. Uploaded archives are bounded, validated, scanned locally, and removed from temporary storage after the response is produced. The browser interface is a local inspection surface, not a remote multi-user service.
ZIP validation rejects traversal, absolute paths, backslashes, control characters, Windows-invalid/reserved names, symlinks, special and encrypted entries, duplicate case-insensitive names, excessive sizes and compression ratios. It also rejects case and Unicode-normalization aliases in every path component and file/directory prefix conflicts, preventing platform-dependent path merging on case-insensitive or normalization-insensitive filesystems.

## Automated acceptance gates

A release candidate must satisfy all of the following on the exact final commit:

- Python unit suite passes on Python 3.10, 3.11, 3.12, 3.13, and 3.14.
- The bounded self-scan of the repository completes without traversal/analysis errors and produces a valid machine-readable findings report; findings remain informational and require human validation.
- Browser JavaScript syntax validation passes.
- Wheel packaging succeeds and includes all browser assets and the simulator console entry point.
- The browser workbench version label matches the installed package version (`v0.5.0`).
- The installed CLI reports its version.
- `aegisforge doctor --format json` exits successfully.
- `aegisforge-sim-demo` exits safely on non-interactive EOF without approving mutations.
- On-device Android Termux smoke test is recorded before claiming Termux support.
- The independent Guardian review has no unresolved critical/high findings.
- The final pull request diff is reviewed before merge.

A successful CI run on an earlier commit does not satisfy the exact-final-commit gate.

## Controlled source-editing acceptance — implemented, pending independent Guardian verification

The integration candidate now provides a strict JSON text-edit plan, hash-preconditioned exact matching, diff-only preview, explicit CLI consent, and a separate authority-gated local ToolRegistry write operation.

~~~bash
aegisforge edit preview ./project --plan edit-plan.json
aegisforge edit apply ./project --plan edit-plan.json
aegisforge edit apply ./project --plan edit-plan.json --approve
~~~

The edit plan contains only 'schema_version' and 'edits'. Each edit contains exactly 'path', 'expected_sha256', 'find', and 'replace'. Paths are canonical project-relative POSIX paths; edits are rejected for traversal, reserved metadata directories, duplicate paths, stale hashes, non-unique matches, symlinks, hard links, non-regular files, unsupported extensions, binary/NUL or invalid UTF-8 data, oversized input, and invalid resulting Python/JSON syntax. Preview never writes files. The apply command without '--approve' remains preview-only.

The authorized ToolRegistry path separates read-only 'preview_text_edits' from mutating 'apply_text_edits'. The latter requires an exact project-scoped 'project.edit.apply' grant and a short-lived single-use approval token bound to the canonical digest of the exact tool operation and normalized arguments. The host obtains the binding from `registry.authorization_request("apply_text_edits", target, edits)`, displays the matching diff, authenticates the approver, then issues the token with the returned capability, resource, and request_digest. The execution path recomputes the digest and rejects any changed plan even when the project path remains the same.

The editor uses the existing repair transaction system for private backups, a fsynced journal, descriptor-relative atomic replacement, exact post-write byte/inode verification, rollback, and interrupted-transaction recovery. It never invokes a shell or executes/imports the edited source.

The integration tests cover preview read-only behavior, stale hashes, duplicate/ambiguous paths and matches, traversal, symlink/hard-link and binary rejection, backup creation, approval denial, cross-project scope denial, single-use approval, same-project request-substitution denial, and rollback after an incomplete verification scan. Adapter and test-runner tests also prove that an approval for one payload cannot authorize a different payload under the same capability and resource. Keep the release candidate unapproved until the Guardian independently audits this combined implementation and the exact final CI commit.

## Operational deployment gates

- Authenticate the operator and approver in the host application; the Authority Kernel does not authenticate identities. Do not expose approval issuance to untrusted clients.
- Use one writer process per authority audit log. The hash chain is tamper-evident, but the synchronization lock is process-local and does not serialize independent processes.
- Keep the browser workbench loopback-only. It is not a remote multi-user service.
- The verified CI platform is Ubuntu/Linux with Python 3.10–3.14. Baseline and repair writes fail closed when required descriptor-relative filesystem primitives are unavailable; Windows and macOS still require independent validation.
- GitHub Actions use actions/checkout v7.0.1 and actions/setup-python v7.1.0, pinned to immutable commit SHAs. The PEP 517 build backend is pinned to setuptools 80.9.0, and the package CI job builds with that exact backend without build isolation. The project currently has no declared runtime dependencies; automated third-party dependency auditing remains follow-up work.
- Verify repository branch protection/rulesets in GitHub settings before accepting outside contributions or enabling automatic merges. The integration audit could not verify that `main` is protected.

## Explicit release boundaries

AegisForge 0.5.0 is an offline, local-first static security workbench and deterministic, permission-gated engineering runner. It is not a general-purpose autonomous AI, universal system controller, or live service/device management platform.

The release does not provide:

- Authentication or identity management. The host must authenticate subjects and approvers.
- A production web API for remote users or an approval UI for remote mutations.
- Live service, cloud account, or physical-device adapters.
- Arbitrary shell execution, dynamic plugin discovery, or unrestricted filesystem/network tools.
- A guarantee that static findings prove exploitability or that a clean scan certifies a project as secure.

Any future live integration must be separately scoped, authenticated, independently reviewed, bounded by exact resource identity, and tested for timeout, partial side effects, idempotency, audit failure, and recovery before it is registered.

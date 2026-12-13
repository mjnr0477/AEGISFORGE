## 0.5.0 — release-candidate hardening
- `aegisforge doctor` now reports descriptor-relative scan-read and safe mutation/recovery support separately; unavailable optional capabilities appear as warnings while mutation paths continue to fail closed.
- Release CI now runs a bounded self-scan of the AegisForge repository and fails on incomplete scan reports without treating heuristic findings as proof of vulnerabilities.
- Added a no-root Android Termux smoke-test guide; compatibility remains unverified until exercised on a real device.

- Reject archive path components that alias Windows device names, including superscript-digit COM/LPT variants and CONIN$/CONOUT$.
- Enforce Windows UTF-16 path/component limits in addition to normalized case and Unicode collision checks.
- Reject unsupported ZIP compression methods and convert decompressor failures into safe archive-validation errors.
- Add a separate static hosted showcase using fixed sample reports only. The hosted preview has no file upload, remote scan endpoint, or client network connections; actual scans remain local.
- Add CI and regression checks for the hosted preview's JavaScript syntax, version label, sample-data disclosure, upload boundary, and network restrictions.

# Changelog

## 0.5.0 — scoped authority kernel

- Added controlled text editing with strict bounded JSON plans, expected SHA-256 preconditions, canonical project-relative paths, exact unique-match replacement, and diff-only preview.
- Added explicit CLI consent through 'aegisforge edit apply --approve' and a separate project-scoped 'project.edit.apply' capability with single-use approval through the local ToolRegistry.
- Reused durable repair transactions for edits: private original backups, fsynced journals, descriptor-relative atomic writes, exact post-write verification, and conflict-safe rollback/recovery.
- Reject edit attempts against symlinks, hard links, non-regular files, reserved tool/repository metadata, unsupported or binary content, duplicate targets, stale hashes, ambiguous matches, oversized input, and invalid resulting Python/JSON syntax.
- Added CLI, authority, rollback, stale-plan, filesystem-boundary, no-write preview, and approved-payload substitution regression tests.
- Bound every mutating one-time approval to the canonical SHA-256 digest of the operation identity and immutable normalized arguments; audited the digest and rejected same-scope payload substitution in adapters, project tools, edits, and test execution.
- Added host-facing `approval_request` and `authorization_request` helpers so approval previews and execution use the same request-binding algorithm.

- Add bounded interprocedural Python flow summaries for unambiguous synchronous module-level helper functions, including positional/keyword argument and returned-value propagation.
- Preserve conservative limits: at most 12 summary rounds; no async-helper, method, nested-function, dynamic-dispatch, star-argument, or cross-file call resolution.
- Add regression tests for helper sinks, multi-helper chains, tainted returns, keyword arguments, constants, and ambiguous duplicate function names.

- Resolve common Python import aliases in static security checks and source-to-sink analysis, including module aliases and explicitly imported sink functions.
- Keep function-, class-, and lambda-local alias mappings scoped during data-flow traversal to reduce cross-scope false positives.
- Add positive and negative regression tests for aliased subprocess, OS command, Flask request, eval, and TLS-verification calls.
- Added bounded local project discovery and deterministic dependency-ordered engineering plans.
- Extended the Python project map with internal import/dependency edges, conservative cross-file call candidates, and strongly connected circular-import groups with source-line provenance.
- Added browser and CLI rendering for dependency edges, cross-file calls, and direct/possible import-cycle groups; ambiguous package attributes and dynamic dispatch remain explicitly unresolved.
- Added preview-first Python unittest discovery and explicitly approved test execution with bounded output, timeouts, and POSIX process-group cleanup; test execution remains unsandboxed and runs with the current user's permissions.
- Bound each discovered test suite to its actual `unittest discover` traversal: nested importable-package tests belong to the parent suite, while nested non-package directories remain separate; exact path-based IDs prevent collisions and overlapping approvals.
- Registered discovery and planning as read-only project-scoped tools and test execution as a mutating `project.test.execute` capability requiring an exact-scope grant and one-time approval.
- Persistent authority ledgers now reject hard-linked, foreign-owned, or group/world-accessible files on both read and append.
- Baseline loading and creation now use bounded regular-file reads, duplicate-key rejection, and no-follow atomic writes through pinned directory descriptors.
- Authority audit-ledger parsing now rejects duplicate JSON keys, including nested event fields, before validating the hash chain.
- Authority audit-ledger parsing now rejects boolean and floating-point sequence values even when their entry hashes are otherwise valid, and requires string previous-hash values.
- Authority policy loading now rejects duplicate JSON keys, non-regular files, oversized inputs, concurrent read changes, and grant lists above the configured limit.
- Scanner traversal errors now make a scan explicitly incomplete instead of silently omitting unreadable directories.
- Added controlled engineering trials that evaluate hash-checked replacement plans in disposable project snapshots without executing candidate code or modifying the source project.
- Added a read-only `aegisforge doctor` command and cross-component smoke checks for installation, browser assets, tool registration, default-deny authority, scanning, and project mapping.
- Added `repair --recover --dry-run` to inspect pending transactions and verify backup digests under a shared project lock without restoring files or deleting journals.
- Added a read-only `authority audit` CLI command that verifies the saved hash chain and exposes unresolved execution starts without retrying them.

- Added a default-deny capability model with exact-resource, subject-specific and expiring grants.
- Required short-lived, exact-scope, single-use approval tokens for capabilities marked as mutating.
- Added a hash-chained JSONL decision ledger that fails closed on detected tampering or write failures.
- Added a policy-file loader and an `authority check` CLI command; checks evaluate permission only and never execute the requested operation.
- Added tests for scope isolation, expiration, approval reuse, policy validation, audit integrity and CLI outcomes.
- Clarified that external service/device adapters and authenticated approval UX are separate future integrations.
- Added resource-scope resolvers so tools bind grants to the actual target argument.
- Integrated mission mapping, scanning, repair previews, approved repair application, and post-repair verification with the Authority Kernel.
- Added tests for exact project binding, missing grants, missing approvals, and successful authorized repairs.
- Added an explicit authority-gated adapter registry with per-operation capability, input validation, mutation classification, and exact resource resolution.
- Added an in-memory simulation adapter and tests for approval gating, denial paths, unknown operations, and metadata-only catalogs; no live service/device access is enabled.
- Restricted adapter payloads to bounded JSON data and froze nested inputs before validation, scope resolution, and handler execution.
- Snapshotted registered operation handlers and added separate simulated service-restart and device-mode operations with distinct capabilities.
- Added CI coverage for the interactive simulator's approved and declined mutation paths, including audit-ledger assertions.
- Packaged the simulator walkthrough as the `aegisforge-sim-demo` console command, with safe EOF/interrupt behavior and wheel-entry-point checks.
- Added a concurrent invocation regression test proving a one-time mutation approval can execute only once when two calls race.
- Added hash-chained execution lifecycle records: handler start before invocation and success/failure/timeout outcome afterward, linked to the exact authorization decision.
- Added a read-only pending-execution view to identify starts missing a terminal result and support safe host reconciliation.
- Added failure-boundary tests ensuring audit failure prevents handler start and an unrecorded final outcome is surfaced as requiring reconciliation.
- Applied the same execution start/result lifecycle to the authorized local ToolRegistry used by project missions.
- Recorded Python TimeoutError as a distinct timed_out result, without claiming that the registry forcibly interrupts handlers.
- Prune expired pending approvals and cap outstanding one-time tokens at 4,096 per kernel.
- Packaged the simulator walkthrough as `aegisforge-sim-demo` and made non-interactive EOF/interrupt defaults decline all pending mutations.


## 0.1.7 — repository bootstrap

- Added Python package metadata and module/console entry points.
- Added initial rules for Python, JavaScript, credential exposure, container configuration, and Docker user configuration.
- Added bounded local scanning with symlink rejection and resource limits.
- Added text, Markdown, JSON, and SARIF report formats.
- Added evidence redaction for common credential patterns.
- Added unit tests and GitHub Actions coverage for Python 3.10–3.13.

This repository bootstrap is a focused source baseline. Additional modules from the local development release (repair, baselines, infrastructure-specific checks, and local browser console) are scheduled for synchronization and separate verification before they are declared part of the canonical GitHub release.

- Added detection of direct webhook-signature equality and public SSH/RDP ingress in AWS security-group Terraform.
- Added vulnerable/hardened webhook fixtures and IPv6/comment-boundary regression tests.
- Updated package metadata to a current SPDX license declaration.

## 0.1.8 — local workbench

- Added a responsive local browser workbench with ZIP upload, severity filters, evidence cards and JSON report export.
- Added a loopback-only server restricted to 127.0.0.1 or ::1 with same-origin request validation and security headers.
- Added ZIP validation for traversal, absolute paths, duplicate paths, symlinks, special files, encrypted entries, compression ratio and extraction limits.
- Rejected control characters, Windows-invalid/reserved path names, case-insensitive and Unicode-normalization aliases in nested path components, plus file/directory prefix conflicts, preventing cross-platform extraction ambiguity.
- Added local finding baselines with integrity-checked fingerprints and new/known/resolved comparison.
- Added preview-first repairs with backups, stale-file checks, post-scan verification and rollback.
- Added end-to-end tests for CLI, archive handling, upload security and repairs.

## 0.1.9 — additional security rules

- Added detection of unsafe PyYAML load/unsafe_load calls while allowing SafeLoader and safe_load.
- Added detection of container configurations that enable privilege escalation.
- Added positive and negative regression tests for both rules.

## 0.2.0 — deterministic mission engine

- Added an explicit local tool registry with a serializable catalog and clear read-only versus mutating capabilities.
- Required explicit approval before a registered mutating tool can execute.
- Added a local security-audit mission that sequences scanning, repair proposal generation, optional approved application, and post-change verification.
- Added CLI commands for inspecting local tools and running the audit mission.
- Added mission-level tests for permission gating, clean projects, incomplete scans, preview-only behavior, and approved repair verification.

## 0.3.0 — Python project structure map

- Added a read-only AST index of Python modules, imports, classes, functions, and syntactic call sites.
- Added the `aegisforge map` CLI command with text and JSON output.
- Registered project mapping as a read-only local tool.
- Changed malformed Python handling to surface explicit incomplete-analysis warnings instead of silently returning no AST findings.
- Added tests for structural indexing, parse failures, symlink handling, resource-limit warnings, relative-only paths, and non-execution of indexed code.

## 0.4.0 — conservative Python source-to-sink analysis

- Added bounded intra-function taint propagation from common Flask request expressions, `input()`, and `sys.argv` through local variable assignments.
- Added candidate findings when tainted values reach `eval`/`exec`, shell-enabled subprocess calls, or SQL query text passed to `execute()`.
- Added negative tests for parameterized SQL values, unused input, and constant expressions.
- Documented analysis limits: no interprocedural flow, complete sanitizer reasoning, or universal framework coverage.

## 0.4.1 — flow provenance and review clarity

- Added source-line provenance to intra-function data-flow findings.
- Expanded recognized request sources to common Flask, ASGI and Django request objects.
- Added conservative async-iteration propagation and isolated lambda definition state from later expressions.
- Kept sinks argument-specific so untrusted values in unrelated keyword options are not treated as command/query injection.
- Added a manual-review finding list to missions; failed or incomplete missions expose all remaining findings for human review.
- Added regression tests for async loops, lambda boundaries, source-line provenance, framework request sources and failed mission repair review.

## 0.4.2 — browser project map

- Included a read-only Python structural index in local ZIP scan responses.
- Added a browser panel for Python module, class, function, import and call-site counts, with a compact module list.
- Preserved archive-relative source paths and replaced random temporary folder names with a neutral project label in reports.
- Added archive-response, UI-rendering and small-screen layout checks.

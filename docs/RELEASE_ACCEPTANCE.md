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

## Core workflows

Run a local inspection:

~~~bash
aegisforge map ./project
aegisforge scan ./project --format json --output report.json
aegisforge mission audit ./project --format json
aegisforge plan ./project
aegisforge test ./project
aegisforge test ./project --run
aegisforge map ./project --format json
aegisforge mission trial ./project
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

Test execution is not sandboxed and runs with the current user's filesystem and network permissions. It is bounded by a 1–300 second timeout and a 64 KiB captured-output limit. The autonomous registry additionally requires the exact-scope `project.test.execute` grant and a single-use approval token issued after host-authenticated consent.

## Authority and adapter workflows

The authority kernel uses exact subject/capability/resource grants and defaults to deny. Mutating capabilities require an active grant plus a short-lived, exact-scope, single-use approval token. The host application—not the kernel—must authenticate the subject and approver and obtain explicit human consent.

Inspect a persistent audit ledger:

~~~bash
aegisforge authority audit --audit-log ./.aegisforge/authority.jsonl
~~~

The bundled simulation demo is intentionally in-memory:

~~~bash
aegisforge-sim-demo
~~~

It does not restart a real service, control hardware, execute arbitrary commands, or access a network. Its fixed identity labels are demonstration placeholders, not authentication.

## Browser workbench

Start the local browser workbench on the same device that holds the source archive:

~~~bash
aegisforge serve
~~~

The server is loopback-only. Uploaded archives are bounded, validated, scanned locally, and removed from temporary storage after the response is produced. The browser interface is a local inspection surface, not a remote multi-user service.

## Automated acceptance gates

A release candidate must satisfy all of the following on the exact final commit:

- Python unit suite passes on Python 3.10, 3.11, 3.12, and 3.13.
- Browser JavaScript syntax validation passes.
- Wheel packaging succeeds and includes all browser assets and the simulator console entry point.
- The browser workbench version label matches the installed package version (`v0.5.0`).
- The installed CLI reports its version.
- `aegisforge doctor --format json` exits successfully.
- `aegisforge-sim-demo` exits safely on non-interactive EOF without approving mutations.
- The independent Guardian review has no unresolved critical/high findings.
- The final pull request diff is reviewed before merge.

A successful CI run on an earlier commit does not satisfy the exact-final-commit gate.

## Explicit release boundaries

AegisForge 0.5.0 is an offline, local-first static security workbench and deterministic, permission-gated engineering runner. It is not a general-purpose autonomous AI, universal system controller, or live service/device management platform.

The release does not provide:

- Authentication or identity management. The host must authenticate subjects and approvers.
- A production web API for remote users or an approval UI for remote mutations.
- Live service, cloud account, or physical-device adapters.
- Arbitrary shell execution, dynamic plugin discovery, or unrestricted filesystem/network tools.
- A guarantee that static findings prove exploitability or that a clean scan certifies a project as secure.

Any future live integration must be separately scoped, authenticated, independently reviewed, bounded by exact resource identity, and tested for timeout, partial side effects, idempotency, audit failure, and recovery before it is registered.

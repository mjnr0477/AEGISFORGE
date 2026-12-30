# Project discovery

The `aegisforge inspect` command creates a bounded inventory of an unfamiliar local software project before deeper source analysis.

It reports:
- ecosystem manifests for Python, JavaScript/TypeScript, Rust, Go, Java/Kotlin, Dart/Flutter, PHP, Ruby and .NET;
- likely entrypoints and test directories;
- CI workflows, container definitions and infrastructure folders;
- script names from a bounded `package.json` read.

## Safety

Discovery is read-only. It does not import or execute source code, run package scripts, install dependencies, resolve packages, or make network requests. It skips symlinks and special filesystem entries. Directory traversal and file reads are descriptor-relative with no-follow flags, so a path replaced after enumeration cannot redirect the scan through a symlink. Platforms without the required filesystem primitives fail closed.

The command enforces file-count, directory-count, depth and package metadata size limits. A truncated inventory includes a warning and returns exit code 2. A missing ecosystem marker is reported as unknown, not guessed.

This is a project inventory, not semantic analysis of every language and not a build/test runner. Use `aegisforge scan` for supported security checks and `aegisforge map` for the Python AST index.

## Usage

```bash
aegisforge inspect ./project
aegisforge inspect ./project --format json --output inventory.json
```

# Project discovery

The `inspect` command provides a safe first-pass inventory of an unfamiliar project before deeper analysis or engineering work.

It reports:
- recognized ecosystem manifests for Python, JavaScript/TypeScript, Rust, Go, Java/Kotlin, Dart/Flutter, PHP, Ruby, and .NET;
- conventional entrypoints and test directories;
- CI workflow files, container definitions, and common infrastructure directories;
- package script names from a bounded `package.json` read.

## Safety and limits

Discovery is read-only. It does not import or execute source code, run package scripts, install dependencies, or make network requests. It skips symlinks and common dependency/build directories, and enforces file-count, directory-depth, and package metadata size limits. It reports warnings when traversal is incomplete or package metadata cannot be parsed.

This is a project inventory, not a semantic understanding of every language or a build/test runner. Use the existing `map` command for the Python AST index and `scan` for the supported security checks.

## Usage

```bash
aegisforge inspect ./project
aegisforge inspect ./project --format json --output inventory.json
```

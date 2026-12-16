# Android Termux smoke test

This guide checks AegisForge on an Android device without root access. It is a manual compatibility test, not a claim that all Android/Termux filesystems have been validated.

AegisForge is pure Python and has no runtime package dependencies or GPU requirement. Its core read-only scanner, project mapper, and browser workbench use the Python standard library. Safe repair/edit/recovery operations require descriptor-relative filesystem functions and a file lock; they fail closed when the platform does not provide those primitives.

## 1. Prepare Termux

Install Python and Git through Termux's package manager if they are not already present:

```sh
pkg update
pkg install python git
python --version
git --version
```

Python 3.10 or newer is required. Do not use root, `sudo`, or a system-wide pip install.

## 2. Get the release candidate and install in a virtual environment

```sh
git clone --branch release/aegisforge-0.5.0 https://github.com/mjnr0477/AEGISFORGE.git
cd AEGISFORGE
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
```

If the clone already exists, update the release branch instead:

```sh
git fetch origin
git switch release/aegisforge-0.5.0
git pull --ff-only
```

## 3. Check installation and platform capabilities

```sh
aegisforge --version
aegisforge doctor
aegisforge doctor --format json
```

Expected version: `AegisForge 0.5.0`.

The doctor reports two platform capabilities separately:

- `safe_scan_file_open`: descriptor-relative no-follow file reads. If unavailable, the scanner reports a warning and uses its guarded compatibility path.
- `safe_mutation_primitives`: descriptor-relative atomic write and recovery support. If unavailable, repair/edit/recovery writes must fail closed. Do not try to work around that by changing permissions or using a less-safe code path.

An optional capability warning does not mean the read-only scanner is broken. It does mean the related operation is unavailable on that device.

## 4. Run a harmless scanner and mapper check

Create a disposable test project in Termux's private home directory:

```sh
mkdir -p "$HOME/aegisforge-smoke"
cat > "$HOME/aegisforge-smoke/app.py" <<'PY'
def handle(user_input):
    return eval(user_input)
PY
aegisforge scan "$HOME/aegisforge-smoke" --format json --fail-on none
aegisforge map "$HOME/aegisforge-smoke"
aegisforge plan "$HOME/aegisforge-smoke"
```

The scanner should report rule `AF-PY-001` for the illustrative dynamic-evaluation call. It must not execute `app.py`.

## 5. Open the local browser workbench

```sh
aegisforge serve
```

Open the exact loopback URL printed by the command in the browser on the same Android device, normally `http://127.0.0.1:8765`. Upload a ZIP containing only the disposable smoke project. Confirm a report appears, then stop the server with Ctrl+C.

The server is intentionally loopback-only. Do not expose it through a tunnel, public bind address, reverse proxy, or hosting provider.

## 6. Test mutation support only on disposable copies

Only when `safe_mutation_primitives` is reported as available, make a second throwaway copy and inspect repair/edit previews first. Do not test mutation commands on the AegisForge checkout or on personal documents. Applying repairs, applying edits, and running test suites can change files or execute project code. Project test execution is not sandboxed; use it only with projects you own and trust.

## Report the result

Record the Android version, Termux version, Python version, the two filesystem capability statuses, whether installation succeeded, whether doctor passed, whether scan/map/plan worked, and whether the local browser workbench worked.

A successful CI run on Ubuntu is not a substitute for this on-device check. Until this procedure has been run on a real device, Android/Termux support remains unverified.

import { loadPyodide } from "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/pyodide.mjs";

const PYODIDE_BASE = "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/";
const MODULES = [
  "__init__.py", "models.py", "rules.py", "analyzers.py", "dataflow.py",
  "scanner.py", "project_map.py", "assessments.py", "contracts.py",
  "dependencies.py", "webserver.py"
];
let pyodidePromise;

async function getPython() {
  if (!pyodidePromise) {
    pyodidePromise = (async () => {
      const pyodide = await loadPyodide({ indexURL: PYODIDE_BASE });
      pyodide.FS.mkdirTree("/home/pyodide/aegisforge");
      for (const name of MODULES) {
        const url = new URL("./engine/aegisforge/" + name, import.meta.url);
        const response = await fetch(url, { cache: "force-cache" });
        if (!response.ok) throw new Error("Could not load scanner engine module: " + name);
        pyodide.FS.writeFile("/home/pyodide/aegisforge/" + name, await response.text());
      }
      pyodide.runPython("import sys; sys.path.insert(0, '/home/pyodide')");
      return pyodide;
    })();
  }
  return pyodidePromise;
}

const scanPython = `import io
import json
import os
import zipfile

archive_path = "/tmp/aegisforge-browser-upload.zip"
try:
    with open(archive_path, "rb") as handle:
        archive_data = handle.read()
    if not archive_data:
        raise ValueError("The selected ZIP archive is empty.")
    if len(archive_data) > 8 * 1024 * 1024:
        raise ValueError("The archive exceeds the 8 MB limit.")
    try:
        with zipfile.ZipFile(io.BytesIO(archive_data), "r") as archive:
            entries = archive.infolist()
            if len(entries) > 1500:
                raise ValueError("The archive contains more than 1,500 entries.")
            total = 0
            for entry in entries:
                if entry.file_size < 0 or entry.compress_size < 0:
                    raise ValueError("The archive contains an invalid entry size.")
                if entry.is_dir():
                    continue
                if entry.file_size > 1000000:
                    raise ValueError("A file in the archive exceeds the 1 MB per-file limit.")
                total += entry.file_size
                if total > 24 * 1024 * 1024:
                    raise ValueError("The archive expands beyond the 24 MB total limit.")
                if entry.file_size and (entry.compress_size == 0 or entry.file_size > entry.compress_size * 200):
                    raise ValueError("The archive contains an excessive compression ratio.")
    except zipfile.BadZipFile as exc:
        raise ValueError("The selected file is not a valid ZIP archive.") from exc
    from aegisforge.webserver import scan_archive_bytes
    result = scan_archive_bytes(archive_data)
    json.dumps(result, ensure_ascii=False)
finally:
    try:
        os.remove(archive_path)
    except FileNotFoundError:
        pass`;

const financePython = `import json
import os
from aegisforge.assessments import audit_financial_csv

csv_path = "/tmp/aegisforge-financial-export.csv"
try:
    result = audit_financial_csv(csv_path)
    json.dumps(result, ensure_ascii=False)
finally:
    try:
        os.remove(csv_path)
    except FileNotFoundError:
        pass`;

const scopePython = `import json
import os
from aegisforge.assessments import build_assessment_plan, load_scope_manifest

manifest_path = "/tmp/aegisforge-scope.json"
try:
    with open(manifest_path, "w", encoding="utf-8") as handle:
        handle.write(str(scope_manifest_json))
    manifest = load_scope_manifest(manifest_path)
    result = build_assessment_plan(manifest)
    json.dumps(result, ensure_ascii=False)
finally:
    try:
        os.remove(manifest_path)
    except FileNotFoundError:
        pass`;

self.onmessage = async (event) => {
  const message = event.data || {};
  if (message.type === "scan" && !(message.archive instanceof ArrayBuffer)) return;
  if (message.type === "finance" && !(message.csv instanceof ArrayBuffer)) return;
  if (message.type === "scope" && typeof message.manifest !== "string") return;
  if (!["scan", "finance", "scope"].includes(message.type)) return;

  try {
    self.postMessage({ status: "Loading the pinned Python runtime in a background worker…" });
    const pyodide = await getPython();
    let result;
    if (message.type === "scan") {
      self.postMessage({ status: "Preparing the temporary in-browser scan…" });
      pyodide.FS.writeFile("/tmp/aegisforge-browser-upload.zip", new Uint8Array(message.archive));
      self.postMessage({ status: "Analyzing source files, Solidity and dependencies in this browser…" });
      result = await pyodide.runPythonAsync(scanPython);
    } else if (message.type === "finance") {
      self.postMessage({ status: "Preparing the temporary financial CSV…" });
      pyodide.FS.writeFile("/tmp/aegisforge-financial-export.csv", new Uint8Array(message.csv));
      self.postMessage({ status: "Auditing transaction and ledger consistency in this browser…" });
      result = await pyodide.runPythonAsync(financePython);
    } else {
      self.postMessage({ status: "Validating authorization and preparing the assessment plan…" });
      pyodide.globals.set("scope_manifest_json", message.manifest);
      result = await pyodide.runPythonAsync(scopePython);
      pyodide.globals.delete("scope_manifest_json");
    }
    self.postMessage({ result: JSON.parse(result) });
  } catch (error) {
    self.postMessage({ error: error && error.message ? error.message : String(error) });
  } finally {
    if (pyodidePromise) {
      try {
        const pyodide = await pyodidePromise;
        for (const path of [
          "/tmp/aegisforge-browser-upload.zip",
          "/tmp/aegisforge-financial-export.csv",
          "/tmp/aegisforge-scope.json",
        ]) {
          try { pyodide.FS.unlink(path); } catch (_) {}
        }
        try { pyodide.globals.delete("scope_manifest_json"); } catch (_) {}
      } catch (_) {}
    }
  }
};

import { loadPyodide } from "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/pyodide.mjs";

const PYODIDE_BASE = "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/";
const MODULES = ["__init__.py", "models.py", "rules.py", "analyzers.py", "dataflow.py", "scanner.py", "project_map.py", "webserver.py"];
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

const scanPython = "import io\nimport json\nimport os\nimport zipfile\narchive_path = '/tmp/aegisforge-browser-upload.zip'\ntry:\n    with open(archive_path, 'rb') as handle:\n        archive_data = handle.read()\n    if not archive_data:\n        raise ValueError('The selected ZIP archive is empty.')\n    if len(archive_data) > 8 * 1024 * 1024:\n        raise ValueError('The archive exceeds the 8 MB limit.')\n    try:\n        with zipfile.ZipFile(io.BytesIO(archive_data), 'r') as archive:\n            entries = archive.infolist()\n            if len(entries) > 1500:\n                raise ValueError('The archive contains more than 1,500 entries.')\n            total = 0\n            for entry in entries:\n                if entry.file_size < 0 or entry.compress_size < 0:\n                    raise ValueError('The archive contains an invalid entry size.')\n                if entry.is_dir():\n                    continue\n                if entry.file_size > 1000000:\n                    raise ValueError('A file in the archive exceeds the 1 MB per-file limit.')\n                total += entry.file_size\n                if total > 24 * 1024 * 1024:\n                    raise ValueError('The archive expands beyond the 24 MB total limit.')\n                if entry.file_size and (entry.compress_size == 0 or entry.file_size > entry.compress_size * 200):\n                    raise ValueError('The archive contains an excessive compression ratio.')\n    except zipfile.BadZipFile as exc:\n        raise ValueError('The selected file is not a valid ZIP archive.') from exc\n    from aegisforge.webserver import scan_archive_bytes\n    result = scan_archive_bytes(archive_data)\n    json.dumps(result, ensure_ascii=False)\nfinally:\n    try:\n        os.remove(archive_path)\n    except FileNotFoundError:\n        pass";

self.onmessage = async (event) => {
  const message = event.data || {};
  if (message.type !== "scan" || !(message.archive instanceof ArrayBuffer)) return;
  try {
    self.postMessage({ status: "Loading the pinned Python runtime in a background worker…" });
    const pyodide = await getPython();
    self.postMessage({ status: "Preparing the temporary in-browser scan…" });
    pyodide.FS.writeFile("/tmp/aegisforge-browser-upload.zip", new Uint8Array(message.archive));
    self.postMessage({ status: "Analyzing source files in this browser. Uploaded code is never executed…" });
    const report = await pyodide.runPythonAsync(scanPython);
    self.postMessage({ result: JSON.parse(report) });
  } catch (error) {
    self.postMessage({ error: error && error.message ? error.message : String(error) });
  } finally {
    if (pyodidePromise) {
      try {
        const pyodide = await pyodidePromise;
        try { pyodide.FS.unlink("/tmp/aegisforge-browser-upload.zip"); } catch (_) {}
      } catch (_) {}
    }
  }
};

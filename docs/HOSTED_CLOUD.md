# AegisForge hosted read-only workbench

The hosted workbench is an optional browser-accessible scanner for small ZIP
archives. It is separate from the loopback-only local workbench.

## Security boundary

- The hosted API accepts only ZIP uploads through the same-origin HTTPS page.
- A private bearer access key is required for both access validation and scans.
  Set it as the Render environment variable \`AEGISFORGE_ACCESS_KEY\`; never put
  it in Git, HTML, JavaScript, or a URL.
- The service runs static analysis only. It does not execute uploaded code,
  install dependencies, run project tests, apply repairs, invoke a shell, or
  connect to a user's cloud services.
- The scanner extracts supported files into a temporary directory, runs the
  existing bounded scanner and project mapper, then removes the temporary
  directory when the request completes. No project database or object store is
  configured. The service does not retain scan history.
- Request and application logging deliberately omit request paths, headers,
  uploaded source and report contents.
- The hosted limits are 8 MB per ZIP, 1,500 archive entries, 1 MB per entry and
  24 MB total uncompressed content. Only one scan runs at a time.
- Use the service only for code you own or are authorized to assess. Do not
  upload API keys, passwords, private certificates, customer data or other
  secrets. A shared access key is not user identity or a substitute for
  enterprise authentication.
- Static-analysis output is evidence for human review, not a guarantee that a
  project is secure. Findings can be false positives or miss issues.

## Render deployment

Create a **Web Service** from this repository with:

| Setting | Value |
|---|---|
| Branch | \`release/aegisforge-0.5.0\` |
| Runtime | Python |
| Region | Frankfurt |
| Instance plan | Free |
| Build command | \`pip install .\` |
| Start command | \`python -m aegisforge.cloudserver\` |
| Health check path | \`/healthz\` |
| Environment variable | \`AEGISFORGE_ACCESS_KEY\` = a high-entropy secret of at least 32 characters |

Do not attach a persistent disk or database. The application uses the platform's
temporary filesystem only. The server binds to \`0.0.0.0\` and reads the assigned
port from Render's \`PORT\` environment variable.

The free web-service tier can spin down after inactivity and can restart. A
first request after idle time can therefore take longer. The temporary scan
folder is removed at the end of each request; any interrupted work is discarded
when the process exits.

## Local verification

Run the full project test suite with:

\`\`\`sh
python -m unittest discover -s tests -v
\`\`\`

Start the hosted server locally with a test key:

\`\`\`sh
AEGISFORGE_ACCESS_KEY='replace-with-a-random-secret-of-at-least-32-characters' python -m aegisforge.cloudserver
\`\`\`

Open \`http://127.0.0.1:8000\`, enter the same key, and upload a small ZIP you
are authorized to inspect. The hosted server accepts HTTP only for localhost
development; production browser requests must be same-origin HTTPS.

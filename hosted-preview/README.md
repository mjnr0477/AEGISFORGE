# AegisForge hosted preview

This directory is a **static, read-only product showcase**. It is designed for a public static-site host and deliberately contains no upload form, scan API, file reader, network client, account system, or remote execution feature.

The buttons switch between fixed illustrative reports. The findings are prewritten demonstration fixtures, not the result of a scan and not a guarantee of what AegisForge will report for a real project. The sample JSON export includes `live_scan: false` and a disclaimer.

## Static hosting boundary

Deploy this directory as a **static site**, with:

- Repository: `mjnr0477/AEGISFORGE`
- Branch: `release/aegisforge-0.5.0`
- Root directory: `hosted-preview`
- Build command: none
- Publish directory: `.`

Do not deploy this folder as a web service or connect it to the local scanner. The site has a restrictive Content Security Policy with `connect-src 'none'`; its JavaScript uses only embedded sample data and DOM text APIs.

## Real project scanning

Real project inspection remains local. From a trusted checkout:

```bash
python -m pip install .
aegisforge doctor
aegisforge serve
```

Open the local URL printed by the command on the same device. The loopback server must not be changed to bind to a public interface as part of this static-preview setup.

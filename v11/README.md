# Log Masker v11

The imported v11 release, kept for comparison. Use the [current app](../app/README.md) for new work.

Log Masker v11 finds sensitive values in logs, lets you review them and replaces them. Always check the result before you share it. The models are English and can miss Dutch names.

## Quick start

Open `Log-Masker-v11.html` for the browser version. For more recognition, first install Python 3.11 or 3.12 (64-bit).

- **Windows x64:** double-click [Start-Log-Masker.bat](Start-Log-Masker.bat).
- **Mac with Apple Silicon:** start [Start-Log-Masker.command](Start-Log-Masker.command).

Choose Y at the first start to download the models. Keep at least 6 GB of disk space free. After that you can work offline. Leave the terminal window open and stop the server with Ctrl+C.

## What is in this version?

The commits split the existing v11 release by part. They describe the import and are no timeline of the original development.

1. **Browser app:** the built-in models and rules mark possible sensitive values. You review the selection before you mask the text.
2. **Local analysis:** the Python server uses spaCy and GLiNER for persons, organizations and locations. The installation checks the downloads with SHA-256.
3. **Start files:** Windows and macOS each have a script that sets up Python and starts the local server.
4. **Regression test:** after the installation, run `node check.mjs` with Node.js 20 or later. The test compares the values found in 59 made-up logs with the expected results. It does not measure accuracy on real customer data.
5. **Manual:** see [README.txt](README.txt) for the connection status, scan limits and installation problems.

Keep real logs, mappings and local model files out of Git.

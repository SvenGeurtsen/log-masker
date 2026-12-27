LOG MASKER  /  ADVANCED v11  /  CPU EDITION

Extract this entire ZIP into a writable local folder. Install 64-bit Python
3.11 or 3.12 from python.org first. Keep the folder in place after setup.

Windows x64    Double-click Start-Log-Masker.bat (requires the py launcher).
Apple Silicon  Double-click Start-Log-Masker.command. If the execute bit was
               lost, open Terminal in this folder and use
               bash Start-Log-Masker.command
               If Python reports certificate errors, use the Python.org
               Install Certificates.command supplied with that Python version.

On first launch choose Y to create the full local setup. Reserve at least
6 GB of free space. Setup installs CPU PyTorch, spaCy and GLiNER and fetches
English model assets from GitHub and Hugging Face. It checks SHA-256 hashes
for the model files. Downloads can take several minutes. Only run setup
where third-party installs and model downloads are permitted.

After setup, launch the same way without internet. Keep the terminal open.
Your browser opens a local 127.0.0.1 page on a random port. Paste a sample
first. Analyze, review selections, then anonymize. Check output before sharing.
Ctrl+C in the terminal stops the local service. Close the tab to clear the UI.
Do not share private mappings. Keep your models, logs and .venv out of Git.

Green   ML Connected   Embedded models and both Python engines available
Amber   ML Limited     See the engine list for missing or incomplete coverage
Red     ML Disconnected   Rules only

Opening Log-Masker-v11.html directly runs only the browser models and rules.
A failed setup can be retried on the next launch. To rebuild after moving
the folder, rename the generated .venv folder and restart the launcher.

The full app sends raw input to the local Python process on this computer.
The server binds to loopback, checks browser origin and host, serves only
the app and inference routes and disables request logging. No remote model
lookups during normal use. Process only on a trusted machine.
Advanced processing uses up to 512 unique overlapping windows per project
and a 180 second client timeout. The embedded scan still runs on the input
when advanced coverage is limited. Cancelling a request may leave CPU work
running briefly. Review warnings, split large logs and use customer aliases.
The English models can miss Dutch names or abbreviations. Entity categories
can be wrong even when the value is masked. This is a review aid.

Optional regression test after full setup, with Node.js 20+ installed
    node check.mjs
Uses synthetic samples.json. Checks exact values, per case, independent of
category. These are development and regression fixtures, not a production
accuracy estimate. Tests were run in Linux Chromium and Python 3.12 on CPU.
The launchers target Windows x64 and Apple Silicon and need native validation.

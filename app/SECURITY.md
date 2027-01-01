# Security

## Report a problem

Do not report a leak or a vulnerability in a public issue. Use **Security > Report a vulnerability** on GitHub, if that is enabled for this repository. Only send made-up examples, never real logs, passwords or mappings.

A sensitive value that was missed is a security problem as well. Name the log source and add a made-up line with the same pattern.

## Principles

- **Input is not trusted.** The app never shows log text as HTML, and a Content Security Policy only allows its own scripts and requests to its own server.
- **The local server only listens on `127.0.0.1`**, on a random port. It checks the host, the origin, a header of its own and the content type. A request has at most 64 lines and 1 MiB of text. There is no password: other programs on the same computer are outside this protection.
- **Python packages and model files are checked with SHA-256 during the installation.** They are not checked again at every start, so keep the folder where others cannot write.
- **Mappings are encrypted with AES-256-GCM.** The key comes from your passphrase with PBKDF2 (600,000 rounds). A weak passphrase stays weak. Whoever loses the passphrase cannot open the mapping.
- **Detected credentials are replaced by `[REDACTED]` for good** and are not in a mapping.
- **If masking would break the structure of JSON, CSV or XML, there is no output.**

## Supported versions

Only the newest version gets improvements. No external security test was done. The packages are not signed, so check `SHA256SUMS`.

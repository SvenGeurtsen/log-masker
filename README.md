# Log Masker

Log Masker replaces sensitive values in security logs with consistent labels, on your own computer. It is for SOC analysts who want to share a log with a colleague, a vendor or an AI assistant and still be able to follow what happened.

**Read every output before you share it.** The result is pseudonymized, not anonymous. On logs from sources it had never seen, v14.2.4 left at least one sensitive value readable in 48% of the logs, and in 23% without any warning. That set was made to be hard, with many company names inside other names. On an easier set v14.2.3 had 12% and 4%. See [Measurements](app/eval/RESULTS.md).

## Example

Two made-up lines from two different systems:

```text
08:41:06 VPN login_failed src=10.1.2.3 user=alex host=lab-west
08:41:23 PROXY deny src=0x0A010203 user=ALEX dst=203.0.113.9 token=demo-value-1234
```

```text
08:41:06 VPN login_failed src=[IP_001] user=[USER_001] host=[HOST_001]
08:41:23 PROXY deny src=[IP_001] user=[USER_001] dst=[IP_002] token=[REDACTED]
```

What survives:

- **The same value keeps the same label**, across lines and files. Here the address is recognized in both spellings, and the account in both cases.
- **Times, actions, ports, event IDs and field names stay readable**, so the order of events remains clear. Terms with an unusual name can still be masked by mistake.
- **Credentials do not survive.** They become `[REDACTED]` and cannot be restored.

## Status

| | |
| --- | --- |
| Version in this checkout | 14.2.4, see `app/VERSION` |
| Released | v14.0.0 is the latest tag. Versions 14.1 to 14.2.4 are [unreleased](CHANGELOG.md#unreleased) |
| Used by hand | Windows 11 with Node.js 24 and Edge |
| Automated tests | Pass on Linux, Windows and macOS. See [Testing](docs/testing/README.md#results) |
| Not tested | Firefox and Safari, and the installation with GLiNER on macOS or Linux. A macOS package is built, but was never started on a Mac |
| License | None chosen yet |

## Quick start

**In the browser, without installation:** open `app/Log-Masker.html`, choose **Load sample**, then **Analyze**, review the values and choose **Anonymize log**.

**On the command line, with Node.js 24:**

```sh
cd app
node cli.mjs mask example.log --out masked --model off
```

With the two lines above in `example.log`, the command prints this and writes `masked/masked-001.log`:

```text
Document 1: Review required. 2 lines, 7 values masked, 0 open warnings. masked-001.log
Read by built-in models: 100% of 2 lines. GLiNER: not used.
Read every output before you share it.
```

The exit code is 2: a person has to read the output. For better recognition of names in sentences, install the [full version](app/INSTALL.md) with the local model GLiNER.

## How it stays local

Processing makes no requests outside your computer. Only the one-time installation of GLiNER downloads packages and model files. [How this was tested](docs/security/offline-verification.md) includes what the test does not prove.

## Documentation

Start with the [manual](app/README.md), or find a page by task in the [documentation index](docs/DOCUMENTATION_INDEX.md).

| Folder | Edition |
| --- | --- |
| `app/` | The current version, described on this page |
| root | The [original browser edition](docs/original-edition.md), v1.0.0 |
| `v11/` | The imported [v11 release](v11/README.md), kept for comparison |

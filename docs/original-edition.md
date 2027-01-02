# Original browser edition (v1.0.0)

The page in the root of this repository. It uses rules only and shares no code with the current app in `app/`. Use the [current app](../app/README.md) for new work.

Prepare a copy of security events for a ticket or handover. Repeated values keep a consistent label within a masking run, so a reviewer can still follow a connection across events.

Open **index.html** in a modern browser. No server, npm install or account is required.
Select **Load example**, then **Mask log**. Compare the original with the result.

~~~text
08:41:06  src=192.0.2.18 user=alex action=deny
08:41:23  src=192.0.2.18 user=alex action=allow

08:41:06  src=[IP_001] user=[USER_001] action=deny
08:41:23  src=[IP_001] user=[USER_001] action=allow
~~~

## Review before sharing

1. Paste text or use **Open files**. Multiple UTF-8 files are joined with a newline without their filenames. The browser normalizes line endings.
2. Run **Mask log**. Review the counts and compare both panes. Rules cover common IPv4 and IPv6 addresses, MAC addresses, emails, user and host fields, passwords, tokens and authorization headers.
3. Select missed text in the original pane and click **+ Mask selection**. Check **Custom terms** and rerun. Terms match exact case and punctuation anywhere in the input.
4. Use **Download** to save a text copy of the masked output. **Restore** displays the unmasked text. Clear the workspace when done.

This is reversible pseudonymization. Unquoted multiword fields, unusual encodings, names and other contextual details may survive. Some values may also be overmasked. Treat output as unreviewed until you have checked it. Output is text and may require adjustment for structured parsers.

## Private mapping

The browser keeps the current mapping in memory. Editing the input, clearing the workspace or reloading it discards this mapping.
If restoration is necessary, save **Private mapping → Save private mapping** first.
The JSON contains the masked text and original values in plain text. Keep it private, separate from the shared copy and out of Git.
To restore later, open the masked file, then choose **Load mapping and restore** with the corresponding JSON. Only use trusted files. Different sessions can produce identical masked text, so keep each pair together.

## Scope and limits

- The page has no external assets, analytics or remote model calls. The browser, clipboard and downloaded files are outside the app's control.
- The scanner processes up to 1,048,576 input characters, 100 custom terms (16,384 characters combined) and 40,000 candidate matches. File import accepts a 1 MiB batch or one file up to 4 MiB to reopen a masked result. A mapping file can be up to 16 MiB. Split long logs into smaller inputs.
- [Optional local spaCy helper](../LOCAL-ML.md) suggests terms from a separate Python command. The web page uses deterministic rules.
- Keep real data outside the repository. Use synthetic input in issues and tests.

## Development

Run from the root with Node.js and Python 3.11+. The tests use built-in libraries. The Python tests check candidate filtering using synthetic objects and do not require a model.

~~~sh
node --test test/mask.test.js
python -m unittest discover -s test
node build.js
~~~

Open **dist/Log-Masker.html** for a standalone copy. A bare `node --test` in the root also runs the tests of the app, which take several minutes. Those are meant for Node.js 24, and also pass with 22. The workflow `checks.yml` runs that, the Python tests and this build.

The matcher in **mask.js** collects spans in the original string, merges overlaps, skips existing labels and writes a new string in one pass. **app.js** handles browser events and uses text nodes to display untrusted log content.

[Release history](../CHANGELOG.md)

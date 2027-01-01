# Architecture

How Log Masker in `app/` works. The original edition in the root and `v11/` are separate and share no code with it.

## Parts

| Part | Files | Role |
| --- | --- | --- |
| Engine | `app/src/engine/*.js` | Finds, labels, masks and checks. Pure JavaScript without packages |
| Interface | `app/src/ui/` | The page: input, review and result. English source text with a Dutch translation in `nl.json` |
| Command line | `app/cli.mjs` | Large files and automation. Loads the same engine through `app/engine.mjs` |
| Local server | `app/server.py` | Serves the page and runs GLiNER. Listens on `127.0.0.1` only |
| Installer | `app/setup_models.py`, `Start-Log-Masker.*` | Installs pinned packages and model files, then starts the server |
| Build | `app/build.mjs`, `app/package.py` | One HTML file, and the release files |

There are two ways to run the app. Opened as a file, the page uses rules and the two built-in models. Opened through the server, it also asks GLiNER.

## Data flow and trust boundaries

```mermaid
flowchart LR
  log[Log: untrusted text]
  subgraph computer[Your computer]
    subgraph browser[Browser tab]
      page[Page: review and approval]
      worker[Web worker: engine and built-in models]
    end
    subgraph node[Command line, Node.js]
      cli[cli.mjs: same engine]
    end
    subgraph python[Local server on 127.0.0.1]
      server[server.py]
      gliner[GLiNER model]
    end
    out[Masked text]
    map[Encrypted mapping or labels]
  end
  setup[setup_models.py, once]
  internet[PyPI, PyTorch, Hugging Face]
  log --> page
  log --> cli
  page <--> worker
  page <-->|pieces of text and findings| server
  cli <-->|pieces of text and findings| server
  server <--> gliner
  page -->|after approval| out
  cli --> out
  page -->|on request| map
  cli -->|on request| map
  internet -->|installation only| setup
  setup --> gliner
```

- **Log text is never trusted.** It is shown as text and never run or followed.
- **The browser tab and the Node.js process hold the original text** in memory only. The page writes nothing to browser storage.
- **The server gets original text**, but only the pieces that GLiNER reads. It stores nothing. Any program on the same computer can reach it, other computers cannot.
- **Files that leave the process** are the masked text, and on request an encrypted mapping, encrypted labels, a report and a list of file names.
- **The internet is only used by the installer.** See [Offline verification](../security/offline-verification.md).

There is no planned architecture that differs from this.

## From text to masked text

The steps are separate on purpose. Detection runs once, and a changed choice never starts a new detection.

1. **Plan** (`CaseTools.plan`): collects the pieces of text that GLiNER should read. Only when that model is used.
2. **Ask the model** (`ModelRun.run`): sends the pieces in batches of up to 32, retries once, and keeps track of what was not answered.
3. **Analyze** (`CaseTools.analyze`): detects, links different notations of one identity and gives every value its label. The result is a snapshot that later steps never change.
4. **Finish** (`CaseTools.finish`): applies the choices of the reviewer to the snapshot, writes the text, checks it and decides the status.

`CaseTools.process` runs analyze and finish in one call. The tests use it.

### Detection

`masker.js` combines all sources for one document. [Detection](../detection/pipeline.md) explains which find wins. In broad order:

- **Known places:** fields of log sources, fixed positions, credentials and personal data with a check digit (`sources.js`, `layouts.js`, `secrets.js`, `pii.js`, `soc.js`, `xdr.js`). These beat any model.
- **Packed messages:** text inside JSON, CSV or XML is unpacked and read like plain text (`formats.js`).
- **Models:** two embedded models (`context-ner.js`, `cnn.js`) and the answers of GLiNER. Long lines are read in pieces (`segments.js`), and lines that only differ in numbers and addresses are read once (`templates.js`).
- **Places in a line:** sentences and records that ask for an account or a machine (`slots.js`).
- **Across the project:** columns and people that one line makes clear also count in the other lines (`positions.js`), and every notation of one identity gets the same label (`entities.js`).

What a name of a field means is decided in one place, `roles.js`. It reads the build-up of the name, so `lastLoggedOnUser` holds an account and `user_agent` does not. Word lists live in `lexicon.js`, `terms.js`, `names.js`, `products.js` and `field-catalog.js`.

### Review

`review.js` turns the snapshot into text. Credentials are always redacted. Custom terms, customer names, IP, MAC and email addresses cannot be switched off one by one.

Afterwards `LogFormats.validate` compares the structure of the JSON, CSV and XML before and after. A broken structure is an error without output.

### Final check

`check.js` reads the finished text, not the analysis. It combines three views:

1. `verifier.js`, which shares no decisions with the detection but does use the same word lists.
2. Consistency: a value that was masked in one place may not stay readable in another.
3. Known fields, read back from the output.

Warnings have four levels: `critical` (a credential may be readable, the export is blocked), `high`, `medium` and `info` (left visible on purpose).

`known-source.js` decides separately whether every line and field of the text is known. If not, the status is never `ready`.

### Status

`status.js` is the only place that decides the state, the reasons and the exit code. The interface and the command line show its result and never derive their own.

## Engine files and load order

`order.json` lists the modules in groups. Each group becomes one `<script>` element in the page. The order matters for code that runs while loading. At run time every module can call every other one. `engine.mjs` runs the same code in Node.js, so the app and the command line cannot differ in rules.

`weights.js` and `cnn.js` hold the embedded models. They come from v11. How they were trained is not documented.

## Interface

The engine runs in a web worker that is built from the script elements of the page (`runner.js`). The worker keeps the analysed input for as long as the review lasts. Any change of the input or the settings ends the review and drops earlier approvals.

Log text is shown as text nodes, never as HTML. `build.mjs` writes a Content Security Policy with the hash of every script and style, so nothing else can run.

## Command line

Projects up to 16 MiB and 64 files run as one whole, exactly like in the app. Larger ones go in parts of 4 MiB and in two passes:

1. Analyze every part and collect identities and credentials.
2. Mask every part with that shared evidence and one set of labels.

A part ends on a line break, not inside a private key and not inside a quoted cell shorter than 256 KiB. Later parts of a table get its header again. The result can still differ from the app on a few values.

Output is written to a temporary file first and gets its final name when the status allows it.

## Rules to keep

- Nothing leaves the computer in normal use. Only the installer uses the internet.
- No original value in a warning, a report or an error message.
- Detection does not run again after the review has started.
- An unknown source, a warning or an unread line is never `ready`.
- The output keeps its structure, and a mapping restores it exactly, except for credentials.

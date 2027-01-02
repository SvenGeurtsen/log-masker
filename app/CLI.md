# Command line

With Node.js 24. Uses the same engine as the app and needs no installation. GLiNER only works when the full version is installed in the same folder, see [INSTALL.md](INSTALL.md).

```sh
node cli.mjs mask firewall.log --out masked --report report.json
node cli.mjs mask a.log b.json --out masked --mapping private
node cli.mjs restore masked/masked-001.log --mapping private/mapping-001.lmmap --out original.log
node cli.mjs --help
```

The passphrase for mappings comes from the environment variable `LOG_MASKER_PASSPHRASE` (at least 12 characters). Messages go to stderr.

## Options for `mask`

| Option | Meaning | Default |
| --- | --- | --- |
| `--out <folder>` | Folder for the output. Required | |
| `--profile full\|vendor\|team` | Recipient: mask everything, vendor support or internal handover. See [the manual](README.md#settings) | `full` |
| `--keep <file>` | Values that stay visible, one per line | |
| `--customers <file>` | Customer names and aliases, one customer per line, aliases separated by `\|` | |
| `--terms <file>` | Exact texts to mask, one per line | |
| `--mapping <folder>` | Saves an encrypted mapping per file | None |
| `--names <file>` | Saves which name belongs to which number. Private | None |
| `--model off\|auto\|required` | Use of GLiNER | `auto` |
| `--model-minutes <n>` | Time limit for GLiNER. `0` means no limit | `10` |
| `--report <file.json>` | Report without original values | None |
| `--unattended` | Allows exit code 0 when nothing is open | Off |
| `--force` | Replaces existing output, mappings, and an existing file for `--report` or `--names` | Off |

There are also `--help` and `--version`. Switching single categories and preserving subnet groups only works in the app.

`restore <masked file> --mapping <file.lmmap> --out <file>` restores a file. This only works with the unchanged masked text, and it never overwrites a file.

## Exit codes

| Code | Meaning | Output |
| --- | --- | --- |
| 0 | Done. Only with `--unattended`, with full coverage, without open warnings and when every line and field is known | Yes |
| 1 | Error | No |
| 2 | A person has to review the output. This is the default | Yes |
| 3 | Blocked: a credential may still be readable | Not for that file |
| 4 | `--model required` and the model is not there | No |
| 5 | Not read completely, or cancelled with Ctrl+C | Only when not read completely |

With more files the code counts for the whole project. An address that a profile leaves visible is no open warning, so code 0 is possible with `vendor` and `team`. With `--model auto` and no working model you get code 2, also with `--unattended`. Use `--model off` when you do not want GLiNER. `restore` gives 0 or 1.

**No code proves that a text is anonymous.** Do not let automation share files on code 0 alone. Ready means that the final check found nothing, and it does not find everything. See [known limitations](README.md#known-limitations).

## Files

- **Input:** text in UTF-8, or UTF-16 with a byte order mark. Other files give an error.
- **Names:** output is called `masked-001.log`, `masked-002.json` and so on. An unknown extension becomes `.txt`. The original file name is not in the output, the report or the messages.
- **Overwriting:** existing output and mappings are not overwritten. With `--force` they are removed first, so old output never passes for new.
- **`--report` and `--names`:** the command stops with code 1, before it writes anything, when the file already exists. `--force` replaces it. A path that the command itself reads or writes, such as an input file, a list or `masked-001.log`, is refused with `--force` as well. The folder has to exist.
- **`--names` is private.** It holds the original file names, so a path in the output folder is refused.
- Mappings have to be in another folder than the output. That is checked.
- Temporary files are removed after success, an error and Ctrl+C. After a hard stop that happens at the next run in the same folder.

**Limits:** custom terms and customer names have the same [limits as in the app](README.md#limits). A line can be up to 64 MiB long. Mappings work for files up to 200 MiB. There is no other fixed limit to the size.

## Coverage and report

The report is JSON and contains no original values and no file names.

| Field | Content |
| --- | --- |
| `version` | Version of Log Masker |
| `state` | `ready`, `review-required`, `partial`, `model-unavailable`, `rules-only` or `blocked` |
| `complete` | Was everything read that was requested? Says nothing about safety |
| `reasons` | Why the state is what it is, see below |
| `approval` | Always `required`: a person has to read the output |
| `exitCode` | The exit code of the run |
| `coverage` | Numbers of documents, lines and text patterns, and how many lines each model read |
| `warnings` | Numbers per severity: `critical`, `high`, `medium` and `info` |
| `documents` | Per file: `document`, `output`, `state`, `reasons`, `lines`, `masked`, `warnings` and `findings` |

Every entry in `findings` has `severity`, `category`, `count`, `lines` and `places`. `places` gives the line, the column and the length in the masked file, up to 20 per kind. Columns count from 1 in UTF-16 units.

| Reason | Meaning |
| --- | --- |
| `credential` | A credential may still be readable |
| `warnings` | Warnings are open |
| `unknown-source` | The text has lines or fields that Log Masker does not know |
| `nothing-masked` | Nothing was masked |
| `model-unavailable` | GLiNER was requested and does not work |
| `model-partial` | GLiNER did not read everything |
| `embedded-partial` | The built-in models did not read everything |
| `rules-only` | Only the rules worked |
| `browser-only` | GLiNER was not requested. This does not change the state |

`--model auto` continues without GLiNER and reports `model-unavailable`.

Projects up to 16 MiB and 64 files are processed as one whole, exactly like in the app. Larger projects go in parts. Identities are shared between the parts, but a few values can still come out differently than in the app.

## Changed since v14.2.2

| Was | Is now |
| --- | --- |
| A number in an object about a person, or in a sentence, could stay with code 0 | The number is masked. A long number that nothing explains gives code 2 |
| The name of a column such as `CreatedBy` could be masked | Names of columns stay, also in packed tables |
| Labels of an earlier run could be masked again | `[USER_001]` and other labels stay as they are |
| In JSON only values were masked | When every field name is a host with an outcome behind it, those names are masked |

Exit codes, options and the report are the same.

## Changed since v14.2.1

| Was | Is now |
| --- | --- |
| An account of digits only in an unknown field could end with code 0 | A long number in an unknown field gives a warning and code 2, except for the known cases above |
| A CSV with cells of more than one line could be unreadable after masking | Masks stay inside the cell. JSON, CSV and XML are checked after masking. If the structure would break, processing stops with code 1. The message names the document and the line, never the content |
| Large files could be cut in the middle of a cell | A part ends between two rows, as long as a cell is shorter than 256 KiB |
| `lines` per warning | Also `places` with line, column and length |

## Changed since v14.2

| Was | Is now |
| --- | --- |
| Code 0 could depend on the order of the columns | Every cell is judged by itself. A table with an unknown cell always gives code 2 |
| Nested JSON could be unreadable after masking | Every level of JSON is checked after masking. If a level would break, processing stops with an error |

## Changed since v14.1

| Was | Is now |
| --- | --- |
| Code 0 with `--unattended` when there was no warning | Only when Log Masker knows every line and every field. Otherwise code 2 with the reason `unknown-source`. **Existing scripts get code 2 more often** |
| Reasons only for the whole report | Also per document, in `reasons` |

## Changed since v14.0

| Was | Is now |
| --- | --- |
| Exit code 0 when there was no warning | Code 2. Code 0 only with `--unattended` |
| `masked-<original name>` | `masked-001.log` |
| `--mapping` without a value, next to the output | `--mapping <folder>`, outside the output folder |
| Output was overwritten | Error, unless `--force` |
| Report with `files` | Report with `documents`, `coverage` and `state` |

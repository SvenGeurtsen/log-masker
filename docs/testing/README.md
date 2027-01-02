# Testing

## Run the tests

From `app/`:

```sh
node --test "test/!(browser|cli|review).test.mjs"   # engine
node --test test/review.test.mjs                    # takes minutes: lines up to 20 MiB
node --test test/cli.test.mjs
node --test test/browser.test.mjs
python -m unittest discover -s test
node test/full-stack.mjs                            # with the real model
```

These are independent, so you can run them side by side.

| File | Covers |
| --- | --- |
| `engine.test.mjs` | Credentials, personal data, exact restore and the samples in `regression.json` |
| `sources.test.mjs` | Log sources, one label per identity, the keep list and packed messages |
| `accounts`, `numbers`, `places`, `slots` | Names by field, by number, by form and by their place in a line |
| `structure`, `tables` | JSON, CSV and XML stay valid in every packing |
| `review.test.mjs` | Choices, restore, warnings, status and very long lines |
| `joined.test.mjs` | Known companies inside longer names, and the log types of PAN-OS |
| `switches.test.mjs` | The IP switches, serial and ticket numbers, and the files of `--report` and `--names` |
| `fuzz.test.mjs` | Randomly damaged input |
| `cli.test.mjs` | Options, exit codes, cleanup and large files |
| `browser.test.mjs` | The built page in a real browser. Skipped without one, unless `REQUIRE_BROWSER` is set |
| `test_server.py`, `test_setup.py` | Access rules of the server, and downloads of the installer |
| `full-stack.mjs` | Limits from `quality.json` with the real model |

Use invented values only. Never add real logs, mappings or model files to Git.

### Results

| Where | What | Result |
| --- | --- | --- |
| Windows 11, v14.2.4, commit `15ee24a` | All 201 Node.js tests, 12 Python tests and the test with the real GLiNER model | Passed |
| Windows 11, commit `67aa7bc` | All 186 Node.js tests, 12 Python tests and the test with the real GLiNER model | Passed |
| GitHub, [app.yml](https://github.com/SvenGeurtsen/log-masker/actions/runs/53219155177), commit `2717f1a` | All tests of the app on Linux, Windows and macOS, with a real browser, the build check and the packages | Passed |
| GitHub, [checks.yml](https://github.com/SvenGeurtsen/log-masker/actions/runs/53219155178), commit `2717f1a` | `node --test` in the root with Node.js 22 on Linux, the Python tests and the build of the original edition | Passed |

Commits `67aa7bc` and `2717f1a` have the same code, that of v14.2.3. v14.2.4 was not tested on GitHub. The test with the real model was skipped there, because it only runs when someone starts it by hand. So GLiNER was only tested on Windows.

The original edition has its own tests in the root: `node --test test/mask.test.js` and `python -m unittest discover -s test`.

## Measure quality

From `app/`:

```sh
node eval/generate.mjs 101 168 > documents.jsonl
node eval/score.mjs documents.jsonl --misses
node eval/score.mjs documents.jsonl --python <folder with .venv and models>
```

The first number is the seed, the second the number of documents. A third argument `second` makes the other family of sources. Every line in the file is a document: `{"id","source","lang","log","spans":[{"type","start","end"}]}`. The type `KEEP` marks text that has to stay readable.

Rules for a fair measurement:

1. Freeze the code and the set before the first look.
2. Measure a new set once. After you learn from it, it is a regression set.
3. Report harmless terms that were masked, not only values that were missed.
4. Measure packed logs as well: JSON, JSON in JSON, and CSV.
5. Compare versions on the same set only. Sets differ in difficulty.

[Measurements](../../app/eval/RESULTS.md) lists every result, with the commit it belongs to. The sets of v14.2.3 and v14.2.4 are not in this repository, so those numbers cannot be reproduced from a checkout alone.

## Measure speed

There is no benchmark script in the repository. The times in [Measurements](../../app/eval/RESULTS.md#speed) come from one run per file on a laptop with an Intel i7-9750H and 16 GB of memory. Compare versions one after the other on the same computer.

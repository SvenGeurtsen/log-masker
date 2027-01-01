# Development

For the app in `app/`. Read [Architecture](architecture/overview.md) first.

## Setup

Node.js 24 and Python 3.11 or 3.12. There are no npm packages. The browser tests need Edge, Chrome or Chromium. The local model is only needed for `test/full-stack.mjs`; install it with the start script, see [app/INSTALL.md](../app/INSTALL.md).

Run everything below from `app/`.

## Build

```sh
node build.mjs                            # writes Log-Masker.html from src/
node build.mjs --check Log-Masker.html    # compares without writing
```

`Log-Masker.html` is generated and committed. Never edit it by hand. A commit that changes `src/` or `VERSION` needs a new build, or the check in CI fails.

## Test and measure

See [Testing](testing/README.md).

## Change a detection rule

1. Write a failing test with invented values, and a counterexample of the same form that has to stay readable.
2. Prefer a general form or the role of a field over a list of words. Do not copy values from a test set into the code.
3. Run all engine tests and check that no output loses its structure.
4. Measure before and after on labelled logs. Report harmless terms that are now masked as well.

## Dependencies

Edit `requirements.in` and run the `uv pip compile` command from [app/README.md](../app/README.md#develop). `package.py` stops when a package has no entry in `licenses.json`. Model files are pinned in `checksums.txt`, and their download addresses in `setup_models.py`.

## Workflows

| Workflow | Runs on | Does |
| --- | --- | --- |
| `app.yml` | Changes in `app/`, or by hand | All tests on Linux, Windows and macOS, the build check and the packages. The real model only by hand |
| `checks.yml` | Every push and pull request | `node --test` in the root with Node.js 22, the Python tests and the build of the original edition |
| `release.yml` | A tag such as `v14.2.3` | Tests, packages and a **draft** release on GitHub |

## Release

1. Update `app/VERSION`, the manual and the file names in `app/INSTALL.md`. Move the entry in `CHANGELOG.md` out of Unreleased when it is released.
2. Build, run all tests and commit.
3. Run `python package.py`. It writes the Windows and macOS ZIP, the HTML file, a CycloneDX SBOM and `SHA256SUMS` to `release/`. Two builds of one commit are identical.
4. Unpack the ZIP in a folder with spaces in its name and try the page, the command line and the start script.
5. Push the tag `v<VERSION>` only when the release is approved. The tag has to match `app/VERSION`, and pushing it creates the draft release.

Only the files in the list `COMMON` of `package.py` and everything in `src/` go into the ZIP. The folder `docs/` does not, so documents in `app/` may not link to it.

## Style

- Comments, commit messages and all documentation are in English.
- Comments explain why. Use invented examples.
- Interface text is English in the source. Add the Dutch text to `src/ui/nl.json`.

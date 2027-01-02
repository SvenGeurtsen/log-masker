# Decisions

Choices that shape Log Masker, with what was traded away. Each one is taken from a commit, a test or a measurement. Alternatives are only listed when the source mentions them.

## One HTML file with its own security policy

- **Choice:** the app is built into one offline page. A Content Security Policy only allows its own scripts.
- **Why:** it can be opened without an installation, and it cannot load anything from outside.
- **Cost:** the file is 9 MB, and GLiNER cannot be part of it. That needs the local server.
- **Source:** `b0ad9e0`, `app/build.mjs`.

## GLiNER, and no spaCy

- **Choice:** v14 removed spaCy and kept GLiNER medium v2.5.
- **Why:** on 46 made-up tickets both found everything, but spaCy masked more harmless text: a precision of 75.2% against 92.1%. Together they found nothing extra.
- **Cost:** GLiNER took about 60 ms per text, spaCy 1 ms.
- **Alternatives measured:** GLiNER int8, which was not faster, and `gliner_multi_pii-v1`.
- **Source:** `fb22451`, [Measurements](../../app/eval/RESULTS.md#models-compared-on-free-text).

## Detect once, then only apply choices

- **Choice:** the analysis is a snapshot. A choice of the reviewer never starts a new detection.
- **Why:** before, a changed choice could give another result than the one that was reviewed.
- **Cost:** the app keeps the whole analysis in memory. With 300,000 lines in the browser v14.1 was slower than v14.0 and used more memory.
- **Source:** `b2323cb`, [Measurements](../../app/eval/RESULTS.md#earlier-measurements).

## A separate check of the finished text

- **Choice:** the final check reads the output and not the analysis.
- **Why:** it has to find leaks without help from the detectors. A test with that name guards it.
- **Cost:** needless warnings. It also still shares word lists with the detection, so both can miss the same ordinary word.
- **Source:** `b948ae6`.

## Code 0 is the exception

- **Choice:** the command line gives code 2 by default. Code 0 needs `--unattended`, full coverage, no warnings and only known fields.
- **Why:** in v14.0 code 0 only meant "no warnings", which says nothing about what was missed.
- **Cost:** most logs need a person. On set R 30 of 720 logs got "ready", and 2 of those were wrong. On the harder set S no log did.
- **Source:** `6fb1359`, `baba46e`.

## An unknown source is never ready

- **Choice:** a text with a line or field that Log Masker does not know always needs a review.
- **Why:** the check cannot vouch for a kind of log that it does not know. Measured on unseen sources, 34% of the documents that v14.1 called ready still showed a value. In v14.2 that was 4.1%.
- **Cost:** the status "Ready for your review" became rare.
- **Source:** `baba46e`, [Measurements](../../app/eval/RESULTS.md#v142-on-unseen-sources).

## No output instead of broken output

- **Choice:** if masking would break JSON, CSV or XML, the run stops with an error.
- **Why:** before, masking could make nested JSON or a CSV unreadable. v14.2 broke the inner JSON in 16 of 720 logs.
- **Cost:** a log that is already damaged can be refused.
- **Source:** `2b8c48e`, `afe07be`.

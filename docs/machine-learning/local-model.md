# Local model

Log Masker has three layers of recognition. Only the third needs an installation.

| Layer | What | Where it runs |
| --- | --- | --- |
| Rules | Fields, layouts, formats and word lists | Browser or Node.js |
| Built-in models | Two small models from v11. How they were trained is not documented | Browser or Node.js |
| GLiNER | `gliner-community/gliner_medium-v2.5` with the tokenizer configuration of `microsoft/deberta-v3-base` | Python on the CPU, behind `127.0.0.1` |

GLiNER is asked for persons, organizations, companies and locations, with a threshold of 0.52. Rules, and not the model, decide about accounts, hosts and addresses. Predictions of the built-in models count from 0.45.

Versions in `requirements.in`: `gliner` 0.2.31, `torch` 2.9.1 and `transformers` 4.57.6. Commits of the model files are pinned in `setup_models.py`, their hashes in `checksums.txt`.

## Is the model really working?

These are three different things:

| Question | How to see it |
| --- | --- |
| Is the service reachable? | `GET /health` answers |
| Is the model loaded? | `GET /health` gives `["GLiNER"]`. The server only lists the model after it found a name in a test sentence |
| Did it read this text? | "Read by GLiNER" under **What was processed**, or `coverage.model` in the report of the command line |

Check it with a made-up text from `app/`, with the full version installed:

```sh
echo "Ticket opened by Mila Vermond of Larkspur Advies about the outage." > sample.log
node cli.mjs mask sample.log --out checked --report report.json --model required
```

The last lines have to say `GLiNER: 100%`. Without a working model this command gives code 4 and no output.

## When the model fails

The app never presents a run without the model as complete:

| Situation | App | Command line |
| --- | --- | --- |
| The model is not installed or not loaded | "Model unavailable" | `model-unavailable`, code 2, or code 4 with `--model required` |
| It stops halfway, after one retry | "Partial coverage" | `model-partial`, code 5 |
| The time limit is reached | "Partial coverage" | `model-partial`, code 5 |
| The page was opened as a file | The badge says "Browser version". GLiNER was not requested, so the status can still be "Ready for your review" | `browser-only` with `--model off` |
| The built-in models fail as well | "Rules only" | `rules-only` |

## What does it add?

On set R, an unseen set of v14.2.3, the same 864 logs with rules alone, with the built-in models and with GLiNER. The table per category is in [Measurements](../../app/eval/RESULTS.md#by-category-rules-alone-and-with-models).

- GLiNER raises the share of hidden values from 93.4% to 95.5%. Precision drops from 94.5% to 93.5%.
- It mostly helps with organizations and hosts in sentences. It adds nothing for addresses, which the rules find completely.
- It sometimes gives a value the wrong category. The value is then hidden, but its label is misleading.

An earlier comparison of models on free text is in [Measurements](../../app/eval/RESULTS.md#models-compared-on-free-text). That one has no numbers per category and no hardware-independent times.

# Roadmap

Nothing here is scheduled. These are goals that were measured and not met, and gaps that were confirmed in v14.2.4.

## Measured goals that are still open

On set S, the last unseen set, against v14.1:

| Goal | Result |
| --- | --- |
| At least 60% of the missed values get a warning on the spot | 28.3% |
| At most half of the logs with a remainder and no warning | 166 against 265, 63% |
| Not more false warnings | 307 against 173 |
| At most 5% of the logs with status "ready" still show a value | Undetermined, no log was "ready". 2 of 30 on set R before the repair |

See [Measurements](../app/eval/RESULTS.md#v1424-on-unseen-sources).

## Confirmed gaps

- Recognize companies that are an ordinary word without a list of customers, and hosts of a number, a code and a word, such as `42703_JQH_graniet`.
- Find a company name that is glued to other letters, such as `companyprod`.
- Recognize numbers of tickets and orders in other forms than `INC0012345`, and mask a serial number in a field that is only called `serial`.

## Not tested yet

- The installation, the start script and GLiNER on macOS and Linux. The automated tests pass there, without the model.
- Firefox and Safari.
- Real logs. Every measurement used made-up logs.

## Needs a decision

- A license.
- Releasing v14.1 to v14.2.4.

# Roadmap

Nothing here is scheduled. These are goals that were measured and not met, and gaps that were confirmed in v14.2.4.

## Measured goals that are still open

On set R, the last unseen set:

| Goal | Result |
| --- | --- |
| At most 5% of the logs with status "ready" still show a value | 2 of 30, 6.7% |
| At most 6% of the harmless terms are masked | 6.3% |

On other unseen sets the final check pointed at less than 60% of the missed values, and there were sometimes more false warnings than in v14.1. See [Measurements](../app/eval/RESULTS.md#all-first-measurements-of-this-version).

## Confirmed gaps

- Find a company name that is glued to other letters, such as `companyprod`.
- Recognize numbers of tickets and orders in other forms than `INC0012345`, and mask a serial number in a field that is only called `serial`.

## Not tested yet

- The installation, the start script and GLiNER on macOS and Linux. The automated tests pass there, without the model.
- Firefox and Safari.
- Real logs. Every measurement used made-up logs.

## Needs a decision

- A license.
- Releasing v14.1 to v14.2.4.

# Privacy and the life of your data

This page describes what the software does. It is not legal advice.

## Where is your data?

| Place | What | How long |
| --- | --- | --- |
| Browser tab | Input, analysis, output and mappings, in memory | Until you clear, reload or close it |
| Local server | The pieces of text that GLiNER reads | Not stored. Remains can stay in memory until you stop the server |
| Output folder | Masked text | Until you delete it |
| Mapping (`.lmmap`) | The masked text and the original values, encrypted with AES-256-GCM | Until you delete it |
| Project labels (`.lmcase`) | Values and labels, encrypted | Until you delete it |
| Report (`--report`) | State, counts and places. No original values and no file names | Until you delete it |
| List of names (`--names`) | Original file names, **not encrypted** | Until you delete it |
| Restored file | Original values, **not encrypted** | Until you delete it |
| Temporary files (`.log-masker-*.part`) | Masked text that was not reviewed yet, in the output folder | Until the run is done. After a hard stop until the next run in that folder |
| Clipboard | Copied text | Until you copy something else |

Reports, lists of names and temporary files are only made by the command line.

The app uses no cookies or browser storage. There are no log files with input, there is no telemetry, and after the installation processing makes no requests to the internet. The server only listens on `127.0.0.1`.

## What the software cannot guarantee

- The operating system can write memory to disk (page file, hibernation, memory dump).
- Clipboard history and synchronization of Windows or macOS are outside the app. Switch them off for sensitive work.
- Browser extensions with access to local pages can read along. Use a profile without extensions.
- The passphrase for the command line is in an environment variable. Other programs of the same user can read it.
- Deleted files may be recoverable. Use disk encryption.
- Python and JavaScript cannot be made to erase memory with certainty. Stop the server after sensitive work.

## For your organization

Masked logs remain personal data for whoever has the mapping. Even without a mapping, the combination of times, roles and events can make someone recognizable. So decide on:

1. **Purpose and legal basis:** why are logs shared, and is masking enough or can it be done with less data?
2. **Recipient:** is there a processing agreement? Is data processed outside the EEA or used to train models?
3. **Mappings:** who may open them, where are they and when are they deleted? Keep them apart from shared logs.
4. **Review:** who reads the output, and how is that recorded?
5. **DPIA:** judge whether one is needed, for example for large-scale monitoring of employees.
6. **Mistakes:** what do you do when personal data was shared after all?

Let your privacy officer judge this before you share customer logs.

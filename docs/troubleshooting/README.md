# Troubleshooting

Problems with the installation are in [Installation](../../app/INSTALL.md#when-something-fails).

## The model is unavailable

- **Symptom:** the app says "Model unavailable", or the command line stops with code 4.
- **Check:** look in the terminal. `Ready engines []` means that the model did not load. A line above it gives the reason.
- **Fix:** close the window and start again. If that does not help, remove the folder `.venv` and install again.
- **Verify:** the terminal says `Ready engines ['GLiNER']`, and "Read by GLiNER" shows your lines after an analysis.

## The status is "Partial coverage"

- **Symptom:** the status is "Partial coverage", or the exit code is 5.
- **Check:** **What was processed** shows how many lines GLiNER read, and whether the time limit was reached.
- **Fix:** raise the time limit, or `--model-minutes 0` on the command line. Split a large log.
- **Verify:** both models show 100%.

## The status is never "Ready for your review"

- **Symptom:** every log needs a review, also without warnings.
- **Check:** the explanation names unknown lines or fields, or the report gives the reason `unknown-source`.
- **Fix:** nothing is wrong. Running text and unknown fields always need a person, and so does a log in which you left IPv4 addresses visible. Read the text and approve it.

## A value was missed

- **Symptom:** a name, an account or a host is still readable.
- **Check:** is it in a field or in running text? See [Detection](../detection/pipeline.md).
- **Fix:** select it in the input and choose **+ Mask selection**, or use `--terms`. Customer names belong in **Customer names & aliases**.
- **Verify:** analyze again and search the result for the value.

## Too much was masked

- **Symptom:** a rule, a job or a product has a label.
- **Fix:** switch the value off in the review, or add it to **Values to keep visible** or `--keep`.
- **Verify:** the term is readable and listed as left visible on purpose.

## An IPv6 address is masked in part

- **Symptom:** `fe80::1` became `[HOST_001]::1`.
- **Check:** one of the IP switches is off, or the recipient is "Vendor support" or "Internal handover".
- **Fix:** switch all IP categories on, or choose "Mask everything". Adding the address to **Values to keep visible** does not help.
- **Verify:** the address has one label, such as `[IPV6_001]`.

## "Masking would break the JSON"

- **Symptom:** an error about JSON, CSV or XML with a line number, and no output. The command line gives code 1.
- **Check:** is the input itself valid on that line? Does a custom term contain quotes, commas or brackets?
- **Fix:** repair the line, or shorten the custom term to the value alone.
- **Verify:** the run gives output, and your parser can read it.

## A mapping does not open

- **Symptom:** "Could not open this mapping" in the app, or "Wrong passphrase or damaged mapping" or "This mapping belongs to another file, or the masked file was changed" on the command line.
- **Check:** is the masked file exactly as it was saved? An editor can change line endings. Is the mapping larger than 48 MiB?
- **Fix:** use the unchanged masked file with its own mapping. Use the command line for a large mapping. A lost passphrase cannot be recovered.
- **Verify:** the restored text equals the original, except for `[REDACTED]`.

## A file is refused

- **Symptom:** "A file is not valid UTF-8 or UTF-16 text", or the app asks for UTF-8 or UTF-16.
- **Fix:** save the file as UTF-8 and try again. Log Masker does not guess an encoding, because a wrong guess hides values.

## The output folder already holds results

- **Symptom:** the command line stops with code 1 and names an existing file.
- **Fix:** choose an empty folder, or use `--force` to remove the old output first.

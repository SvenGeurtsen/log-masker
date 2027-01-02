# Log Masker v14.2.4

Masks sensitive values in logs on your own computer. **Read every output before you share it.** The output is pseudonymized and not guaranteed to be anonymous.

On logs from sources that Log Masker had never seen, our last measurement left at least one sensitive value readable in 12% of the logs. In 4% there was no warning at all. On the same logs v14.2.2 had 21% and 7%. Results differ per source: on a harder set, measured one round earlier, it was 28% and 10%. All logs were made up. See [the measurements](eval/RESULTS.md).

## Start

| Edition | How to start | What you get |
| --- | --- | --- |
| **Browser only** | Open `Log-Masker.html` | Rules and built-in models. No installation |
| **Full, Windows** | Double-click `Start-Log-Masker.bat` | Adds the local model GLiNER |
| **Full, Mac with Apple Silicon** | `bash Start-Log-Masker.command` | Adds the local model GLiNER. The start script and the model were never tried on a Mac |
| **Command line** | See [CLI.md](CLI.md) | Large files and automation. Needs Node.js 24 |

The full version needs Python 3.11 or 3.12 and 3 GB of disk space. See [INSTALL.md](INSTALL.md). After the installation no internet is needed. Keep the terminal window open while you work, and stop with Ctrl+C.

The app is in English or Dutch. It follows your browser, and the **NL** or **EN** button switches. This manual uses the English names.

## Mask a log

1. **Input:** paste a log, drag files into the window or browse for them (UTF-8 or UTF-16). Choose the **Recipient** and select **Analyze**.
2. **Review:** look at what was found. Switch off values that may stay visible, then select **Anonymize log**.
3. **Result:** look at the warnings and read the text. Confirm per file that you reviewed it. Only then can you copy or download.

Did it miss a value? Select it in the input and choose **+ Mask selection**, or choose **Mask value** at a warning.

The file window only lists `.txt`, `.log`, `.json`, `.jsonl` and `.csv`. Drag other text files, such as `.xml`, into the window.

Your choices apply to the analysis that you looked at. Nothing is detected again. Changing the input or the settings ends the review and needs a new analysis.

| Status | Meaning |
| --- | --- |
| Ready for your review | Everything that was requested was read, no warnings are open and Log Masker knows every field. This does not prove that the text is safe |
| Review required | There are warnings, nothing was masked, or the text has lines or fields that Log Masker does not know. Running text always falls in this group |
| Partial coverage | A model did not read every line |
| Model unavailable | GLiNER does not run while you use the full version |
| Rules only | The built-in models do not work either. Names in sentences are then mostly missed |
| Export blocked | A credential may still be readable. Mask it first. You cannot approve this file |
| Approved by you | You reviewed this file |

**What was processed** shows how many lines each model read.

## Settings

**Recipient** decides which categories stay visible:

| Choice | Stays visible |
| --- | --- |
| Mask everything (default) | Nothing |
| Vendor support | Public and special-purpose IP addresses, serial numbers, GUIDs and event IDs |
| Internal handover | All IP and MAC addresses, hosts, firewalls, domains, serial numbers, SIDs, GUIDs, event IDs and case numbers |

| Setting | What it does | Default |
| --- | --- | --- |
| Private, public and special-purpose IPs | Three separate switches, see below | On |
| More masking settings | Switches the other categories, such as amounts, phone numbers or domains | On |
| Preserve subnet groups in labels | Labels become `[NET001_IP001]`, so you can see which addresses share a subnet | Off, /24 for IPv4 and /64 for IPv6 |
| Time limit for GLiNER | **Continue without the rest** stops earlier. The status then becomes "Partial coverage" | 10 minutes |
| Values to keep visible | Keeps an indicator readable, such as the address of an attacker. One per line. A domain includes its subdomains, and `203.0.113.0/24` all its addresses | Empty |
| Customer names & aliases | Masks the names you enter. One customer per line, aliases separated by `\|` share a label. At least 2 characters each | Empty |
| Custom terms | Masks exactly these texts, case-sensitive, one per line | Empty |

| Switch | IPv4 | IPv6 |
| --- | --- | --- |
| Private IPs | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | Unique local, `fc00::/7` |
| Public IPs | Every other address | The rest of `2000::/3` |
| Special-purpose IPs | The IANA special-purpose ranges, multicast and reserved space. This includes loopback, link-local, `100.64.0.0/10` and the documentation ranges | The same for IPv6, such as `fe80::1`, `::1`, `ff02::1` and `2001:db8::/32` |

An IPv4 address in IPv6 notation counts as IPv4. `0.0.0.0` and `255.255.255.255` always stay readable, because they point at no one.

**Always masked:** detected passwords, tokens and keys become `[REDACTED]`, whatever you choose. Custom terms and customer names are locked in the review. IP, MAC and email addresses cannot be switched off one by one there. Use the settings above.

## Using the result

- **Labels:** the same value gets the same label in the whole project, also in other files. Other spellings of an address, such as `0x0A010203`, are included. Labels start again in every project.
- **Copy with legend:** puts an explanation and a list of labels in front of the text, without original values. Useful for a colleague or an AI assistant.
- **Show originals:** shows in the app which value belongs to which label. They are hidden again when you leave the tab.
- **Download:** the file is called `masked-1.txt`. With more files you can download all approved files at once.

Under **Advanced tools**:

| Tool | What it does |
| --- | --- |
| AI response | Paste an answer that contains labels and read it with the original values. Labels that are not in this project stay as they are and are counted as unknown. Only works while the project is open |
| Mapping | Save an encrypted mapping (`.lmmap`) to restore a masked file exactly later. The masked text may not have changed. Credentials do not come back |
| Project | Save the labels (`.lmcase`) to use them again for new files. Load them into an empty project and use the same settings |

A passphrase has at least 12 characters. Without it a mapping cannot be opened.

## Limits

| Part | Limit |
| --- | --- |
| Project in the app | 64 files, 64 MiB together |
| Values found per project | 1,500,000 |
| Editing in the input box | Up to 2 MiB of text. Of a longer file you see the start, but all of it is processed |
| Preview of the output | 96,000 characters. The download is complete |
| Custom terms | 100 terms, 16,384 characters together |
| Customer names | 200 aliases, 8,192 characters together |
| AI response | 262,144 characters |
| Loading a mapping in the app | 48 MiB. Use the command line for larger mappings |
| Project labels | 32 MiB |

Use the [command line](CLI.md) for larger files.

## Known limitations

**Missed values**

- Unknown log formats are the largest risk, mostly accounts and hosts that are an ordinary word, such as `maple` or `fox`, in a place without a field or a hint.
- **"Ready" is no guarantee.** It means that the final check found nothing. On an earlier set 2 of the 30 logs with that status still showed a value. That cause is repaired, others can remain.
- **Company names.** A company that is an ordinary word, such as `Rust` or `Kern`, often stays readable. With the customers entered under **Customer names & aliases**, all of them were masked in the last test, also inside longer names.
- **Company names inside longer names.** When a company or a domain is known in the project, it is also masked in names such as `UIA07_EAST4_COMPANY`, `COMPANY-VPN-Policy` and `vpnCompanyProd`. It stays readable when nothing else in the project gives the name away. Glued to other letters, as in `companyprod`, you get a warning for an unusual name and nothing for an ordinary word. A name that is a word of computing as well, such as `delta`, only gives a warning when it is written with a capital.
- **Numbers.** Ticket numbers are recognized in the form of ServiceNow, such as `INC0012345`. Other numbers of tickets and orders stay readable. A serial number in a field that is only called `serial` gives a warning and is not masked.
- The final check misses much of what the detection misses. On unseen logs it pointed at 28% to 61% of the missed values, the least in logs with many company names. No warning does not mean that everything was found.
- Encoded content, such as `powershell -enc`, is reported but not read.
- Above 16 MiB or 64 files the command line works in parts. A value can then stay that the app would mask.

**Too much masked or reported**

- A rule, a job or a product with an unusual name can be masked as a host.
- A name that looks like a known company can be masked in a technical term. With the domain `atlas\jdoe` in the project, `atlas-sync` becomes `[DOMAIN_001]-sync`.
- Names of programs, metrics and tables sometimes get a needless warning, mostly in Dutch text.
- Most texts get the status "Review required", because almost every log has a field or a sentence that Log Masker does not fully know.

**Other**

- GLiNER is slow on an ordinary laptop. With much varied text the coverage is partial after the time limit. The app shows that.
- A name in running text is not linked to an account. `Mila Vermond` and `mvermond` each get their own label.
- Two spellings of one host as field names in the same JSON object get the same label. The text stays valid, but a program then reads only one of the two.
- The origin of the training data of the built-in models is not documented.
- The packages are not signed. No license has been chosen.

More information: [privacy](PRIVACY.md), [security](SECURITY.md) and [command line](CLI.md).

## Develop

The app is built from `src/`. Do not edit `Log-Masker.html` by hand. Node.js 24 and Python 3.11 or 3.12 are enough, there are no npm packages.

```sh
node --test test/*.test.mjs             # browser tests use Chrome or Edge
python -m unittest discover -s test
node build.mjs
python package.py                       # writes release/
node test/full-stack.mjs                # after installing the model
```

To update packages, edit `requirements.in` and run:

```sh
uv pip compile requirements.in --universal --python-version 3.11 --generate-hashes --torch-backend cpu -o requirements.lock
```

Never put real logs, mappings or model files in Git.

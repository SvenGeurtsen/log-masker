# Changelog

## Unreleased

Versions 14.1 to 14.2.4 were built and measured, but never released. v14.0.0 is the latest tag.

### Documentation

- All documentation is in English and organized by task. The manual of the app was in Dutch before.
- Added an index, pages about the architecture, detection, the local model, testing, troubleshooting and decisions, and a recorded offline test.
- Corrected: a mapping also holds the masked text, files are checked with SHA-256 only during the installation, and Firefox and Safari were never tested.
- Described for the first time: the recipients, `--profile`, `--keep`, `--customers`, `--terms`, the fields of the report, the limits and the file formats.

### 14.2.4

- **Company names inside longer names:** a company or a domain that is known in the project is also masked in names such as `UIA07_EAST4_COMPANY`, `COMPANY-VPN-Policy` and `vpnCompanyProd`. It stayed readable there, without a warning. The final check looks for it as well.
- **Palo Alto Networks:** USERID, SYSTEM, CONFIG, GLOBALPROTECT, AUTHENTICATION, HIP-MATCH, IPTAG, CORRELATION, DECRYPTION and tunnel logs without a header are read by position, as TRAFFIC and THREAT already were. In an export with a header, the columns "Data Source Name", "Machine Name" and "User" are recognized.
- **Numbers:** serial numbers in fields such as `serial_number`, ticket numbers such as `INC0012345` and the number of a person in an XML attribute are masked. They could stay readable with the status "ready". A field that is only called `serial` gives a warning.
- **Addresses that stay visible on purpose** stay whole and give no warning. `fe80::1` could become `[HOST_001]::1`, and every visible IPv4 address counted as an open warning.
- **Addresses behind three dots**, as in `203.0.113.1[a]...203.0.113.2[b]` in IPsec logs, are masked. They stayed readable without a warning.
- **Command line, changed behaviour:** `--report` and `--names` no longer replace an existing file without `--force`, and never a file that the command reads or writes. The list of names is refused in the output folder.
- **File window of the app:** also shows `.xml`, `.tsv`, `.ndjson`, `.cef`, `.leef` and `.out`.

### 14.2.3

- **Accounts:** a number in an object about a person, such as `{"assignee":{"alias":"704188"}}`, and a number in a sentence, such as "assigned to 704188". Accounts of three or four letters are recognized more often.
- **Hosts:** rooms, counters, machines and devices with a name of their own, codes such as `B7QK52`, and hosts that are the name of a field, as in `{"ws-lark-01":"ok","ws-lark-02":"timeout"}`.
- **Names of columns** stay readable with every order and separator, also when the table is packed in JSON or in a cell.
- **Final check:** also looks for what a line lacks. A line with a time and an address but without an account or a host gets a warning at the value that looks most like one.
- **Fewer needless warnings:** about half of v14.2.2 on unseen logs.
- **Very long lines:** one line of more than 16 million characters could stop with an error. That is repaired.
- **Masking twice:** labels that are already in the text, such as `[USER_001]`, stay as they are.

### 14.2.2

- **Accounts of digits only:** recognized in fields such as `executor`, `handled_by` and `employee_no`, in lists and behind words such as "employee". A long number in an unknown field gets a warning, with [known exceptions](app/README.md#known-limitations).
- **CSV, JSON and XML stay whole:** a mask stops at the edge of a cell, also when a cell has more lines or holds JSON. The output is checked on every level. If something would break, there is an error with the place and no output.
- **Technical terms:** pairs such as `patch_group_736` and `packetloss246` are recognized by their words and no longer get a warning. File names such as `import.log` stay readable.
- **Final check:** also looks for animals, plants and stones as host names, accounts that are a family name, speakers in a chat and names in paths.
- **Report of the command line:** also gives the column and the length of a warning.
- **Local server:** a refused request always gets an answer. On Windows the connection was sometimes dropped with error 10053.

### 14.2.1

- **Status of tables:** the order of the columns no longer decides whether a file is "ready". Every cell is judged by itself.
- **JSON in JSON:** masking no longer damages the inner levels. Tested up to four levels. Account numbers without quotes get a valid label.
- **Final check:** points more often at the place of a value that stayed. This also gives more needless warnings.
- **More names:** `Bos, Mila`, accounts with an accent or a number, MAC addresses without separators and names of organizations as a whole.

### 14.2

- **Fields:** a field is read by the build-up of its name. `lastLoggedOnUser` and `created_by` hold an account, `user_agent` does not. This works in JSON, XML, tables, RADIUS lists and plain text.
- **Ordinary words as names:** `finance-03` or `red-oak-12` is masked when the place asks for a host.
- **Technical names stay readable:** rules, jobs, releases, protocols, error codes and model numbers such as `exit-code-5` and `EAP-TTLS`.
- **Learning from other lines:** a column or a person that is known in one line also counts in the other lines of the project.
- **Packed messages:** GLiNER and the built-in models now read the text in JSON and CSV like the original. The result is almost the same as for plain text.
- **Unknown sources:** a text with unknown lines or fields is no longer "ready". The command line then gives code 2, also with `--unattended`. See [the changes](app/CLI.md#changed-since-v141).
- **One label per device:** also when one field calls it a firewall and the other a host.

### 14.1

- **Fixed review:** changing your selection does not start a new scan. What you saw is what you get.
- **Honest status:** no green after an incomplete scan. You approve per file.
- **Long lines:** read in pieces instead of skipped. Tested up to 20 MiB on one line.
- **Packed messages:** a log line that is a text in JSON, CSV or XML is unpacked and read like the original.
- **Final check:** looks at the finished text with its own features, in four levels, with the file and the line.
- **Log sources:** better recognition for Veeam, Check Point, Zeek, CloudTrail, Teams, Exchange, ServiceNow, ESXi, MySQL and Squid, among others.
- **Context:** names of alerts, actions, regions and standard folders stay readable.
- **Command line:** new exit codes, neutral file names and no stale output. Mind [the changes](app/CLI.md#changed-since-v140).

## Released

Tags exist for v0.1.0 to v1.0.0 and for v12.0.0, v13.0.0 and v14.0.0. Git has their dates.

| Version | Change |
| --- | --- |
| v0.1.0 | Build a browser-based IPv4 and email masker with repeatable labels |
| v0.1.1 | Validate IPv4 octets and avoid partial dotted identifiers |
| v0.2.0 | Restore masked events from an in-memory mapping and avoid label collisions |
| v0.3.0 | Cover quoted secrets, authorization headers and token fields |
| v0.4.0 | Detect device and account fields, IPv6, MACs and literal review terms |
| v0.5.0 | Add a two-pane review workspace, custom selection and masked text export |
| v0.5.1 | Combine local UTF-8 log files without including their filenames |
| v0.5.2 | Export a separate private mapping and validate it on import |
| v0.6.0 | Package the workspace as a single offline HTML file |
| v0.7.0 | Suggest custom terms with an optional local spaCy command |
| v0.7.1 | Merge overlapping matches and bound large inputs without partial exports |
| v0.7.2 | Run tests and package the offline page in GitHub Actions |
| v1.0.0 | Document the review workflow, recovery steps and operational limits |
| v11 | Add the standalone app with embedded, spaCy and GLiNER models |
| v12 | Restore the source modules, redact unnamed credentials, verify output separately and encrypt mappings |
| v13 | Parse common SOC sources, link notations of one entity, add recipient profiles, Dutch interface and evaluation |
| v14 | Scan repeated lines once, batch the local model, add a command line version, release packages and an SBOM |

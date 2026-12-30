# Release history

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
| v14.1 | Keep reviewed results fixed, report real coverage, check the finished text independently, read long lines and make command line results explicit |
| v14.2 | Read fields by the role of their name, recognize ordinary words as names in the right place, read packed messages like plain text and never call an unknown source ready |
| v14.2.1 | Judge every table cell by itself so the order of columns cannot change the status, keep JSON inside JSON valid and point at more values that stay readable |
| v14.2.2 | Recognize accounts that are only a number, keep tables, JSON and XML valid in every packing, tell technical terms from names by their words and answer refused requests completely |
| v14.2.3 | Judge a number by the object or sentence around it, keep the names of columns in every packing, look for the account or machine that a record misses and halve the false warnings |

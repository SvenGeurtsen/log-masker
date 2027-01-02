# Detection

How a value is found, which find wins, and which formats are parsed. The code is in `app/src/engine/`.

## Two ways of reading

**Structured parsing** knows what a value is from its place. **Generic matching** only looks at the form of a value and the words around it. Structured parsing is much more reliable. Most misses are in text that only generic matching can read.

| Kind | What it covers | Module |
| --- | --- | --- |
| Notations | JSON, also nested in text, CSV and other tables with a header, XML, `key=value` and `key: value` | `fields.js`, `formats.js`, `sources.js` |
| Vendor layouts | PAN-OS CSV and syslog, [see below](#pan-os), Cortex XDR CSV, Windows event text and XML, CEF and LEEF, Cisco ASA, RFC 3164 and 5424 syslog, sshd, LDAP names, Zeek, Squid, CUPS, IIS, ESXi, MariaDB and MySQL audit | `soc.js`, `xdr.js`, `sources.js`, `layouts.js` |
| Other fixed layouts | Mail headers, ticket fields, chat exports, shell prompts, crontab | `layouts.js` |
| Formats with a check | IP, MAC and email addresses, SIDs, GUIDs, BSN, IBAN and payment cards | `ip.js`, `identity.js`, `pii.js` |
| Credentials | Fields such as `password`, known token formats, private keys, command-line options | `secrets.js`, `masker.js` |
| Generic | Names by their form, sentences and records without field names | `layouts.js`, `slots.js`, `names.js` |
| Models | Two built-in models, and GLiNER in the full version | `context-ner.js`, `cnn.js`, `server.py` |

A layout in this table has rules and tests with made-up lines. That is no promise for every version or setting of such a product.

## Reading a field name

`roles.js` reads the build-up of a name. The last meaningful word decides: `lastLoggedOnUser` holds an account, `user_agent` does not. A general name such as `alias` or `id` inside an object belongs to the object around it, so `{"assignee":{"alias":"704188"}}` holds an account and `{"case":{"id":"704188"}}` does not.

The names of fields and columns stay readable. There is one exception: when several field names in a JSON object have the form of a host and each has an outcome behind it, such as `{"ws-lark-01":"ok","ws-lark-02":"timeout"}`, those names are the hosts.

## Which find wins

1. **Credentials.** They beat everything and are redacted in every place of the project, also where a field name is missing.
2. **Custom terms and customer names** of the user.
3. **Addresses and parsed fields.** A model cannot change them.
4. **Generic rules.** They never overrule a known fact about the event, such as an action or a result.
5. **Models.** A prediction is dropped when it touches a time, a field name, log syntax or an existing find, or when it only consists of ordinary or technical words.

Overlapping finds are joined, so a value is never masked in part because two rules disagree about its border. A mask never crosses the edge of a cell, a tag or an escape.

An address that stays readable, because its category is off or because it is on the keep-visible list, stays whole. No other rule masks a part of it, except a credential, a custom term or a customer name. The switches for private, public and special addresses work separately, for IPv4 and IPv6.

## PAN-OS

A line without a header only means something by the position of its cells. These log types are read by position: TRAFFIC, THREAT, USERID, SYSTEM, CONFIG, GLOBALPROTECT, AUTHENTICATION, HIP-MATCH, IPTAG, CORRELATION, DECRYPTION and the tunnel logs START and END. The positions come from the syslog field descriptions of PAN-OS 11.1, and of 11.0 for DECRYPTION and the tunnel logs. Accounts, hosts, the User-ID agent (Data Source Name), serial numbers and the name of the firewall are masked. The name of the firewall is only accepted behind the four numbers of the device group. Otherwise the line gets a note and the other rules still apply. Exports with a header are read by the names of the columns.

Free text, such as the description in a SYSTEM line, is only read by the generic rules.

## Across lines and files

- **One identity, one label.** `host=ws1`, `ws1.corp.example` and the machine account `WS1$` share a label, and so do `user=jdoe` and `upn=jdoe@corp.example`, when the project shows that they belong together. Ambiguous names are never joined.
- **Known names in longer names.** The short name of a company or a domain is also found between separators, capitals and digits: with `user=tarnholt\jdoe` in the project, `TARNHOLT-VPN-Policy` becomes `[DOMAIN_001]-VPN-Policy`. The short name comes from a domain, an email address, a full host name, a customer alias, or an organization in a field or from a model that is sure of it. General parts such as `corp`, `mail` and `prod`, public mail providers and words of computing do not count. See `KnownNames` in `entities.js`.
- **Learning within a project.** A column or a person that is clear in one line also counts in other lines. Nothing is kept after the project.
- **Repeated lines** that only differ in numbers and addresses are read once by the models.
- **Large files** on the command line are read twice, so a value found in the last part is also masked in the first.

## The final check

`verifier.js` reads the finished text again with its own rules. It points at values that look like an account, a host, a name or a credential. It uses the same word lists as the detection, so an ordinary word that both do not see as a name stays silent. On unseen logs it pointed at 28% to 61% of what was missed.

It also looks for values that were masked elsewhere in the project, on their own or inside a longer name.

`known-source.js` asks another question: is every line explained? Only labels, numbers, times and known fields may be left. Running text never counts as explained. This is why most logs get the status "Review required".

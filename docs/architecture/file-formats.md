# File formats and protocol

For people who build on the output of Log Masker. Offsets and columns count UTF-16 code units, as JavaScript does. The report of the command line is described in [app/CLI.md](../../app/CLI.md#coverage-and-report).

## Labels

A label looks like `[USER_001]`: a type, an underscore and a number of at least three digits. Labels start at 001 in every project. A label that already stands in the input is not used again.

| Label | Value |
| --- | --- |
| `USER`, `PERSON`, `EMAIL` | Account, full name, email address |
| `HOST`, `FIREWALL`, `SERIAL` | Machine, firewall, serial number of a firewall |
| `IP`, `IPV6`, `MAC`, `DOMAIN` | Addresses and domains |
| `ORG`, `CLIENT`, `CUSTOMER` | Organization, customer from the list of the user, customer number |
| `SID`, `GUID`, `EVENT`, `INSTANCE`, `ACCOUNT` | Windows SID, GUID, event ID, correlation ID, cloud account |
| `LOCATION`, `ADDRESS`, `PHONE`, `DATE` | Place, address or postcode, phone number, date of birth |
| `BSN`, `IBAN`, `CARD`, `MONEY` | Citizen service number, bank account, payment card, amount |
| `INCIDENT`, `LICENSE`, `IDENTIFIER`, `CUSTOM` | Case number, license, unclassified ID, custom term |

With subnet groups switched on, addresses look like `[NET001_IP001]`.

`[REDACTED]` stands for a credential. It has no number and cannot be restored.

A JSON number without quotes gets a label with quotes, so the JSON stays valid. The mapping remembers this and restores the number without them.

## Encrypted files

`.lmmap` (mapping) and `.lmcase` (project labels) have the same layout:

| Bytes | Content |
| --- | --- |
| 0 to 15 | Salt |
| 16 to 27 | IV |
| 28 to end | AES-256-GCM ciphertext with its tag |

The key comes from the passphrase with PBKDF2, SHA-256 and 600,000 rounds. The purpose, `lmmap-1` or `lmcase-1`, is authenticated as additional data, so one kind of file cannot be opened as the other.

### Mapping

UTF-8 JSON after decryption:

```json
{
  "format": "log-masker/2",
  "text": "user=[USER_001] host=[HOST_001]",
  "quoted": [],
  "pairs": [["[USER_001]", ["jdoe"]], ["[HOST_001]", ["ws-lark-01"]]]
}
```

- `text` is the full masked text. Restoring only works with exactly that text.
- `pairs` holds every label with its original spelling per occurrence, in order.
- `quoted` holds the positions of the labels that got quotes.

The older `log-masker/1` format, with one value per label, still opens. The app also opens plain JSON mappings.

### Project labels

JSON with three lists of pairs: `labels` (identity to label), `networks` and `counters`. It holds original values, but no logs, custom terms or settings.

## Local server

For the page and the command line only. There is no stable public interface. The port is random, and the server prints it at the start as `Open http://127.0.0.1:<port>`.

| Request | Answer |
| --- | --- |
| `GET /` | The app |
| `GET /health` | The loaded models: `["GLiNER"]` or `[]` |
| `POST /scan` | Findings per line |

`POST /scan` needs the right `Host`, `Origin: http://127.0.0.1:<port>`, `X-Log-Masker: 2` and `Content-Type: application/json`. Anything else gets status 403.

The body is a JSON list of up to 64 texts without line breaks, together at most 1 MiB in UTF-8. Anything else gets status 400. The answer:

```json
{
  "engines": ["GLiNER"],
  "hits": [[{"type": "PERSON", "engine": "GLiNER", "score": 0.97, "detector": "ner", "start": 0, "end": 12}]],
  "failed": {}
}
```

`hits` has one list per text. `type` is `PERSON`, `ORG` or `LOCATION`. `failed` names a model that stopped during this request, with the kind of error and never its message, because that can quote log text.

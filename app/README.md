# Log Masker v14

Maskeert gevoelige waarden in logs op je eigen computer. Controleer het resultaat altijd voordat je het deelt: de scans kunnen waarden missen. De output is gepseudonimiseerd, niet anoniem.

## Starten

- **Alleen de browser:** open `Log-Masker.html`.
- **Met extra modellen:** installeer 64-bit Python 3.11 of 3.12 en start `Start-Log-Masker.bat` (Windows) of `bash Start-Log-Masker.command` (Mac met Apple Silicon). Kies bij de eerste start Y. Reserveer 3 GB schijfruimte. Daarna werkt het offline.

## Grote bestanden en automatisering

Met Node.js 24 verwerkt de opdrachtregelversie bestanden van elke omvang in delen, met dezelfde herkenning en labels als de app.

```sh
node cli.mjs mask firewall.log --out gemaskeerd --report rapport.json
node cli.mjs --help
```

De uitgangscode is 0 zonder waarschuwingen, 2 als controle nodig is en 3 als er mogelijk nog een geheim in staat. Bij 3 wordt geen uitvoer geschreven. Ook bij 0 moet je de uitvoer controleren.

## Nieuw in v14

- **Sneller:** regels die alleen in tijden, adressen of tellers verschillen, gaan één keer door de modellen.
- **Grotere logs:** 64 MiB en 1,5 miljoen treffers in de app. De opdrachtregelversie heeft geen vaste grens.
- **Lokaal model:** GLiNER werkt in kleine batches. Je ziet de voortgang en kunt doorgaan zonder de rest.
- **Kleinere installatie:** spaCy is verwijderd, omdat het naast GLiNER niets extra's vond en meer fouten gaf.
- **Releases:** pakketten voor Windows en macOS met checksums en een SBOM.

## Nieuw in v13

- **Logbronnen:** vaste velden uit Windows-events, Defender, Entra ID, Sysmon, FortiGate, CEF, syslog, Cisco ASA, LDAP, GlobalProtect en Nederlandse CSV-bestanden worden zonder model herkend.
- **Eén label per entiteit:** `ws1`, `ws1.klant.example` en `WS1$` krijgen hetzelfde label, net als een account en het bijbehorende e-mailadres. Bij twijfel blijven ze gescheiden.
- **Ontvanger:** kies "Alles maskeren", "Leverancier" of "Interne overdracht".
- **Waarden die zichtbaar blijven:** houd domeinen, IP-adressen en netwerken van een aanvaller leesbaar.
- **Kopiëren met legenda:** voegt uitleg van de labels toe, zonder originele waarden.
- **Nederlands en Engels:** wissel rechtsboven van taal.
- **Evaluatie:** `eval/` meet recall, precision en F1 met betrouwbaarheidsintervallen. Zie [de resultaten](eval/RESULTS.md).

## Nieuw in v12

- **Geheimen:** private keys, tokens van onder meer AWS, GitHub, GitLab en Slack, JWT's en wachtwoorden op de opdrachtregel worden geredigeerd.
- **Nederlandse gegevens:** BSN en IBAN met controlegetal, telefoonnummers, adressen en geboortedata.
- **JSON:** `null`, getallen, booleans en geneste objecten breken de verwerking niet meer.
- **Hergebruikte wachtwoorden** worden overal geredigeerd en komen nooit in een mapping.
- **Tweede controle:** een losse scanner met eigen patronen bekijkt de output. Exporteren vraagt altijd een bevestiging.
- **Mapping:** versleuteld opgeslagen als `.lmmap` (AES-256-GCM). Oude JSON-mappings openen nog.
- **Python-server:** logtekst blijft na een scan niet meer achter in de woordenlijst van spaCy.
- **Installatie:** alle Python-pakketten worden op hash gecontroleerd.

## Beperkingen

- De app wacht maximaal 3 minuten op GLiNER. Bij veel verschillende regels is de dekking dan gedeeltelijk. De app meldt dat.
- De installatiebestanden zijn niet ondertekend. Windows en macOS kunnen daarom een waarschuwing tonen.
- Een naam in lopende tekst wordt niet gekoppeld aan een account. `Sanne Bakker` en `sbakker` krijgen dus elk een eigen label.
- De nauwkeurigheid is alleen op synthetische logs gemeten, door de ontwikkelaar zelf. Een onafhankelijke meting op echte logs ontbreekt.
- De herkomst van de trainingsdata van de ingebouwde modellen is niet gedocumenteerd.

## Ontwikkelen

De app wordt gebouwd uit `src/`. Wijzig `Log-Masker.html` niet met de hand.

```sh
node --test test/engine.test.mjs test/sources.test.mjs test/cli.test.mjs
python -m unittest discover -s test
node build.mjs
python package.py          # maakt release/
node test/full-stack.mjs   # na installatie van de modellen
```

Pakketten bijwerken: pas `requirements.in` aan en draai

```sh
uv pip compile requirements.in --universal --python-version 3.11 --generate-hashes --torch-backend cpu -o requirements.lock
```

Zet nooit echte logs, mappings of modelbestanden in Git.

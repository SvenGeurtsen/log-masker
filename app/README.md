# Log Masker v12

Maskeert gevoelige waarden in logs op je eigen computer. Controleer het resultaat altijd voordat je het deelt: de scans kunnen waarden missen. De output is gepseudonimiseerd, niet anoniem.

## Starten

- **Alleen de browser:** open `Log-Masker.html`.
- **Met extra modellen:** installeer 64-bit Python 3.11 of 3.12 en start `Start-Log-Masker.bat` (Windows) of `bash Start-Log-Masker.command` (Mac met Apple Silicon). Kies bij de eerste start Y. Reserveer 6 GB schijfruimte. Daarna werkt het offline.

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

- 64 bestanden, 8 MiB en 150.000 matches per project. De Python-modellen bekijken maximaal 512 unieke tekstvensters.
- Dezelfde persoon of host kan nog meerdere labels krijgen als de notatie verschilt.
- Er is geen onafhankelijke meting van de nauwkeurigheid. De tests bewaken bekend gedrag.
- De herkomst van de trainingsdata van de ingebouwde modellen is niet gedocumenteerd.

## Ontwikkelen

De app wordt gebouwd uit `src/`. Wijzig `Log-Masker.html` niet met de hand.

```sh
node --test test/engine.test.mjs
python -m unittest discover -s test
node build.mjs
node test/full-stack.mjs   # na installatie van de modellen
```

Pakketten bijwerken: pas `requirements.in` aan en draai

```sh
uv pip compile requirements.in --universal --python-version 3.11 --generate-hashes --torch-backend cpu -o requirements.lock
```

Zet nooit echte logs, mappings of modelbestanden in Git.

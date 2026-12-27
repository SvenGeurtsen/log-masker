# Log Masker v11

Met Log Masker kun je gevoelige waarden in logs opsporen, controleren en vervangen. Controleer het resultaat altijd voordat je het deelt. De modellen zijn Engelstalig en kunnen Nederlandse namen missen.

## Snel starten

Open `Log-Masker-v11.html` voor de browserversie. Voor extra herkenning installeer je eerst Python 3.11 of 3.12 (64-bit).

- **Windows x64** — dubbelklik op [Start-Log-Masker.bat](Start-Log-Masker.bat).
- **Mac met Apple Silicon** — start [Start-Log-Masker.command](Start-Log-Masker.command).

Kies bij de eerste start Y om de modellen te downloaden. Reserveer minstens 6 GB vrije schijfruimte. Daarna kun je offline werken. Laat het terminalvenster open en stop de server met Ctrl+C.

## Wat zit er in deze versie?

Deze commits splitsen de bestaande v11-uitgave op per onderdeel. Ze beschrijven de import en vormen geen tijdlijn van de oorspronkelijke ontwikkeling.

1. **Browserapp** — De ingebouwde modellen en regels markeren mogelijke gevoelige waarden. Je controleert de selectie voordat je de tekst maskeert.
2. **Lokale analyse** — De Python-server gebruikt spaCy en GLiNER voor personen, organisaties en locaties. De installatie controleert de downloads met SHA-256.
3. **Startbestanden** — Windows en macOS krijgen elk een eigen script dat de Python-omgeving instelt en de lokale server start.
4. **Regressietest** — Voer na installatie met Node.js 20 of hoger het commando `node check.mjs` uit. De test vergelijkt gevonden waarden in 59 synthetische logs met de verwachte resultaten. De test meet geen nauwkeurigheid op echte klantdata.
5. **Handleiding** — Zie [README.txt](README.txt) voor de verbindingsstatus, scanlimieten en installatieproblemen.

Houd echte logs, koppeltabellen en lokale modelbestanden buiten Git.

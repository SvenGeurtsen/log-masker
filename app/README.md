# Log Masker v14.1

Maskeert gevoelige waarden in logs op je eigen computer. **Lees elke uitvoer na voordat je hem deelt.** De uitvoer is gepseudonimiseerd en niet gegarandeerd anoniem.

Op logbronnen die Log Masker niet kent, bleef in onze laatste meting in ruim de helft van de documenten nog minstens één gevoelige waarde staan. Bij bekende bronnen is dat veel minder. Zie [de resultaten](eval/RESULTS.md).

## Starten

| Versie | Zo start je | Wat je krijgt |
| --- | --- | --- |
| **Alleen de browser** | Open `Log-Masker.html` | Regels en ingebouwde modellen. Geen installatie. |
| **Volledig, Windows** | Dubbelklik op `Start-Log-Masker.bat` | Ook het lokale model GLiNER. |
| **Volledig, Mac met Apple Silicon** | `bash Start-Log-Masker.command` | Ook het lokale model GLiNER. |
| **Opdrachtregel** | Zie [CLI.md](CLI.md) | Grote bestanden en automatisering. |

De volledige versie vraagt Python 3.11 of 3.12 en 3 GB schijfruimte. Zie [INSTALL.md](INSTALL.md). Na de installatie is geen internet meer nodig. Laat het venster open terwijl je werkt en stop met Ctrl+C.

## Werken met de app

1. **Invoer:** plak een log of open bestanden (UTF-8 of UTF-16). Kies voor wie de uitvoer is.
2. **Controle:** bekijk wat is gevonden. Zet waarden uit die zichtbaar mogen blijven.
3. **Resultaat:** bekijk de waarschuwingen en lees de tekst na. Vink per bestand aan dat je het hebt gecontroleerd. Pas dan kun je kopiëren of downloaden.

Je keuzes worden toegepast op de analyse die je hebt bekeken. Er wordt niet opnieuw gezocht. Verander je de invoer of de instellingen, dan vervalt de controle en is een nieuwe analyse nodig.

| Status | Betekenis |
| --- | --- |
| Klaar voor jouw controle | Alles wat gevraagd was is gelezen, er zijn geen open waarschuwingen. Geen bewijs dat de tekst veilig is. |
| Controle nodig | Er zijn waarschuwingen, of er is niets gemaskeerd. |
| Gedeeltelijk gelezen | Een model heeft niet alle regels gelezen. |
| Model niet beschikbaar | GLiNER draait niet terwijl je de volledige versie gebruikt. |
| Alleen regels | Ook de ingebouwde modellen werken niet. |
| Export geblokkeerd | Er is mogelijk nog een geheim leesbaar. |
| Door jou goedgekeurd | Jij hebt dit bestand gecontroleerd. |

Onder **Wat is verwerkt** staat hoeveel regels elk model heeft gelezen.

## Nieuw in v14.1

- **Vaste controle:** een wijziging in je selectie start geen nieuwe scan. Wat je zag, is wat je krijgt.
- **Eerlijke status:** geen groen meer bij een onvolledige scan. Goedkeuren doe je per bestand.
- **Lange regels:** worden in stukken gelezen in plaats van overgeslagen. Getest tot 20 MiB op één regel.
- **Verpakte berichten:** een logregel die als tekst in JSON, CSV of XML zit, zoals in exports van Sentinel, Splunk en Docker, wordt uitgepakt en gelezen als het origineel.
- **Eindcontrole:** kijkt met eigen kenmerken naar de eindtekst, in vier niveaus, met bestand en regelnummer.
- **Logbronnen:** betere herkenning voor onder meer Veeam, Check Point, Zeek, CloudTrail, Teams, Exchange, ServiceNow, ESXi, MySQL en Squid.
- **Context:** alarmnamen, acties, regio's en standaardmappen blijven leesbaar.
- **Opdrachtregel:** nieuwe exitcodes, neutrale bestandsnamen en geen verouderde uitvoer. Let op de [wijzigingen](CLI.md#gewijzigd-sinds-v140).

## Bekende beperkingen

- Onbekende logformaten zijn het grootste risico, vooral accounts en systeemnamen zonder herkenbaar veld, en namen in chatberichten van onbekende apps.
- Een korte systeemnaam in de kop van een regel, zoals `2026-12-04 00:00:00 srv51 dienst[12]:`, kan blijven staan. Je krijgt dan wel een waarschuwing.
- Projecten boven 16 MiB of 64 bestanden gaan op de opdrachtregel in delen. Daarbij kan een waarde blijven staan die de app wel maskeert.
- De eindcontrole mist een groot deel van wat de detectie ook mist. Geen waarschuwing betekent niet dat alles is gevonden.
- De modellen lezen een verpakt bericht als één lange regel. De regels lezen het wel als origineel. Namen in zulke berichten worden daardoor iets vaker gemist.
- GLiNER is traag op een gewone laptop. Bij veel verschillende tekst is de dekking na de tijdslimiet gedeeltelijk. De app toont dat.
- Een naam in lopende tekst wordt niet gekoppeld aan een account. `Sanne Bakker` en `sbakker` krijgen elk een eigen label.
- Labels zoals `[USER_001]` beginnen in elk project opnieuw. Gebruik antwoorden alleen in het project waar ze bij horen.
- Gecodeerde inhoud, zoals `powershell -enc`, wordt gemeld maar niet gelezen.
- De herkomst van de trainingsdata van de ingebouwde modellen is niet gedocumenteerd.
- De pakketten zijn niet ondertekend. Er is nog geen licentie gekozen.

Meer informatie: [privacy](PRIVACY.md), [beveiliging](SECURITY.md) en [opdrachtregel](CLI.md).

## Ontwikkelen

De app wordt gebouwd uit `src/`. Wijzig `Log-Masker.html` niet met de hand. Node.js 24 en Python 3.11 of 3.12 zijn genoeg, er zijn geen npm-pakketten.

```sh
node --test test/*.test.mjs             # browsertests gebruiken Chrome of Edge
python -m unittest discover -s test
node build.mjs
python package.py                       # maakt release/
node test/full-stack.mjs                # na installatie van het model
```

De stappen zijn gescheiden: `analyze` zoekt en labelt één keer, `review.js` past keuzes toe, `check.js` controleert de eindtekst en `status.js` bepaalt de status voor app en opdrachtregel.

Pakketten bijwerken: pas `requirements.in` aan en draai

```sh
uv pip compile requirements.in --universal --python-version 3.11 --generate-hashes --torch-backend cpu -o requirements.lock
```

Zet nooit echte logs, mappings of modelbestanden in Git.

# Log Masker v14.2.3

Maskeert gevoelige waarden in logs op je eigen computer. **Lees elke uitvoer na voordat je hem deelt.** De uitvoer is gepseudonimiseerd en niet gegarandeerd anoniem.

Op logs uit bronnen die Log Masker nog niet had gezien, bleef in onze laatste meting in 12% van de logs minstens één gevoelige waarde staan. In 4% gebeurde dat zonder enige waarschuwing. Op dezelfde logs was dat bij v14.2.2 21% en 7%. Hoe goed het gaat, verschilt per bron: op een moeilijkere set, één ronde eerder gemeten, was het 28% en 10%. Alle logs zijn verzonnen. Zie [de resultaten](eval/RESULTS.md).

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
| Klaar voor jouw controle | Alles wat gevraagd was is gelezen, er zijn geen open waarschuwingen en Log Masker kent elk veld. Geen bewijs dat de tekst veilig is. |
| Controle nodig | Er zijn waarschuwingen, er is niets gemaskeerd, of de tekst bevat regels of velden die Log Masker niet kent. Lopende tekst valt daar altijd onder. |
| Gedeeltelijk gelezen | Een model heeft niet alle regels gelezen. |
| Model niet beschikbaar | GLiNER draait niet terwijl je de volledige versie gebruikt. |
| Alleen regels | Ook de ingebouwde modellen werken niet. |
| Export geblokkeerd | Er is mogelijk nog een geheim leesbaar. |
| Door jou goedgekeurd | Jij hebt dit bestand gecontroleerd. |

Onder **Wat is verwerkt** staat hoeveel regels elk model heeft gelezen.

## Nieuw in v14.2.3

- **Accounts:** ook een nummer in een object over een persoon, zoals `{"assignee":{"alias":"704188"}}`, en een nummer in een zin, zoals "toegewezen aan 704188". Korte accounts van drie of vier letters worden vaker herkend.
- **Systemen:** ruimtes, balies, machines en apparaten met een eigen naam, codes zoals `B7QK52`, en systemen die zelf de veldnaam zijn, zoals in `{"larkspur":"ok"}`.
- **Kolomnamen:** blijven altijd leesbaar, bij elke volgorde en elk scheidingsteken, ook als de tabel in JSON of in een cel zit.
- **Eindcontrole:** kijkt nu ook wat een regel mist. Staat er wel een tijd en een adres maar geen account of systeem, dan wijst ze de waarde aan die daar het meest op lijkt.
- **Minder onnodige meldingen:** ongeveer de helft van v14.2.2, op ongeziene logs.
- **Zeer lange regels:** één regel van meer dan 16 miljoen tekens kon soms met een foutmelding stoppen. Dat is hersteld.
- **Tweede keer maskeren:** labels die al in de tekst staan, zoals `[USER_001]`, blijven zoals ze zijn.

## Nieuw in v14.2.2

- **Accounts die alleen een nummer zijn:** worden herkend in velden als `executor`, `afgehandeld_door` en `medewerkernr`, in lijsten en achter woorden als "medewerker". Een lang nummer in een veld dat Log Masker niet kent, krijgt een melding en maakt de status nooit "klaar".
- **CSV, JSON en XML blijven heel:** een masker stopt bij de rand van een cel, ook als een cel meer regels heeft of JSON bevat. De uitvoer wordt op elke laag gecontroleerd. Zou er iets breken, dan krijg je een foutmelding met de plek en geen uitvoer.
- **Technische termen:** woordparen als `patch_group_736` en `packetloss246` worden herkend aan hun woorden en krijgen geen melding meer. Bestandsnamen zoals `import.log` blijven leesbaar.
- **Eindcontrole:** let ook op dieren, planten en stenen als systeemnaam, accounts die uit een achternaam bestaan, sprekers in een chat en namen in paden.
- **Rapport van de opdrachtregel:** geeft per melding ook de kolom en de lengte.
- **Lokale server:** een geweigerd verzoek krijgt altijd antwoord. Op Windows viel de verbinding soms weg met fout 10053.

## Nieuw in v14.2.1

- **Status van tabellen:** de volgorde van de kolommen bepaalt niet meer of een bestand "klaar" is. Elke cel wordt apart beoordeeld.
- **JSON in JSON:** het maskeren beschadigt de binnenste lagen niet meer. Getest tot vier lagen diep. Accountnummers zonder aanhalingstekens krijgen een geldig label.
- **Eindcontrole:** wijst vaker de plek aan van een waarde die is blijven staan. Dat geeft ook meer onnodige meldingen.
- **Meer namen:** `Bos, Mila`, accounts met een accent of een nummer, MAC-adressen zonder scheidingstekens en organisatienamen als geheel.

## Nieuw in v14.2

- **Velden:** een veld wordt gelezen aan de opbouw van de naam. `lastLoggedOnUser` en `aangemaakt_door` bevatten een account, `user_agent` niet. Dat werkt in JSON, XML, tabellen, RADIUS-lijsten en gewone tekst.
- **Gewone woorden als naam:** `finance-03` of `red-oak-12` wordt gemaskeerd als de plek om een systeem vraagt.
- **Technische namen blijven leesbaar:** regels, taken, releases, protocollen, foutcodes en modelnummers zoals `exit-code-5` en `EAP-TTLS`.
- **Leren van andere regels:** een kolom of persoon die in één regel bekend is, telt ook in de andere regels van je project.
- **Verpakte berichten:** GLiNER en de ingebouwde modellen lezen de tekst in JSON en CSV nu ook als origineel. De uitkomst is vrijwel gelijk aan die van gewone tekst.
- **Onbekende bronnen:** een tekst met onbekende regels of velden is nooit meer "klaar". Op de opdrachtregel krijg je dan code 2, ook met `--unattended`. Zie de [wijzigingen](CLI.md#gewijzigd-sinds-v141).
- **Eén label per apparaat:** ook als het ene veld het een firewall noemt en het andere een host.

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

- Onbekende logformaten zijn het grootste risico, vooral accounts en systeemnamen die een gewoon woord zijn, zoals `maple` of `fox`, op een plek zonder veld of aanduiding.
- Organisaties in technische namen, zoals `bedrijf-prod` in een project of namespace, blijven vaak staan. Je krijgt dan meestal een waarschuwing.
- Een regel, taak of product met een ongebruikelijke naam kan als systeem worden gemaskeerd.
- Projecten boven 16 MiB of 64 bestanden gaan op de opdrachtregel in delen. Daarbij kan een waarde blijven staan die de app wel maskeert.
- De eindcontrole mist een groot deel van wat de detectie ook mist. Op ongeziene logs wees ze 53% tot 61% van de gemiste waarden aan. Geen waarschuwing betekent niet dat alles is gevonden.
- **"Klaar" is geen garantie.** In de laatste meting kregen 30 van de 720 logs met gevoelige waarden de status "klaar". In 2 daarvan stond nog een personeelsnummer, in een XML-attribuut `nummer` bij een persoon.
- Schrijf je één systeem op twee manieren als veldnaam in hetzelfde JSON-object, dan krijgen beide hetzelfde label. De tekst blijft geldig, maar een programma leest dan maar één van de twee.
- Namen van programma's, meetwaarden en tabellen krijgen soms onnodig een waarschuwing, vooral in het Nederlands.
- De meeste teksten krijgen de status "controle nodig", omdat bijna elke log een veld of zin bevat die Log Masker niet volledig kent.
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

# Opdrachtregel

Met Node.js 24. Gebruikt dezelfde engine als de app.

```sh
node cli.mjs mask firewall.log --out gemaskeerd --report rapport.json
node cli.mjs mask a.log b.json --out gemaskeerd --mapping prive
node cli.mjs restore gemaskeerd/masked-001.log --mapping prive/mapping-001.lmmap --out origineel.log
node cli.mjs --help
```

De wachtzin voor mappings komt uit de omgevingsvariabele `LOG_MASKER_PASSPHRASE` (minstens 12 tekens).

## Exitcodes

| Code | Betekenis | Uitvoer |
| --- | --- | --- |
| 0 | Klaar. Alleen met `--unattended`, bij volledige dekking, zonder open waarschuwingen en als elke regel en elk veld bekend is | Ja |
| 1 | Fout | Nee |
| 2 | Een mens moet de uitvoer controleren. Dit is de standaard | Ja |
| 3 | Geblokkeerd: er is mogelijk nog een geheim leesbaar | Niet voor dat bestand |
| 4 | `--model required` en het model is er niet | Nee |
| 5 | Onvolledig gelezen, of geannuleerd | Alleen bij onvolledig gelezen |

**Geen enkele code bewijst dat een tekst anoniem is.** Laat automatisering niet blind op code 0 delen.

## Bestanden

- Uitvoer heet `masked-001.log`, `masked-002.json` enzovoort. De originele bestandsnaam staat niet in de uitvoer, het rapport of de meldingen.
- `--names namen.json` bewaart welke naam bij welk nummer hoort. Dat bestand is privé.
- Bestaande uitvoer wordt niet overschreven. Met `--force` wordt oude uitvoer eerst verwijderd, zodat die nooit voor nieuw doorgaat.
- Mappings moeten in een andere map dan de uitvoer.
- Tijdelijke bestanden worden opgeruimd na succes, een fout en Ctrl+C. Na een harde stop gebeurt dat bij de volgende run in dezelfde map.

## Dekking en rapport

Het rapport noemt status, dekking per model, aantallen en waarschuwingen met document, ernst en soort. `places` geeft per waarschuwing de regel, de kolom en de lengte in het gemaskeerde bestand, tot 20 per soort. Kolommen tellen vanaf 1 in UTF-16-eenheden. Het rapport bevat geen originele waarden en geen bestandsnamen.

`--model auto` werkt zonder GLiNER door en meldt dat als `model-unavailable`. Met `--model off` vraag je het niet aan. `--model-minutes 0` heft de tijdslimiet op.

Projecten tot 16 MiB en 64 bestanden worden in één keer verwerkt, precies zoals in de app. Grotere projecten gaan in delen. Gevonden identiteiten worden tussen de delen gedeeld. De uitkomst kan dan toch op enkele waarden afwijken van de app.

## Gewijzigd sinds v14.2.2

| Was | Is nu |
| --- | --- |
| Een nummer in een object over een persoon, of in een zin, kon met code 0 blijven staan | Het nummer wordt gemaskeerd. Een nummer dat niemand verklaart, geeft code 2 |
| De naam van een kolom zoals `CreatedBy` kon worden gemaskeerd | Kolomnamen blijven staan, ook in ingepakte tabellen |
| Labels uit een eerdere run konden opnieuw worden gemaskeerd | `[USER_001]` en andere labels blijven zoals ze zijn |
| In JSON werden alleen waarden gemaskeerd | Als elke veldnaam een systeem is met een uitslag erachter, worden die veldnamen gemaskeerd |

Exitcodes, opties en het rapport zijn gelijk.

## Gewijzigd sinds v14.2.1

| Was | Is nu |
| --- | --- |
| Een account van alleen cijfers in een onbekend veld kon met code 0 eindigen | Een lang nummer in een onbekend veld geeft een waarschuwing en code 2 |
| Een CSV met cellen van meer regels kon na het maskeren onleesbaar zijn | Maskers blijven binnen de cel. JSON, CSV en XML worden na het maskeren gecontroleerd. Zou de structuur breken, dan stopt de verwerking met code 1. De melding noemt het document en de regel en geen inhoud |
| Grote bestanden konden midden in een cel worden geknipt | Een deel eindigt tussen twee rijen, zolang een cel korter is dan 256 KiB |
| `lines` per waarschuwing | Ook `places` met regel, kolom en lengte |

## Gewijzigd sinds v14.2

| Was | Is nu |
| --- | --- |
| Code 0 kon afhangen van de volgorde van de kolommen | Elke cel wordt apart beoordeeld. Een tabel met een onbekende cel geeft altijd code 2 |
| Geneste JSON kon na het maskeren onleesbaar zijn | Elke laag JSON wordt na het maskeren gecontroleerd. Zou een laag breken, dan stopt de verwerking met een fout |

## Gewijzigd sinds v14.1

| Was | Is nu |
| --- | --- |
| Code 0 met `--unattended` als er geen waarschuwing was | Alleen nog als Log Masker elke regel en elk veld kent. Anders code 2 met de reden `unknown-source`. **Bestaande scripts krijgen dus vaker code 2** |
| Redenen alleen voor het hele rapport | Ook per document, in `reasons` |

## Gewijzigd sinds v14.0

| Was | Is nu |
| --- | --- |
| Exitcode 0 als er geen waarschuwing was | Code 2. Code 0 alleen met `--unattended` |
| `masked-<originele naam>` | `masked-001.log` |
| `--mapping` zonder waarde, naast de uitvoer | `--mapping <map>`, buiten de uitvoermap |
| Uitvoer werd overschreven | Fout, tenzij `--force` |
| Rapport met `files` | Rapport met `documents`, `coverage` en `state` |

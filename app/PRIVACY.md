# Privacy en levensloop van gegevens

Dit document beschrijft wat de software doet. Het is geen juridisch advies.

## Waar staan je gegevens?

| Plek | Wat | Hoe lang |
| --- | --- | --- |
| Browsertabblad | Invoer, analyse, uitvoer, koppelingen | Tot je wist, herlaadt of sluit |
| Lokale server | Tekstdelen die GLiNER leest | Niet opgeslagen. Resten kunnen in het geheugen staan tot je de server stopt |
| Uitvoermap | Gemaskeerde tekst | Tot jij die verwijdert |
| Mapping (`.lmmap`) | Originele waarden, versleuteld met AES-256-GCM | Tot jij die verwijdert |
| Projectlabels (`.lmcase`) | Waarden en labels, versleuteld | Tot jij die verwijdert |
| Klembord | Gekopieerde tekst | Tot je iets anders kopieert |

De app gebruikt geen cookies of browseropslag. Er zijn geen logbestanden met invoer, geen telemetrie en na de installatie geen verzoeken naar internet. De server luistert alleen op `127.0.0.1`.

## Wat de software niet kan garanderen

- Het besturingssysteem kan geheugen naar schijf schrijven (wisselbestand, slaapstand, geheugendump).
- Klembordgeschiedenis en synchronisatie van Windows of macOS vallen buiten de app. Zet die uit voor gevoelig werk.
- Browserextensies met toegang tot lokale pagina's kunnen meelezen. Gebruik een profiel zonder extensies.
- Verwijderde bestanden kunnen herstelbaar zijn. Gebruik schijfversleuteling.
- Python en JavaScript kunnen geheugen niet gegarandeerd wissen. Stop de server na gevoelig werk.

## Voor je organisatie

Gemaskeerde logs blijven persoonsgegevens voor wie de mapping heeft. Ook zonder mapping kan de combinatie van tijden, rollen en gebeurtenissen iemand herkenbaar maken. Leg daarom vast:

1. **Doel en grondslag:** waarom worden logs gedeeld, en is maskeren genoeg of kan het met minder gegevens?
2. **Ontvanger:** is er een verwerkersovereenkomst? Worden gegevens buiten de EER verwerkt of gebruikt om modellen te trainen?
3. **Mappings:** wie mag ze openen, waar staan ze en wanneer worden ze verwijderd? Bewaar ze apart van gedeelde logs.
4. **Controle:** wie leest de uitvoer na, en hoe wordt dat vastgelegd?
5. **DPIA:** beoordeel of die nodig is, bijvoorbeeld bij grootschalige monitoring van medewerkers.
6. **Fouten:** wat doe je als er toch een persoonsgegeven is gedeeld?

Laat je privacy officer dit beoordelen voordat je klantlogs deelt.

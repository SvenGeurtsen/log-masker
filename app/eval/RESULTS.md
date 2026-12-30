# Evaluatie

**Lees dit eerst.** Alle documenten zijn synthetisch en gemaakt door dezelfde ontwikkelaar als de regels. De cijfers zijn dus geen voorspelling voor echte klantlogs. Per document staan er meerdere vergelijkbare regels in, daarom is per document herbemonsterd voor het 95%-interval.

## v14.2.3 op onbekende bronnen

**Dit is het cijfer om op te sturen.** Set R: 864 korte logs uit 72 verzonnen bronnen, waarvan 720 met gevoelige waarden, samen 2.359 waarden en 1.117 onschuldige termen. Eén keer gemeten met GLiNER op commit `9bf66df`, gewone tekst. Vooraf stond vast dat dit de laatste set zou zijn, wat de uitkomst ook was. Tussen haakjes staat het 95%-interval, met hele bronnen als eenheid.

| Maat | v14.1 | v14.2 | v14.2.1 | v14.2.2 | v14.2.3 | Doel tegenover v14.1 | Gehaald |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Waarden volledig verborgen | 75,1% | 86,9% | 88,9% | 92,2% | **95,5%** (93,1 - 97,3) | Per type niet lager | Ja |
| Logs waarin iets leesbaar bleef | 53,6% | 31,9% | 28,5% | 21,0% | **12,4%** (8,3 - 16,5) | | |
| Logs met een rest zonder waarschuwing | 206 | 110 | 67 | 51 | **27** van 720 | Hooguit de helft | Ja |
| Gemiste waarden met een gerichte melding | 29,8% | 35,6% | 52,9% | 56,2% | **60,7%** (50,0 - 69,7) | Minstens 60% | Ja, net |
| Status "klaar" met een rest | 192 van 509 | 5 van 59 | 3 van 26 | 1 van 27 | **2 van 30** | Hooguit 5% | **Nee**, 6,7% |
| Technische context behouden | 82,8% | 93,2% | 92,1% | 92,2% | **93,7%** | Hooguit 0,5 punt lager | Ja |
| Valse meldingen, op 1.845 regels | 85 | 113 | 182 | 166 | **81** | Niet meer dan v14.1 | Ja |
| Onschuldige termen gemaskeerd | 17,2% | 6,8% | 7,9% | 7,8% | **6,3%** (4,3 - 8,6) | Hooguit 6% | **Nee**, net niet |
| Onschuldige termen gemeld | 6,3% | 8,8% | 9,6% | 6,1% | **4,8%** | Hooguit 10% | Ja |

In aantallen: v14.2.2 miste 185 waarden en wees er 104 aan, v14.2.3 mist er 107 en wijst er 65 aan. Zonder gerichte melding bleven er 81 en nu 42. Van de 103 waarden die beide versies missen, wijst v14.2.2 er 53 aan en v14.2.3 63. Er zijn 82 waarden extra verborgen en 4 niet meer, alle vier systeemnamen.

**De twee onterechte "klaar":** beide logs komen uit dezelfde bron, een XML-bericht van personeelszaken. Het personeelsnummer staat in een attribuut `nummer` van een element met een naam voor een collega. De naam van de persoon is verborgen, het nummer niet. v14.2.2 had dezelfde fout in één van de twee. In een log zonder gevoelige waarden weigerde v14.2.2 de uitvoer, omdat het maskeren de structuur zou breken. Dat gebeurt nu niet meer. Dit is niet hersteld, omdat de detectie na deze meting dicht bleef.

| Type | v14.1 | v14.2 | v14.2.1 | v14.2.2 | v14.2.3 |
| --- | --- | --- | --- | --- | --- |
| Systemen | 49,5% | 77,0% | 77,5% | 81,7% | 88,7% |
| Accounts | 52,9% | 71,8% | 77,7% | 87,5% | 94,0% |
| Personen | 97,0% | 97,6% | 99,8% | 99,8% | 99,8% |
| Organisaties | 96,6% | 97,2% | 98,7% | 98,7% | 99,1% |
| IP, MAC, e-mail en domein | 97,0% tot 100% | 100% | 100% | 100% | 100% |

Zonder GLiNER, op dezelfde logs: 93,4% verborgen, 33 logs met een stille rest, 65,8% aangewezen, 2 van 29 keer onterecht "klaar" en 4,4 valse meldingen per 100 regels. v14.2.2 haalde 89,1%, 64, 57,4%, 1 van 26 en 9,4. Verpakt in JSON, JSON in JSON en CSV ligt het aandeel verborgen waarden op 93,2% tot 93,5%. Geen enkel bestand raakte beschadigd.

**Na deze meting zijn twee dingen gewijzigd, en geen van beide verandert iets aan de uitkomst op set R:**

- Kolomnamen blijven nu ook staan in tabellen die dubbel zijn ingepakt (commit `11cdedf`). De set van Codex liet zien dat daar nog zes van de 21 koppen misgingen.
- Regels worden zonder patroon gelezen (commit `913ee15`). Op één regel van meer dan 16 miljoen tekens kon de verwerking anders met een foutmelding stoppen. Dat hing af van wat er eerder in hetzelfde proces was gedaan. v14.2.2 heeft dezelfde fout.

De uitvoer van alle 864 logs van set R is voor en na deze wijzigingen gelijk, zonder GLiNER ook in elke verpakking. Met GLiNER zijn alle resultaten per waarde gelijk. Dat geldt ook voor de set van Codex, op de zes herstelde koppen na.

### Alle eerste metingen van deze versie

Elke set is één keer gemeten voordat ik hem opende. M tot en met Q zijn daarna gebruikt om van te leren. De cijfers van elke rij horen dus bij een tussenstand, niet bij de definitieve code.

| Set | Commit | Verborgen, v14.2.2 en nieuw | Stille logs | Gericht gemeld | Valse meldingen, v14.1, v14.2.2 en nieuw | Termen gemaskeerd | "Klaar" met rest |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M | `03ed137` | 84,9% en 88,5% | 78 en 78 | 47,5% en 43,3% | 127, 265 en 122 | 8,9% | 0 van 4 |
| N | `16e5151` | 86,7% en 91,7% | 89 en 66 | 45,2% en 40,4% | 62, 128 en 59 | 7,8% | 0 van 21 |
| O | `7544660` | 82,9% en 88,0% | 116 en 92 | 39,9% en 44,4% | 67, 86 en 79 | 4,0% | 0 van 7 |
| P | `4704c8c` | 88,9% en 92,7% | 61 en 38 | 53,2% en 59,9% | 87, 112 en 40 | 5,2% | 0 van 35 |
| Q | `e4ca196` | 84,2% en 89,9% | 97 en 70 | 54,1% en 53,4% | 79, 218 en 86 | 8,4% | 0 van 21 |
| R | `9bf66df` | 92,2% en 95,5% | 51 en 27 | 56,2% en 60,7% | 85, 166 en 81 | 6,3% | 2 van 30 |

**Het percentage aangewezen missers schommelt sterk per set.** Alleen op R is 60% gehaald, en het interval loopt daar van 50 tot 70. Reken op ongeveer 50% tot 60% bij nieuwe bronnen.

Set K, de slotmeting van v14.2.2, is nooit geopend. De definitieve code verbergt daar 95,9% (v14.2.2: 94,3%), met 49 stille logs (60), 50,0% aangewezen (54,8%), 0 van 13 onterecht "klaar", 6,8% termen gemaskeerd en 89 valse meldingen (v14.1: 52, v14.2.2: 112). Drie doelen zijn daar niet gehaald: aanwijzen, valse meldingen en overmaskering.

De sets zijn gemaakt door losse Claude-agenten die de broncode, rapporten en andere sets niet mochten lezen. Hun startinformatie bevatte wel de opdracht van de gebruiker, met de prioriteiten. Dat is geen onafhankelijke partij. De sets verschillen in moeilijkheid, dus vergelijk alleen versies op dezelfde set.

## v14.2.3 op de set van Codex

Dit is bekend materiaal: de 864 oorspronkelijke logs van de eindmeting op v14.2.2, met het ongewijzigde scorescript van Codex, nieuwe modelplannen en verse antwoorden van GLiNER. De uitvoer van de eerdere versies komt uit de meetgegevens van Codex. De scores daarvan zijn opnieuw berekend en exact gelijk. De cijfers bewaken alleen regressies en voorspellen niets over nieuwe logs.

| Maat | v14.1 | v14.2 | v14.2.1 | v14.2.2 | v14.2.3 | Doel gehaald |
| --- | --- | --- | --- | --- | --- | --- |
| Waarden volledig verborgen, van 2.928 | 72,2% | 83,8% | 86,6% | 89,3% | 97,5% | Ja, per type |
| Logs met een rest zonder waarschuwing, van 720 | 366 | 244 | 165 | 129 | 12 | Ja |
| Gericht gemeld, van de gemiste waarden | 213 van 815 | 143 van 475 | 159 van 393 | 136 van 314 | 60 van 74 | Ja, 81,1% |
| Status "klaar" met een rest | 366 van 523 | 16 van 101 | 5 van 57 | 2 van 54 | 0 van 78 | Ja |
| Technische context behouden | 99,2% | 99,7% | 99,6% | 99,2% | 99,4% | Ja |
| Valse meldingen op 1.368 regels | 14 | 17 | 65 | 83 | 8 | Ja |
| Onschuldige termen gemaskeerd, van 1.008 | 8 | 3 | 4 | 8 | 6 | Ja |
| Onschuldige termen gemeld | 2 | 5 | 41 | 25 | 8 | Ja |
| Afwijkende structuur of kolomkop, alle 1.512 logs | 75 | 36 | 28 | 21 | 0 | |

Tegenover v14.2.2 zijn 241 waarden extra verborgen en is er één verloren: een systeemnaam van één woord achter "kiosk" in een zin, zonder melding. Van de 73 waarden die beide versies missen, wees v14.2.2 er 29 aan en v14.2.3 60. Er kwamen 32 meldingen bij en er ging er één verloren.

Zonder GLiNER: 96,2% verborgen (v14.2.2: 86,8%), 25 stille logs (143), 71,4% aangewezen (40,7%), 0 van 74 onterecht "klaar" en 9 valse meldingen (83).

## v14.2.2 op onbekende bronnen

720 korte logs uit 72 verzonnen bronnen, waarvan 600 met gevoelige waarden, samen 3.846 waarden en 2.027 onschuldige termen. Eén keer gemeten met GLiNER op commit `f16c265`, gewone tekst. Na deze meting is de detectie niet meer gewijzigd. Tussen haakjes staat het 95%-interval, met hele bronnen als eenheid.

| Maat | v14.1 | v14.2 | v14.2.1 | v14.2.2 | Doel tegenover v14.1 | Gehaald |
| --- | --- | --- | --- | --- | --- | --- |
| Waarden volledig verborgen | 70,5% | 84,7% | 90,4% | **94,3%** (92,1 - 96,0) | Per type niet lager | Ja |
| Logs waarin iets leesbaar bleef | 67,3% | 48,8% | 34,5% | **25,7%** (20,5 - 30,8) | | |
| Logs met een rest zonder waarschuwing | 41,7% | 29,3% | 15,5% | **10,0%** (7,4 - 13,1) | Hooguit de helft | Ja |
| Gemiste waarden met een gerichte melding | 15,9% | 27,6% | 44,7% | **54,8%** (43,5 - 63,5) | Minstens 60% | **Nee** |
| Status "klaar" met een rest | 237 van 420 | 5 van 19 | 1 van 10 | **0 van 11** | Hooguit 5% | Ja, op weinig logs |
| Technische context behouden | 71,4% | 85,0% | 85,0% | **91,5%** | Hooguit 0,5 punt lager | Ja |
| Valse meldingen per 100 regels | 2,3 | 4,6 | 6,9 | **4,9** (2,9 - 7,2) | Niet meer dan v14.1 | **Nee** |
| Onschuldige termen gemaskeerd | 30,1% | 16,4% | 16,3% | **9,1%** (6,5 - 11,7) | Hooguit 6% | **Nee** |
| Onschuldige termen gemeld | 2,0% | 4,4% | 6,3% | **4,6%** | Hooguit 10% | Ja |

In aantallen: v14.2.1 miste 371 waarden en wees er 166 aan, v14.2.2 mist er 219 en wijst er 120 aan. Zonder gerichte melding bleven er 205 en nu 99. Van de 215 waarden die beide versies missen, wijst v14.2.1 er 87 aan en v14.2.2 116. De controle is dus zelf beter geworden, niet alleen de noemer kleiner. Tegenover v14.2.1 zijn 156 waarden extra verborgen en 4 niet meer. Het aantal valse meldingen daalde van 160 naar 113 op 2.328 regels.

| Type | v14.1 | v14.2 | v14.2.1 | v14.2.2 |
| --- | --- | --- | --- | --- |
| Systemen | 61,9% | 87,3% | 87,9% | 90,9% |
| Accounts | 46,6% | 73,9% | 80,4% | 89,5% |
| Personen | 74,3% | 75,3% | 94,1% | 97,3% |
| Organisaties | 92,3% | 95,3% | 97,7% | 99,1% |
| IP, MAC, e-mail en domein | 98,9% tot 100% | 98,9% tot 100% | 100% | 100% |

Zonder GLiNER, op dezelfde logs: 92,4% verborgen, 68 logs met een stille rest, 56,8% aangewezen en 6,2 valse meldingen per 100 regels. v14.2.1 haalde 85,6%, 109, 44,9% en 8,5.

Verpakt in JSON, JSON in JSON en CSV, zonder GLiNER gemeten, ligt het aandeel verborgen waarden op 91,7% tot 92,3%. v14.2.2 beschadigde geen enkel bestand. v14.2.1 beschadigde er 4 van de 720 in JSON.

### Twee eerdere sets

Voor deze meting zijn twee andere nieuwe sets elk één keer gemeten en daarna geopend om van te leren. Ze tellen nu als regressieset.

| Set | Commit | Verborgen, v14.2.1 en v14.2.2 | Stille logs | Gericht gemeld | Vals per 100 regels |
| --- | --- | --- | --- | --- | --- |
| I, 640 logs, veel accounts van alleen cijfers | `af055d6` | 84,6% en 88,8% | 132 en 98 | 24,2% en 31,7% | 7,0 en 8,2 |
| J, 864 logs | `4e8ce62` | 85,6% en 87,4% | 144 en 115 | 32,6% en 42,8% | 7,1 en 6,6 |

De sets zijn gemaakt door losse Claude-agenten die de broncode, rapporten en andere sets niet mochten lezen. Dat is geen onafhankelijke partij. De sets verschillen in moeilijkheid, dus vergelijk alleen versies op dezelfde set.

## v14.2.2 op de set van Codex

Dit is bekend materiaal: de 864 oorspronkelijke logs van de eindmeting op v14.2.1, nagerekend met het ongewijzigde scorescript van Codex en verse antwoorden van GLiNER. De cijfers bewaken alleen regressies en voorspellen niets over nieuwe logs.

| Maat | v14.1 | v14.2 | v14.2.1 | v14.2.2 |
| --- | --- | --- | --- | --- |
| Waarden volledig verborgen, van 2.280 | 77,3% | 92,6% | 95,4% | 99,2% |
| Logs met een rest zonder waarschuwing, van 720 | 277 | 116 | 57 | 4 |
| Gericht gemeld, van de gemiste waarden | 80 van 517 | 38 van 169 | 42 van 106 | 14 van 18 |
| Status "klaar" met een rest | 275 van 626 | 12 van 211 | 1 van 122 | 0 van 129 |
| Valse meldingen op 1.368 regels | 77 | 35 | 62 | 2 |
| Onschuldige termen gemaskeerd, van 1.008 | 83 | 39 | 39 | 4 |
| Onschuldige termen gemeld | 77 | 35 | 62 | 2 |
| Bestanden met een beschadigde structuur, in 648 verpakkingen | 15 | 18 | 3 | 0 |

Alle acht gegevenstypen zijn gelijk aan of hoger dan in v14.1. Tegenover v14.2.1 zijn 88 waarden extra verborgen en geen enkele verloren.

## v14.2.1 op onbekende bronnen

720 korte logs uit 72 verzonnen bronnen, waarvan 620 met gevoelige waarden, samen 3.155 waarden en 1.395 onschuldige termen. Eén keer gemeten met GLiNER op commit `bbf1a55`, gewone tekst. Tussen haakjes staat het 95%-interval, met hele bronnen als eenheid.

| Maat | v14.1 | v14.2 | v14.2.1 | Doel tegenover v14.1 | Gehaald |
| --- | --- | --- | --- | --- | --- |
| Recall, waarde volledig verborgen | 73,1% | 82,4% | **87,3%** (85,4 - 89,1) | Per type niet lager | Ja |
| Documenten waarin iets leesbaar bleef | 66,1% | 52,9% | **42,9%** (37,6 - 48,0) | | |
| Documenten met een stille rest | 36,0% | 32,1% | **19,4%** (15,3 - 23,6) | Hooguit de helft | **Nee**, net niet |
| Resterende waarden waar een waarschuwing naar wijst | 22,8% | 19,5% | **31,1%** (26,0 - 37,6) | Minstens 60% | **Nee** |
| Status "klaar" met een rest | 211 van 376 | 2 van 6 | **0 van 1** | Hooguit 5% | Ja, op één document |
| Context behouden | 62,0% | 85,9% | **85,3%** | Hooguit 0,5 punt lager | Ja |
| Onschuldige termen gemaskeerd | 38,0% | 14,1% | **14,7%** | Hooguit 6% | **Nee** |
| Onschuldige termen gemeld | 5,4% | 5,8% | **9,1%** | Hooguit 10% | Ja |
| Valse meldingen per 100 regels | 6,7 | 7,1 | **12,5** (8,5 - 17,6) | Niet meer dan v14.1 | **Nee** |

| Type | v14.1 | v14.2 | v14.2.1 |
| --- | --- | --- | --- |
| Systemen | 66,6% | 81,8% | 83,1% |
| Accounts | 52,5% | 78,3% | 85,0% |
| Personen | 71,2% | 73,8% | 81,5% |
| Organisaties | 74,8% | 81,0% | 91,0% |
| MAC | 86,7% | 85,3% | 86,7% |
| IP, e-mail en domein | 96% tot 100% | 98% tot 100% | 99% tot 100% |

Verpakt als JSON in JSON brak v14.2 bij 16 van de 720 logs de binnenste laag. v14.2.1 brak er geen.

**Na deze meting is de detectie nog aangepast.** Veel onnodige meldingen op programma's en meetwaarden zijn weg, en namen als `Bos, J.` en `Vlier Beveiliging b.v.` worden in hun geheel gemaskeerd. Op dezelfde set geeft dat 91,2% recall, 13,4% stille documenten, 42,3% aangewezen en 9,3 valse meldingen per 100 regels. Die set is daarmee gebruikt en telt niet meer als bewijs. Voor de uiteindelijke versie bestaat dus geen meting op ongeziene logs.

Een eerdere set van 660 logs, één keer gemeten op commit `fa5f330`, liet zien dat de eerste reparatie van de eindcontrole vooral paste op de bekende voorbeelden: 27,1% aangewezen tegen 23,9% in v14.2, terwijl dezelfde code op de set van Codex 76,9% haalde.

## v14.2.1 op de set van Codex

Deze set was de onafhankelijke eindmeting van v14.2 en is daarna gebruikt om af te stellen. De cijfers van v14.2.1 bewaken dus alleen regressies. 5.568 logs in vier vormen, met GLiNER.

| Maat | v14.2, gemeten door Codex | v14.2.1, bekend materiaal |
| --- | --- | --- |
| Recall | 91,8% | 98,4% |
| Documenten met een rest | 20,2% | 4,2% |
| Stille documenten | 14,5% | 0,7% |
| Resterende waarden aangewezen | 22,7% | 80,0% |
| Status "klaar" met een rest | 8 van 506 | 0 van 500 |
| Logs met beschadigde geneste JSON | 96 | 0 |

## v14.2 op onbekende bronnen

De meting van de vorige versie. 600 korte logs uit 50 bronnen, elk in vier vormen: gewone tekst, JSON, JSON in JSON en CSV. 5.172 gevoelige waarden en 802 onschuldige technische termen per vorm die op een naam lijken. Eén keer gemeten met GLiNER, op commit `adf56af`. Tussen haakjes staat het 95%-interval, met hele bronnen als eenheid.

| Maat | v14.1 | v14.2 | Doel | Gehaald |
| --- | --- | --- | --- | --- |
| Documenten met een stille rest: iets leesbaar, geen enkele waarschuwing | 25,8% (21,6 - 29,4) | **8,2%** (5,8 - 10,7) | Hooguit de helft van v14.1 | Ja |
| Resterende waarden waar een waarschuwing naar wijst | 28,8% (24,0 - 33,7) | **44,4%** (34,6 - 56,1) | Minstens 60% | **Nee** |
| Documenten met status "klaar" die toch een rest hebben | 34,0% (29,1 - 38,9) | **4,1%** (0,0 - 7,7) | Hooguit 5% | Ja |
| Recall, waarde volledig verborgen | 77,1% (73,8 - 80,4) | **92,3%** (90,1 - 94,3) | Per type niet lager | Ja |
| Context behouden | 81,0% (78,7 - 83,1) | **92,7%** (91,0 - 94,3) | Hooguit 0,5 punt lager | Ja |
| Onschuldige termen gemaskeerd | 32,3% (29,1 - 35,6) | **11,3%** (8,7 - 14,0) | Hooguit 6% | **Nee** |
| Onschuldige termen gemeld | 3,4% | 3,2% (2,1 - 4,7) | Hooguit 10% | Ja |
| Valse meldingen per 100 regels | 8,7 | 4,8 (3,4 - 6,6) | Niet meer dan v14.1 | Ja |

| Type | v14.1 | v14.2 |
| --- | --- | --- |
| Systemen | 62,8% | 87,8% |
| Accounts | 64,9% | 87,9% |
| Organisaties | 85,5% | 93,8% |
| Personen | 91,4% | 98,1% |
| IP, MAC, domein en e-mail | 100% | 100% |

- In 15,8% van de documenten bleef iets leesbaar, bij v14.1 in 42,9%.
- v14.2 verborg 875 waarden extra en liet er 87 staan die v14.1 wel verborg, verdeeld over de vier vormen.
- Zonder GLiNER, gewone tekst: recall 90,6% tegen 71,5% in v14.1.
- De status "klaar" komt nog bij 3% van de documenten voor. De rest bevat een regel of veld dat Log Masker niet volledig kent.

**Na deze meting is de detectie nog aangepast** op de twee gemiste doelen. Voor die laatste versie bestaat geen meting op ongeziene logs. Op dezelfde set haalt ze nu 96,8% recall, 46,3% aangewezen en 6,2% gemaskeerde termen, maar die set is daarmee gebruikt en telt niet meer als bewijs. Verwacht op nieuwe bronnen cijfers in de buurt van de tabel hierboven.

Een eerdere set van 576 logs, één keer gemeten op commit `46e6d18`, gaf een minder goed beeld: stille resten van 27,1% naar 16,6%, 21,4% aangewezen en 19,6% van de documenten met status "klaar" had nog een rest. De oorzaken zijn daarna hersteld. Dat verschil laat zien hoe sterk de uitkomst van de gekozen logs afhangt.

**Beperking van deze metingen:** de sets zijn gemaakt door losse Claude-agenten die de broncode en de plannen niet kenden. Dat is geen onafhankelijke partij. De onafhankelijke meting van v14.2 is gedaan door Codex, zie hierboven.

## v14.2 op bekende sets

Deze sets zijn gebruikt tijdens de ontwikkeling. Ze bewaken regressies en voorspellen niets voor nieuwe bronnen. Met GLiNER, gewone tekst.

| Set | Recall v14.1 | Recall v14.2 | Stille documenten v14.1 | Stille documenten v14.2 |
| --- | --- | --- | --- | --- |
| Codex-review van v14.1, 384 logs | 84,0% | 100% | 28 | 0 |
| Holdout van v14.1, 200 logs | 88,8% | 94,6% | 59 | 24 |
| Claude-review van v14, 336 logs | 99,8% | 99,9% | 9 | 6 |
| Set van v14, 160 logs | 100% | 100% | 0 | 0 |

Op tien sets samen gaan 3 waarden verloren die v14.1 wel verborg. Het zijn drie systeemnamen zoals `obsidian-04`, waarvan er twee een waarschuwing geven.

## v14.1 op onbekende bronnen

**Dit is het cijfer om op te sturen.** De 20 bronnen zijn geschreven nadat de detectie van v14.1 was vastgelegd (commit `ec6932e`). De set is daarna bevroren en niet gebruikt om bij te stellen. Na de meting is nog een fout met JSON hersteld, zie hieronder. Een tweede meting op de uiteindelijke versie gaf exact dezelfde cijfers. 200 documenten, 2.830 gevoelige waarden, 1.400 waarden die leesbaar moeten blijven. Tussen haakjes staat het 95%-interval.

| Maat, met GLiNER | v14.0 | v14.1 |
| --- | --- | --- |
| Documenten waarin nog iets gevoeligs stond | 63,5% (56,5 - 70,0) | **53,5%** (46,5 - 61,0) |
| Daarvan zonder enige waarschuwing, van alle documenten | 39,0% (32,5 - 45,5) | **29,5%** (23,5 - 36,0) |
| Recall, waarde volledig verborgen | 80,8% (78,1 - 83,4) | 88,8% (87,0 - 90,6) |
| Precision | 78,4% (75,9 - 81,1) | 87,7% (85,5 - 89,9) |
| F1 | 79,6% | 88,3% |
| Exacte grenzen | 75,4% | 84,6% |
| Juiste type | 77,0% | 87,4% |
| Context behouden | 84,2% (81,3 - 87,1) | 97,0% (95,3 - 98,6) |

Zonder GLiNER, dus met alleen het HTML-bestand, is de recall 83,3% en blijft in 66,5% van de documenten iets staan.

Bij een onbekend logformaat bleef dus in ruim de helft van de documenten minstens één waarde leesbaar. De meeste daarvan zijn organisatienamen in projectnamen, systeemnamen en accounts zonder herkenbaar veld, en namen in geëxporteerde chats.

De bronnen: Kubernetes audit, Google Cloud audit, IIS, pfSense, SonicWall, Sophos, HAProxy, NPS/RADIUS, SentinelOne, Proofpoint, Salesforce, PostgreSQL, Citrix, GitLab, PowerShell-transcripts, Java-fouten, WhatsApp-export, Jira, mailwisselingen en Windows DNS.

## Dezelfde logs, verpakt in JSON

Veel systemen sturen een logregel door als tekst binnen JSON: `{"message":"...\nUser: ..."}`. Geen van de sets hierboven bevat die vorm. Een test met willekeurig beschadigde invoer liet zien dat Log Masker daar slecht mee omging. Daarom zijn de 200 documenten ook verpakt gemeten, zonder GLiNER.

| Maat, zonder GLiNER | Gewone tekst, v14.1 | In JSON, v14.0 | In JSON, v14.1 |
| --- | --- | --- | --- |
| Recall | 83,3% | 53,2% | 82,3% |
| Documenten met rest | 66,5% | 91,5% | 71,0% |
| Geweigerde documenten van de 200 | 0 | 37 | 0 |

De reparatie is ontwikkeld op de bekende set. De eerste meting van deze verpakte set gaf 77,4% en was mede de aanleiding om verder te zoeken. Dit is dus geen onafhankelijke meting.

## v14.1 op bekende sets

Op deze documenten is de detectie bijgesteld. De cijfers bewaken regressies en voorspellen niets voor nieuwe bronnen.

| Set, met GLiNER | Recall v14.0 | Recall v14.1 | Precision v14.0 | Precision v14.1 | Documenten met rest v14.0 | Documenten met rest v14.1 |
| --- | --- | --- | --- | --- | --- | --- |
| Review, 336 documenten | 88,9% | 99,8% | 83,5% | 97,5% | 53,6% | 3,3% |
| Set van v14, 160 documenten | 95,7% | 100% | 85,0% | 94,7% | 29,4% | 0% |

## v14 op onbekende bronnen

De eerdere meting. De acht bronnen zijn geschreven nadat de regels van v14 klaar waren, één keer gemeten en niet gebruikt om bij te stellen: Zeek, Check Point, Exchange message trace, ESXi, MySQL audit, Veeam, Teams en overdrachtsnotities. 160 documenten, 1.320 gevoelige waarden (`second`, seed 42).

| Maat | v11, zonder Python | v14, zonder Python | v14 met GLiNER |
| --- | --- | --- | --- |
| Recall, waarde volledig verborgen | 80,0% (75,8 - 83,8) | 89,3% (87,0 - 91,8) | 95,7% (94,5 - 96,8) |
| Precision | 87,4% | 88,8% | 85,1% |
| F1 | 83,5% | 89,0% | 90,1% |
| Juiste type | 50,2% | 65,4% | 66,2% |
| Documenten zonder lek | 48,8% | 58,1% | 70,6% (63,7 - 78,1) |
| Context behouden | 79,3% | 79,3% | 69,1% (60,7 - 76,0) |

Bij een onbekende logbron bleef dus in bijna 3 van de 10 documenten minstens één waarde zichtbaar, vooral namen in chatberichten en gebruikersnamen zonder veldnaam. GLiNER vindt meer, maar maskeert ook vaker onschuldige tekst.

## Eerdere nulmeting, v13

Gemeten vóórdat er voor deze bronnen iets was aangepast. De set bevat CloudTrail, Okta, Office 365, Suricata, Postfix, Apache, auditd, DHCP, GlobalProtect, PowerShell, Zscaler, Kerberos en Nederlandse en Engelse tickets. 78 documenten, 769 gevoelige waarden (seed 9001).

| Maat | v11, zonder Python | v13, zonder Python | v13, alle modellen |
| --- | --- | --- | --- |
| Recall, waarde volledig verborgen | 65,5% (55,1 - 74,0) | 86,0% (81,0 - 91,3) | 89,2% (85,1 - 94,2) |
| Precision | 76,5% | 77,6% | 73,6% |
| F1 | 70,6% | 81,6% | 80,7% |
| Juiste type | 54,5% | 80,2% | 80,2% |
| Documenten zonder lek | 29,5% | 61,5% | 65,4% |

Bij v11 telt een afgebroken verwerking als niet gemaskeerd.

Controleer onbekende bronnen altijd handmatig.

## Na aanpassing

De gevonden gaten zijn daarna gedicht. Op dezelfde soorten documenten is de recall zonder Python 99,9% (168 documenten, seed 101). Dat cijfer bewaakt regressies en zegt niets over nieuwe bronnen.

## Modellen vergeleken op vrije tekst

46 synthetische tickets in het Nederlands en Engels (seed 555), op een Intel i7-9750H met 6 threads. Gemeten naast de ingebouwde modellen. De verschillen tussen de GLiNER-varianten vallen binnen de foutmarge.

| Model | Recall | Precision | Tijd per tekst |
| --- | --- | --- | --- |
| Alleen ingebouwd | 93,8% | 92,0% | |
| + spaCy en_core_web_lg | 100% | 75,2% | 1 ms |
| + GLiNER medium v2.5 (gekozen) | 100% | 92,1% | 60 ms |
| + GLiNER medium v2.5, int8 | 93,8% | 92,0% | 60 ms |
| + gliner_multi_pii-v1 | 99,2% | 92,2% | 54 ms |

spaCy en GLiNER samen gaven in een eerdere vergelijking geen hogere recall dan GLiNER alleen. De int8-variant vond niets extra's en was niet sneller.

## Snelheid

v14.2.3 tegenover v14.2.2, zonder GLiNER, analyse en eindcontrole samen, na elkaar op dezelfde computer. Eén meting per bestand.

| Invoer | v14.2.2 | v14.2.3 |
| --- | --- | --- |
| 30.000 regels syslog, herhalend, 2,9 MB | 7,7 s | 10,3 s |
| 1.200 regels, elke regel anders | 16,4 s | 16,3 s |
| Eén regel JSON met 6.000 records, 586 KB | 2,7 s | 3,0 s |
| 6.000 regels met JSON in JSON, 1 MB | 5,4 s | 6,7 s |
| CSV met 4.000 cellen van drie regels | 2,4 s | 3,0 s |

v14.2.3 is dus tot 34% trager. Een logbestand van 18 MiB met 186.358 regels duurt 89 seconden.

### v14.2.2 tegenover v14.2.1

v14.2.2 tegenover v14.2.1, met de opdrachtregel, na elkaar op dezelfde computer. Eén meting per bestand, totale tijd inclusief laden.

| Invoer | v14.2.1 | v14.2.2 |
| --- | --- | --- |
| 30.000 regels syslog, herhalend, 2,9 MB | 6,4 s | 7,4 s |
| 1.200 regels, elke regel anders | 16,0 s | 16,2 s |
| Eén regel JSON met 6.000 records, 586 KB | 2,2 s | 2,6 s |
| 6.000 regels met JSON in JSON, 1 MB | 4,1 s | 4,9 s |
| CSV met 4.000 cellen van drie regels | 1,6 s | 2,0 s |
| Met GLiNER: 300 regels, elke regel anders | 38,6 s | 38,9 s |
| Met GLiNER: 1.500 regels met JSON in JSON | 15,9 s | 16,0 s |

Bij GLiNER gaat ongeveer 13 seconden naar het laden van het model. In alle metingen is 100% van de regels gelezen.

### v14.2.1 tegenover v14.2

v14.2.1 tegenover v14.2, zonder GLiNER, analyse en eindcontrole samen, om en om gemeten:

| Invoer | v14.2 | v14.2.1 |
| --- | --- | --- |
| 40.000 regels syslog, 6 MB | 10,8 s | 11,8 s |
| 12.000 regels met JSON in JSON, 1,6 MB | 7,0 s | 8,9 s |
| Eén JSON-document met 9.000 geneste berichten, 1,2 MB | 5,3 s | 6,9 s |
| Eén regel van 100 KB met 17.000 dubbele punten | 66,7 s | 3,2 s |

### v14.2 tegenover v14.1

v14.2 is trager dan v14.1, omdat ingepakte berichten nu ook door de modellen worden gelezen en er meer regels zijn. Opdrachtregel zonder GLiNER, één meting per bestand terwijl er ook ander werk liep. Kijk naar het verschil, niet naar de absolute tijd.

| Invoer | v14.1 | v14.2 | Piek v14.1 | Piek v14.2 |
| --- | --- | --- | --- | --- |
| 100.000 regels, sterk herhalend | 15,8 s | 20,1 s | 843 MB | 758 MB |
| 100.000 regels JSON | 19,7 s | 31,3 s | 1075 MB | 1462 MB |
| 50.000 regels uit Docker, elk bericht in JSON | 20,9 s | 33,9 s | 638 MB | 713 MB |
| 3.000 regels, elke regel anders | 29,1 s | 31,2 s | 363 MB | 333 MB |

### Eerdere metingen

Zonder GLiNER, op een laptop met een Intel i7-9750H. Tenzij er browser staat, is het de opdrachtregel. Beide versies zijn om en om gemeten terwijl er een andere lange meting liep. Kijk dus naar het verschil en niet naar de absolute tijd.

| Invoer | v14.0 | v14.1 | Piek v14.0 | Piek v14.1 |
| --- | --- | --- | --- | --- |
| 10.000 regels, sterk herhalend | 3,2 s | 2,6 s | 466 MB | 383 MB |
| 100.000 regels, sterk herhalend | 26,5 s | 17,3 s | 836 MB | 916 MB |
| 300.000 regels, sterk herhalend | 106,0 s | 114,4 s | 1133 MB | 1186 MB |
| 100.000 regels CSV | 12,6 s | 11,8 s | 671 MB | 576 MB |
| 100.000 regels JSON | 35,9 s | 19,7 s | 872 MB | 1157 MB |
| 50.000 regels uit Docker, elk bericht in JSON | 21,9 s | 20,3 s | 767 MB | 921 MB |
| 10.000 regels, elke regel anders | 166,5 s | 154,5 s | 372 MB | 329 MB |
| 300.000 regels, sterk herhalend, in de browser | 58,5 s | 69,0 s | 1638 MB | 1934 MB |
| 10.000 regels, elke regel anders, in de browser | 119,3 s | 107,4 s | 448 MB | 461 MB |

De app bewaart nu de hele analyse, zodat keuzes niet opnieuw hoeven te scannen. Bij 300.000 regels in de browser kost dat meer geheugen en was v14.1 in alle drie de metingen trager dan v14.0.

Tekst waarin elke regel anders is, blijft traag: ongeveer 12 ms per regel. GLiNER kost daar bovenop ongeveer 0,1 seconde per verschillende regel.

## Zelf meten

```sh
node eval/generate.mjs 101 168 > documenten.jsonl
node eval/generate.mjs 42 160 second > onbekend.jsonl
node eval/score.mjs documenten.jsonl --misses
node eval/score.mjs documenten.jsonl --python .
```

Elke regel in het bestand is een document: `{"id","source","lang","log","spans":[{"type","start","end"}]}`. Type `KEEP` markeert tekst die leesbaar moet blijven.

## Nodig voor een onafhankelijke meting

1. Iemand buiten de ontwikkeling verzamelt en bewaart de testset.
2. Twee mensen labelen onafhankelijk van elkaar en leggen verschillen voor aan een derde.
3. Klanten en logsjablonen staan niet in zowel de ontwikkelset als de testset.
4. Drempels liggen vast vóór de meting. Na gebruik voor een aanpassing is de set geen testset meer.

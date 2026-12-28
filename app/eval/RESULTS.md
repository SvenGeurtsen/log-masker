# Evaluatie

**Lees dit eerst.** Alle documenten zijn synthetisch en gemaakt door dezelfde ontwikkelaar als de regels. De cijfers zijn dus geen voorspelling voor echte klantlogs. Per document staan er meerdere vergelijkbare regels in, daarom is per document herbemonsterd voor het 95%-interval.

## v14 op onbekende bronnen

De belangrijkste cijfers. De acht bronnen zijn geschreven nadat de regels van v14 klaar waren, één keer gemeten en niet gebruikt om bij te stellen: Zeek, Check Point, Exchange message trace, ESXi, MySQL audit, Veeam, Teams en overdrachtsnotities. 160 documenten, 1.320 gevoelige waarden (`second`, seed 42).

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

| Invoer | v11 | v14 |
| --- | --- | --- |
| 4.000 korte regels, ingebouwde modellen | 32 s | 1 s |
| 100.000 firewallregels (31 MiB) | geweigerd | 43 s |
| 300.000 firewallregels (73 MiB), opdrachtregel | geweigerd | 135 s, piek 933 MB |

Dit zijn sterk herhalende regels. Logs met veel vrije tekst duren langer.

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

# Evaluatie

**Lees dit eerst.** Alle documenten zijn synthetisch en gemaakt door dezelfde ontwikkelaar als de regels. De cijfers zijn dus geen voorspelling voor echte klantlogs. Per document staan er meerdere vergelijkbare regels in, daarom is per document herbemonsterd voor het 95%-interval.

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

# Evaluatie

**Lees dit eerst.** Alle documenten zijn synthetisch en gemaakt door dezelfde ontwikkelaar als de regels. De cijfers zijn dus geen voorspelling voor echte klantlogs. Per document staan er meerdere vergelijkbare regels in, daarom is per document herbemonsterd voor het 95%-interval.

## v14.1 op onbekende bronnen

**Dit is het cijfer om op te sturen.** De 20 bronnen zijn geschreven nadat de detectie van v14.1 was vastgelegd (commit `ec6932e`). De set is daarna bevroren, één keer gemeten en niet gebruikt om bij te stellen. 200 documenten, 2.830 gevoelige waarden, 1.400 waarden die leesbaar moeten blijven. Tussen haakjes staat het 95%-interval.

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

Opdrachtregel zonder GLiNER, op een laptop met een Intel i7-9750H. Beide versies zijn na elkaar gemeten terwijl er ook andere metingen liepen, dus kijk naar het verschil en niet naar de absolute tijd.

| Invoer | v14.0 | v14.1 |
| --- | --- | --- |
| 10.000 regels, sterk herhalend | 3,0 s | 2,1 s |
| 100.000 regels, sterk herhalend | 23,1 s | 15,1 s |
| 300.000 regels, sterk herhalend | 85,0 s | 86,1 s |
| 100.000 regels JSON | 35,7 s | 20,1 s |
| 10.000 regels, elke regel anders | 117,9 s | 123,1 s |
| 300.000 regels, sterk herhalend, in de browser | 61,6 s, 1.652 MB | 65,2 s, 1.916 MB |
| 10.000 regels, elke regel anders, in de browser | 123,0 s | 117,9 s |

De app bewaart nu de hele analyse, zodat keuzes niet opnieuw hoeven te scannen. Dat kost bij grote bestanden ongeveer 16% meer geheugen.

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

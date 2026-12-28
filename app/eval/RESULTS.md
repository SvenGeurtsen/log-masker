# Evaluatie

**Lees dit eerst.** Alle documenten zijn synthetisch en gemaakt door dezelfde ontwikkelaar als de regels. De cijfers zijn dus geen voorspelling voor echte klantlogs. Per document staan er meerdere vergelijkbare regels in, daarom is per document herbemonsterd voor het 95%-interval.

## Nulmeting op nieuwe bronnen

Gemeten vóórdat er voor deze bronnen iets was aangepast. Dit is de meest eerlijke schatting die we hebben. De set bevat CloudTrail, Okta, Office 365, Suricata, Postfix, Apache, auditd, DHCP, GlobalProtect, PowerShell, Zscaler, Kerberos en Nederlandse en Engelse tickets. 78 documenten, 769 gevoelige waarden (seed 9001).

| Maat | v11, zonder Python | v13, zonder Python | v13, alle modellen |
| --- | --- | --- | --- |
| Recall, waarde volledig verborgen | 65,5% (55,1 - 74,0) | 86,0% (81,0 - 91,3) | 89,2% (85,1 - 94,2) |
| Precision | 76,5% | 77,6% | 73,6% |
| F1 | 70,6% | 81,6% | 80,7% |
| Juiste type | 54,5% | 80,2% | 80,2% |
| Documenten zonder lek | 29,5% | 61,5% | 65,4% |

Bij v11 telt een afgebroken verwerking als niet gemaskeerd.

Dus: op een logbron die Log Masker niet kent, lekte ongeveer één op de drie documenten minstens één waarde. Controleer onbekende bronnen altijd handmatig.

## Na aanpassing

De gevonden gaten zijn daarna gedicht. Op dezelfde soorten documenten is de recall zonder Python 99,9% (168 documenten, seed 101). Dat cijfer bewaakt regressies en zegt niets over nieuwe bronnen.

## Zelf meten

```sh
node eval/generate.mjs 101 168 > documenten.jsonl
node eval/score.mjs documenten.jsonl --misses
node eval/score.mjs documenten.jsonl --python .
```

Elke regel in het bestand is een document: `{"id","source","lang","log","spans":[{"type","start","end"}]}`. Type `KEEP` markeert tekst die leesbaar moet blijven.

## Nodig voor een onafhankelijke meting

1. Iemand buiten de ontwikkeling verzamelt en bewaart de testset.
2. Twee mensen labelen onafhankelijk van elkaar en leggen verschillen voor aan een derde.
3. Klanten en logsjablonen staan niet in zowel de ontwikkelset als de testset.
4. Drempels liggen vast vóór de meting. Na gebruik voor een aanpassing is de set geen testset meer.

# Beveiliging

## Een probleem melden

Meld een lek of kwetsbaarheid niet in een openbaar issue. Gebruik **Security > Report a vulnerability** op GitHub, als dat voor deze repository aanstaat. Stuur alleen verzonnen voorbeelden mee, nooit echte logs, wachtwoorden of mappings.

Een gemiste gevoelige waarde is ook een beveiligingsprobleem. Vermeld de logbron en een verzonnen regel met hetzelfde patroon.

## Uitgangspunten

- Invoer is onbetrouwbaar. De app toont tekst nooit als HTML en een Content Security Policy staat alleen eigen scripts toe.
- De lokale server accepteert alleen verzoeken van de eigen pagina en luistert niet op het netwerk. Andere programma's op dezelfde computer vallen buiten die bescherming.
- Python-pakketten en modelbestanden worden op SHA-256 gecontroleerd.
- Mappings zijn versleuteld met AES-256-GCM. De sleutel komt uit je wachtzin met PBKDF2 (600.000 rondes). Een zwakke wachtzin blijft zwak.

## Ondersteunde versies

Alleen de nieuwste versie krijgt verbeteringen. Er is geen externe beveiligingstest uitgevoerd.

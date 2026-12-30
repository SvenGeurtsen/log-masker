# Installeren

## Alleen de browser

Open `Log-Masker.html` in Chrome, Edge, Firefox of Safari. Klaar. Deze vorm mist het model GLiNER, dat namen in lopende tekst vindt.

## Volledige versie

**Nodig:** Windows 10 of 11 (64-bit) of een Mac met Apple Silicon, Python 3.11 of 3.12, 3 GB schijfruimte en 4 GB vrij geheugen. Internet alleen tijdens de installatie.

1. Controleer de download. De uitkomst moet gelijk zijn aan de regel in `SHA256SUMS`.

   Windows:
   ```powershell
   Get-FileHash .\Log-Masker-v14.2.3-Windows.zip
   ```
   Mac:
   ```sh
   shasum -a 256 Log-Masker-v14.2.3-Mac.zip
   ```
2. Pak het zipbestand uit in een map waar je mag schrijven.
3. **Windows:** dubbelklik op `Start-Log-Masker.bat`. **Mac:** open Terminal in de map en typ `bash Start-Log-Masker.command`.
4. Kies de eerste keer Y. De browser opent zodra alles klaar is.

De pakketten zijn niet ondertekend. Windows of macOS kan daarom een waarschuwing tonen.

## Als iets niet lukt

| Melding | Doe dit |
| --- | --- |
| Install Python 3.11 or 3.12 | Installeer Python van python.org, inclusief de Python launcher |
| Incomplete setup | Start opnieuw. Wat al gedownload is, blijft bewaard |
| De app meldt dat het model niet beschikbaar is | Sluit het venster en start opnieuw. Verwijder anders de map `.venv` en installeer opnieuw |
| Download geblokkeerd | Sta `pypi.org`, `files.pythonhosted.org`, `download.pytorch.org`, `huggingface.co` en `*.hf.co` toe tijdens de installatie |

## Bijwerken en verwijderen

Pak een nieuwe versie uit in een nieuwe map. Verwijderen is de map weggooien. Bewaar eerst je mappings (`.lmmap`) als je die nog nodig hebt.

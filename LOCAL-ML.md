# Optional local name suggestions on Windows

This helper belongs to the original browser edition in the root of this repository. The current app in `app/` does not use it: there the local model is GLiNER, see [app/INSTALL.md](app/INSTALL.md).

The original page uses rules. This separate Python helper uses a pretrained spaCy model to
suggest people, organisations and locations. It does not train a model or run a server.
The model is loaded for each invocation and exits when the command finishes.

Use Python 3.11 in PowerShell in the repository folder. Installation requires internet access.

~~~powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install spacy
.\.venv\Scripts\python.exe -m spacy download nl_core_news_sm
New-Item -ItemType Directory -Force local-data
'Noor Jansen werkt bij Voorbeeld BV in Utrecht.' | Set-Content -Encoding utf8 .\local-data\example.txt
.\.venv\Scripts\python.exe .\suggest.py .\local-data\example.txt
~~~

For English, download en_core_web_sm instead and pass --model en_core_web_sm after the input path.
Use an approved UTF-8 text file up to 512 KiB. After installation, the helper reads the file locally.
Review the printed terms and paste selected lines under **Custom terms**. Mask the same text in the browser.

The helper prints up to 100 unique suggestions. The output contains original data and can remain in
terminal history or the clipboard. The model may miss unusual names and misread log syntax.
Use a trusted environment. Do not include real events in commits or bug reports.

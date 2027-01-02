# Installation

## Browser only

Open `Log-Masker.html` in a recent browser. That is all. This edition does not have the GLiNER model, which finds names in running text.

The tests run in Edge or Chrome. Firefox and Safari are not tested.

## Full version

**You need:** Windows 10 or 11 (64-bit) or a Mac with Apple Silicon, Python 3.11 or 3.12, 3 GB of disk space and 4 GB of free memory. Internet is only needed during the installation. The [command line](CLI.md) also needs Node.js 24.

The full version was only installed and started on Windows 11. The automated tests also pass on macOS, but the installation, the start script and GLiNER were never tried on a Mac. Windows 10 is not tested.

1. Check the download. The result has to equal the line in `SHA256SUMS`.

   Windows:
   ```powershell
   Get-FileHash .\Log-Masker-v14.2.4-Windows.zip
   ```
   Mac:
   ```sh
   shasum -a 256 Log-Masker-v14.2.4-Mac.zip
   ```
2. Unpack the ZIP in a folder where you may write.
3. **Windows:** double-click `Start-Log-Masker.bat`. **Mac:** open Terminal in the folder and type `bash Start-Log-Masker.command`.
4. Choose Y the first time. The installation downloads the packages and the model. The browser opens when everything is ready. With N the app starts without GLiNER.

The packages are not signed, so Windows or macOS can show a warning.

## Check that it works

1. The terminal prints `Ready engines ['GLiNER']`. Before it says so, the model has read a test sentence and found the name in it. `Ready engines []` means that GLiNER does not work.
2. The app shows **Local model ready** at the top.
3. Choose **Load sample** and **Analyze**, and finish the review. Under **What was processed**, "Read by GLiNER" shows the number of lines. Only this tells you that the model read your text.

## When something fails

| Message | What to do |
| --- | --- |
| Install Python 3.11 or 3.12 | Install Python from python.org, including the Python launcher |
| Incomplete setup or Setup incomplete | Start again. What was downloaded is kept |
| The app says that the model is unavailable | Close the window and start again. Otherwise remove the folder `.venv` and install again |
| A download is blocked | Allow `pypi.org`, `files.pythonhosted.org`, `download.pytorch.org`, `huggingface.co` and `*.hf.co` during the installation |

## Update and remove

Unpack a new version in a new folder. The models are downloaded again there. Mappings of v14.1 and later can still be used.

To remove Log Masker, delete the folder. First save the mappings (`.lmmap`) and project labels (`.lmcase`) that you still need.

# Offline verification

What was tested, how, and what it does not prove.

| | |
| --- | --- |
| Date | 2 January 2027 |
| Build | `Log-Masker-v14.2.3-Windows.zip`, SHA-256 `1bfebff8311ad5fc6a0711e4cbf3a47c2cd4a8d8e8a45ebf279d31ee3c6cbddb` |
| System | Windows 11 (10.0.26300), Edge 159.0.4402.78, Node.js 24.16.0, Python packages as in `requirements.lock` |
| Input | Two made-up lines: one with fields, one sentence with a person and an organization |
| Workflow | Load, analyze, review and mask. GLiNER read both lines and found the person |

## Results

| Run | Outside access | Requests seen |
| --- | --- | --- |
| Page opened as a file | Names outside `127.0.0.1` did not resolve | The page itself, and two scripts from memory (`blob:`) |
| Page through the local server, with GLiNER | Same. Python refused everything outside loopback | `GET /`, 2 times `GET /health`, 1 time `POST /scan`, all to `127.0.0.1`, and two scripts from memory |
| Command line with `--model required` | Node.js and Python refused everything outside loopback | 2 connections to `127.0.0.1` |
| Model server | Refused | It only opened ports on `127.0.0.1` and `::1` |

No request to an outside address was attempted in any run. Every run gave complete output.

## Method

- **Browser:** every request of the page was recorded through the developer interface of Edge. A rule in the browser kept all other names from resolving.
- **Node.js:** a module loaded before the program recorded and refused connections, name lookups and UDP.
- **Python:** an audit hook recorded and refused the same, including web requests.
- **Control:** each method first got a deliberate request to an outside address. All three refused it, and the log showed it for Node.js and Python. In the page the Content Security Policy stopped it before it became a request.

## What this does not prove

- Access was blocked inside the programs, not by a firewall of the system. Code outside Node.js and the audit events of Python, such as a native library that opens its own connection, would not be seen.
- Requests of Edge itself, such as updates, are not part of the page and were not recorded.
- Only this build, this workflow and this system were tested. Not macOS, not Linux, not the installer.

The installer does use the internet: PyPI, the PyTorch package index and Hugging Face. Run it before you go offline.

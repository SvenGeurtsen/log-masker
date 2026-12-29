"""Loopback-only inference and UI. No request logs or remote model lookups."""
import json
import os
import re
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).resolve().parent
os.chdir(BASE)
os.environ.update(HF_HUB_OFFLINE='1', TRANSFORMERS_OFFLINE='1',
                  HF_HUB_DISABLE_TELEMETRY='1', TOKENIZERS_PARALLELISM='false')
APP = BASE / 'Log-Masker.html'
LABELS = {'person': 'PERSON', 'organization': 'ORG', 'company': 'ORG', 'location': 'LOCATION'}
# Windows overlap, so a name on a border is complete in one of them.
STEP, WINDOW, BATCH = 256, 320, 8
MAX_LINES, MAX_BYTES = 64, 1024 * 1024
# Name -> function(list of texts) -> list of (start, end, type, score) lists.
engines = {}
lock = threading.Lock()


def load():
    try:
        import torch
        torch.set_num_threads(max(1, min(6, (os.cpu_count() or 2) // 2)))
        from gliner import GLiNER
        model = GLiNER.from_pretrained('models/gliner', local_files_only=True)
        model.eval()

        def contextual(texts):
            with torch.inference_mode():
                found = model.inference(texts, list(LABELS), threshold=.52, batch_size=BATCH)
            return [[(e['start'], e['end'], LABELS[e['label']], float(e['score'])) for e in row] for row in found]
        if contextual(['John Smith lives in London.'])[0]:
            engines['GLiNER'] = contextual
    except Exception as exc:
        print('GLiNER unavailable:', str(exc)[:200])
    print('Ready engines', list(engines), flush=True)


def units(s):
    """Length in JavaScript UTF-16 code units."""
    return len(s.encode('utf-16-le')) // 2


def scan(lines):
    """Return the findings of every line with UTF-16 offsets inside that line."""
    windows, hits, failed = {}, [[] for _ in lines], {}
    for number, line in enumerate(lines):
        for offset in range(0, len(line), STEP):
            windows.setdefault(line[offset:offset + WINDOW], []).append((number, offset))
    # Similar lengths share a batch, which avoids padding short lines to long ones.
    texts = sorted(filter(str.strip, windows), key=len)
    for name, engine in engines.items():
        try:
            for text, found in zip(texts, engine(texts) if texts else []):
                for a, b, kind, score in found:
                    if not (0 <= a < b <= len(text) and a < STEP):
                        continue
                    for number, offset in windows[text]:
                        start = units(lines[number][:offset + a])
                        hits[number].append(dict(type=kind, engine=name, score=score, detector='ner',
                                                 start=start, end=start + units(text[a:b])))
        except Exception as exc:
            # Report the error type only. Messages can quote log text.
            failed[name] = type(exc).__name__
            print('Engine stopped for this scan:', name, failed[name], flush=True)
    return dict(engines=[n for n in engines if n not in failed], hits=hits, failed=failed)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, data, kind='application/json'):
        self.send_response(200)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()
        self.wfile.write(data)

    def refuse(self, code, unread):
        """Reads what the client still sends and answers then. A connection that closes with
        unread data is reset, and Windows drops the answer that was on its way."""
        try:
            self.connection.settimeout(5)
            unread = min(unread, 8 * MAX_BYTES)
            while unread > 0:
                part = self.rfile.read(min(unread, 65536))
                if not part:
                    break
                unread -= len(part)
            self.send_error(code)
        except OSError:
            # The client is gone or too slow. There is nobody left to answer.
            self.close_connection = True

    def do_GET(self):
        if self.headers.get('Host') != self.server.host:
            return self.send_error(403)
        if self.path == '/':
            return self.reply(APP.read_bytes(), 'text/html; charset=utf-8')
        if self.path == '/health':
            return self.reply(json.dumps(list(engines)).encode())
        self.send_error(404)

    def do_POST(self):
        length = self.headers.get('Content-Length', '')
        unread = int(length) if length.isascii() and length.isdigit() and len(length) < 16 else 0
        if (self.path != '/scan' or self.headers.get('Host') != self.server.host
                or self.headers.get('Origin') != 'http://' + self.server.host
                or self.headers.get('X-Log-Masker') != '2'
                or self.headers.get_content_type() != 'application/json'):
            return self.refuse(403, unread)
        try:
            if not 0 < unread <= 8 * MAX_BYTES:
                raise ValueError()
            text, unread = self.rfile.read(unread), 0
            lines = json.loads(text)
            if (not isinstance(lines, list) or len(lines) > MAX_LINES
                    or not all(isinstance(s, str) and not re.search(r'[\r\n]', s) for s in lines)
                    or sum(len(s.encode()) for s in lines) > MAX_BYTES):
                raise ValueError()
            # Batches are small, so a cancelled request frees the lock within seconds.
            with lock:
                out = scan(lines)
            self.reply(json.dumps(out, allow_nan=False).encode())
        except (ValueError, TypeError, RecursionError):
            self.refuse(400, unread)
        except ConnectionError:
            pass


def serve(port=0):
    server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    server.host = '127.0.0.1:' + str(server.server_port)
    return server


if __name__ == '__main__':
    load()
    server = serve()
    print('Open', 'http://' + server.host, 'in your browser. Press Ctrl+C to stop.', flush=True)
    if '--no-browser' not in sys.argv:
        webbrowser.open('http://' + server.host)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()

import hashlib
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

folder = os.getcwd()
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import setup_models  # noqa: E402  Changes the working folder on import.
os.chdir(folder)

DATA = bytes(range(256)) * 20000


class Flaky(BaseHTTPRequestHandler):
    """Sends at most 1.5 MB per connection and then drops it."""
    ranges, asked, drop, missing = True, [], True, False

    def do_GET(self):
        kind = type(self)
        kind.asked.append(self.headers.get('Range'))
        if kind.missing:
            return self.send_error(404)
        start = int(self.headers['Range'][6:-1]) if self.headers.get('Range') and kind.ranges else 0
        if start >= len(DATA):
            return self.send_error(416)
        self.send_response(206 if start else 200)
        self.send_header('Content-Length', str(len(DATA) - start))
        self.end_headers()
        self.wfile.write(DATA[start:start + 1500000] if kind.drop else DATA[start:])

    def log_message(self, *args):
        pass


class SetupTest(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(('127.0.0.1', 0), Flaky)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f'http://127.0.0.1:{self.server.server_port}/model'
        self.folder = tempfile.TemporaryDirectory()
        self.part = Path(self.folder.name) / 'model.part'
        Flaky.ranges, Flaky.asked, Flaky.drop, Flaky.missing = True, [], True, False

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.folder.cleanup()

    def same(self):
        self.assertEqual(hashlib.sha256(self.part.read_bytes()).digest(), hashlib.sha256(DATA).digest())

    def test_continues_after_every_break(self):
        setup_models.fetch(self.url, self.part, wait=0)
        self.same()
        self.assertEqual(Flaky.asked[:2], [None, 'bytes=1500000-'])

    def test_starts_again_when_the_server_cannot_continue(self):
        self.part.write_bytes(b'old')
        Flaky.ranges = Flaky.drop = False
        setup_models.fetch(self.url, self.part, wait=0)
        self.same()

    def test_complete_file_is_not_downloaded_again(self):
        self.part.write_bytes(DATA)
        setup_models.fetch(self.url, self.part, wait=0)
        self.same()

    def test_stops_without_progress_or_on_a_permanent_error(self):
        Flaky.missing = True
        with self.assertRaises(OSError):
            setup_models.fetch(self.url, self.part, wait=0)
        self.assertEqual(len(Flaky.asked), 1)


if __name__ == '__main__':
    unittest.main()

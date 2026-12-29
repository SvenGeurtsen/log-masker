"""Server behaviour that does not need the downloaded models."""
import http.client
import json
import socket
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import server


def finds(word):
    def engine(texts):
        return [[(t.index(word), t.index(word) + len(word), 'PERSON', .9)] if word in t else [] for t in texts]
    return engine


class ScanTest(unittest.TestCase):
    def setUp(self):
        server.engines.clear()

    tearDown = setUp

    def found(self, lines):
        return [[line.encode('utf-16-le')[h['start'] * 2:h['end'] * 2].decode('utf-16-le') for h in hits]
                for line, hits in zip(lines, server.scan(lines)['hits'])]

    def test_offsets_count_utf16_units(self):
        server.engines['x'] = finds('Bob')
        self.assertEqual(self.found(['\U0001F600 Bob', 'none', 'Bob']), [['Bob'], [], ['Bob']])

    def test_name_on_a_window_border_is_found_once(self):
        server.engines['x'] = finds('Bobbie')
        for before in (200, 250, 253, 256, 300, 510, 515):
            with self.subTest(before=before):
                self.assertEqual(self.found(['.' * before + 'Bobbie' + '.' * 400]), [['Bobbie']])

    def test_failed_engine_is_reported_without_log_text(self):
        def broken(texts):
            raise RuntimeError('quoted ' + texts[0])
        server.engines['broken'] = broken
        out = server.scan(['secret-line'])
        self.assertEqual((out['failed'], out['engines']), ({'broken': 'RuntimeError'}, []))
        self.assertNotIn('secret-line', str(out))


class RequestTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.http = server.serve()
        threading.Thread(target=cls.http.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.http.shutdown()
        cls.http.server_close()

    def post(self, body, **headers):
        good = {'Origin': 'http://' + self.http.host, 'X-Log-Masker': '2', 'Content-Type': 'application/json'}
        good.update({k.replace('_', '-'): v for k, v in headers.items()})
        link = http.client.HTTPConnection(self.http.host, timeout=10)
        try:
            link.request('POST', '/scan', json.dumps(body), good)
            return link.getresponse().status
        finally:
            link.close()

    def test_only_the_local_page_may_scan(self):
        self.assertEqual(self.post(['ok']), 200)
        self.assertEqual(self.post(['ok'], Origin='http://evil.example'), 403)
        self.assertEqual(self.post(['ok'], Host='evil.example'), 403)
        self.assertEqual(self.post(['ok'], X_Log_Masker='1'), 403)
        self.assertEqual(self.post(['ok'], Content_Type='text/plain'), 403)

    def slow(self, body, size=None, **headers):
        """Sends the text after the headers, like a busy computer does."""
        good = {'Host': self.http.host, 'Origin': 'http://' + self.http.host, 'X-Log-Masker': '2',
                'Content-Type': 'application/json', 'Content-Length': str(size or len(body))}
        good.update({k.replace('_', '-'): v for k, v in headers.items()})
        with socket.create_connection(self.http.server_address, timeout=10) as link:
            link.sendall(('POST /scan HTTP/1.1\r\n' + ''.join(f'{k}: {v}\r\n' for k, v in good.items()) + '\r\n').encode())
            for part in (body[:len(body) // 2], body[len(body) // 2:]):
                time.sleep(.05)
                link.sendall(part)
            answer = b''
            while b'\r\n' not in answer:
                part = link.recv(4096)
                if not part:
                    break
                answer += part
        return int(answer.split()[1])

    def test_a_refused_request_gets_its_answer(self):
        # Closing a connection with unread text resets it. Windows then drops the answer
        # and the client sees error 10053 or 10054.
        body = json.dumps(['x' * 40000]).encode()
        for _ in range(5):
            self.assertEqual(self.slow(body, Origin='http://evil.example'), 403)
            self.assertEqual(self.slow(body, X_Log_Masker='1'), 403)
        self.assertEqual(self.slow(body), 200)
        self.assertEqual(self.slow(b'{"a": 1}'), 400)

    def test_limits(self):
        self.assertEqual(self.post(['x'] * 65), 400)
        self.assertEqual(self.post(['two\nlines']), 400)
        self.assertEqual(self.post({'a': 1}), 400)
        self.assertEqual(self.post(['x' * (server.MAX_BYTES + 1)]), 400)


if __name__ == '__main__':
    unittest.main()

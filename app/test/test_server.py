"""Server behaviour that does not need the downloaded models."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import server


class ScanTest(unittest.TestCase):
    def setUp(self):
        server.engines.clear()

    tearDown = setUp

    def test_offsets_count_utf16_units(self):
        server.engines['x'] = lambda s: [(s.index('Bob'), s.index('Bob') + 3, 'PERSON', .9)] if 'Bob' in s else []
        text = '\U0001F600 Bob\r\nBob'
        hits = server.scan([text])['hits'][0]
        raw = text.encode('utf-16-le')
        self.assertEqual([raw[h['start'] * 2:h['end'] * 2].decode('utf-16-le') for h in hits], ['Bob', 'Bob'])

    def test_failed_engine_is_reported_without_log_text(self):
        def broken(s):
            raise RuntimeError('quoted ' + s)
        server.engines['broken'] = broken
        out = server.scan(['secret-line'])
        self.assertEqual(out['failed'], {'broken': 'RuntimeError'})
        self.assertNotIn('secret-line', str(out))

    def test_window_limit_is_reported(self):
        server.engines['x'] = lambda s: []
        self.assertTrue(server.scan(['\n'.join(map(str, range(600)))])['partial'])


if __name__ == '__main__':
    unittest.main()

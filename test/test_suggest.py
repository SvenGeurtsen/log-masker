from types import SimpleNamespace
import unittest

from suggest import suggestions


def entity(text, label='PERSON'):
    return SimpleNamespace(text=text, label_=label)


class SuggestionsTest(unittest.TestCase):
    def test_select_and_trim(self):
        items = [entity(' Ada ', 'PER'), entity('Ada'), entity('Monday', 'DATE'),
                 entity('New\nYork', 'LOC'), entity('Example Group', 'ORG')]
        self.assertEqual(list(suggestions(items)), ['Ada', 'Example Group'])

    def test_bound(self):
        self.assertEqual(len(list(suggestions(entity(f'name {i}') for i in range(150)))), 100)

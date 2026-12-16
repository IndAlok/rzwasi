from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import scenes
from compare import Answer

TEXT = '''
    + f one
    f two => fl
    b
'''


class ScenesTest(unittest.TestCase):
    def rows(self, native, package, text=TEXT, patched=False):
        answers = lambda texts: [text if isinstance(text, Answer) else Answer(0, text) for text in texts]
        with TemporaryDirectory() as folder, patch.multiple(scenes, SCENES=[('a', text)], files=lambda _: {'words': b'one'}):
            engines = SimpleNamespace(folder=SimpleNamespace(name=folder), patched=patched, official=lambda *_: answers(native),
                                      with_status=lambda texts, *_: texts, browser=lambda *_, **__: answers(package))
            return [(row['cmd'], row['command'], row['status']) for row in scenes.compare(0, {'f', 'fl', 'b', '/R', '/x'}, engines, Path('a'), {})]

    def test_an_effect_counts_for_its_call(self):
        same = [b'', b'one\n', b'', b'one\ntwo\n', b'256\n']
        self.assertEqual(self.rows(same, same), [('f two => fl', 'f', 'equal'), ('b', 'b', 'equal')])

    def test_another_answer_or_effect_is_a_difference(self):
        self.assertEqual(self.rows([b'', b'one\n', b'', b'one\ntwo\n', b'256\n'], [b'', b'one\n', b'', b'one\n', b'255\n']),
                         [('f two => fl', 'f', 'different'), ('b', 'b', 'different')])

    def test_a_call_without_an_effect_is_a_mistake(self):
        with self.assertRaisesRegex(ValueError, 'shows nothing'):
            self.rows([b'', b'one\n', b'', b'one\n', b'256\n'], [b'', b'one\n', b'', b'one\n', b'256\n'])

    def test_a_search_that_found_some_may_end_well(self):
        outcome = lambda native, package, call='/R', **more: self.rows([native], [package], f'\n    {call}\n', **more)[0][2]
        self.assertEqual(outcome(Answer(2, b'ret'), Answer(0, b'ret')), 'expected')
        self.assertEqual(outcome(Answer(0, b'ret'), Answer(0, b'ret')), 'equal')
        for native, package in ((Answer(2, b'ret'), Answer(0, b'')), (Answer(2, b'ret'), Answer(0, b'nop; ret')), (Answer(2, b'ret'), Answer(1, b'ret')),
                                (Answer(1, b'ret'), Answer(0, b'ret')), (Answer(0, b'ret'), Answer(2, b'ret'))):
            with self.subTest(native=native, package=package):
                self.assertEqual(outcome(native, package), 'different')
        self.assertEqual(outcome(Answer(2, b'ret'), Answer(0, b'ret'), '/x'), 'different')
        self.assertEqual(outcome(Answer(2, b'ret'), Answer(0, b'ret'), patched=True), 'different')

    def test_every_scene_has_calls(self):
        for name, text in scenes.SCENES:
            self.assertTrue([call for call, _, prepares in scenes.parsed(text) if not prepares], name)

    def test_every_call_has_one_row(self):
        calls = [(name, call, question) for name, text in scenes.SCENES for call, question, prepares in scenes.parsed(text) if not prepares]
        self.assertEqual([call for call in set(calls) if calls.count(call) > 1], [])


if __name__ == '__main__':
    unittest.main()

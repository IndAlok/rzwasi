import contextlib
import gzip
import importlib
import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import plugins


class PluginQuestions(unittest.TestCase):
    def test_every_stated_cipher_is_undone(self):
        cases = list(plugins.stated())
        self.assertEqual(len({about for about, _, _ in cases}), len(cases))
        for (_, write, _), (about, _, plain) in zip(cases[::2], cases[1::2], strict=True):
            self.assertIn(' back, ', about)
            self.assertEqual(write[0], f'wx {plain} @ 0')

    def test_assemblers_get_their_own_instructions(self):
        catalog = {'x86.nz': dict(features='a____', bits=[16, 64]), 'x86.as': dict(features='a____', bits=[64]), 'arc': dict(features='_d___', bits=[32])}
        chosen = list(plugins.assemblers(catalog))
        self.assertEqual([each[:2] for each in chosen], [('x86.nz', '16 little'), ('x86.nz', '16 big'), ('x86.nz', '64 little'), ('x86.nz', '64 big')])
        cases = plugins.assembled(*chosen[2], 'mov eax, 1\ninvalid\nnop\nmov eax, 1\n')
        self.assertEqual([case.command for case in cases[1:]], ['pa "mov eax, 1"', 'pa "nop"'])
        self.assertIn('asm.arch=x86; e asm.assembler=x86.nz; e asm.bits=64; e cfg.bigendian=false', cases[0].command)
        self.assertEqual(plugins.assembled(*chosen[2], 'invalid\n'), [])

    def test_checksums_of_a_known_text(self):
        known = plugins.digests(b'abc')
        self.assertEqual((known['md5'], known['crc32'], known['adler32']), ('900150983cd24fb0d6963f7d28e17f72', '352441c2', '024d0127'))

    def test_names_are_broken_in_each_language(self):
        kinds = {(case.name, case.about) for case in plugins.names()}
        self.assertEqual(len(kinds), 4 * len(plugins.NAMES))
        self.assertTrue(all(len(max(plugins.long(language), key=len)) > 500 for language in plugins.NAMES))
        self.assertFalse([case for case in plugins.names() if case.command.count('"') != 2])

    def test_written_files_can_be_read(self):
        files = plugins.files()
        self.assertEqual(files, plugins.files())
        self.assertEqual(files['intel.hex'].splitlines()[0], b':10010000000102030405060708090A0B0C0D0E0F77')
        self.assertEqual(files['motorola.srec'].splitlines()[1], b'S1130100000102030405060708090A0B0C0D0E0F73')
        self.assertEqual(gzip.decompress(files['packed.gz']), plugins.INSIDE)
        self.assertEqual(zipfile.ZipFile(io.BytesIO(files['two.zip'])).read('two.bin'), plugins.INSIDE[::-1])
        self.assertTrue(all(name.split('://')[-1].split('//')[0] in files for _, name in plugins.SOURCES if '.' in name and name != 'missing.bin'))

    def test_only_names_at_bytes_that_are_no_text_may_be_kept(self):
        os.environ.setdefault('DRIVER', 'none')
        programs = importlib.import_module('test-programs')
        raw = b'plain' + b'" \xff' + b'caf\xc3\xa9' + b'\xc2\x85'
        listed = 'paddr      vaddr      len size section type string\n' + ''.join(
            f'0x{at:08x} 0x{at + 0x1000:08x}  {size}   {size} .data utf8 text\n' for at, size in ((0, 5), (5, 3), (8, 5), (13, 2)))
        row = lambda at: f'0x{at + 0x1000:08x} 4 obj.at_{at}'
        theirs = [row(0x40)]
        self.assertEqual(programs.without_kept(raw, listed, theirs, [row(5), row(13), *theirs]), theirs)
        for wrong in 0, 8, 0x50:
            self.assertEqual(programs.without_kept(raw, listed, theirs, [row(wrong), *theirs]), [row(wrong), *theirs])

    def test_a_decompiled_text_is_right_only_when_it_is_the_recorded_one(self):
        os.environ.setdefault('DRIVER', 'none')
        side = importlib.import_module('test-ghidra')
        native, ours = [('0', ''), ('0', 'call(0);'), ('0', 'same')], [('0', ''), ('0', 'call(name);'), ('0', 'same')]
        steps = ['aaa', 'pdg @ 1', 'pdg @ 2']
        with tempfile.TemporaryDirectory() as folder:
            out, register = Path(folder), Path(folder, 'expected.json')

            def compare(known, answers=ours):
                said = io.StringIO()
                with patch.object(side, 'native', lambda *_: (native, '', 0)), patch.object(side, 'wasm', lambda *_: (answers, '', 0)), contextlib.redirect_stdout(said):
                    return side.compare('a.o', 'a.o', steps, out, known=known), said.getvalue()

            def record():
                with contextlib.redirect_stdout(io.StringIO()):
                    problem = side.record('ghidra', out, register)
                return problem, json.loads(register.read_text())['reason']['answers']

            register.write_text(json.dumps({'reason': {'answers': {}}}))
            self.assertEqual(compare({})[0], 1)
            problem, answers = record()
            self.assertIn('a.o', problem)
            self.assertEqual(answers, {})
            register.write_text(json.dumps({'reason': {'answers': {'ghidra': {'a.o': {}}}}}))
            problem, answers = record()
            self.assertIsNone(problem)
            known = answers['ghidra']['a.o']['aaa']
            self.assertEqual(list(known), ['pdg @ 1'])
            self.assertEqual(compare(known)[0], 0)
            self.assertEqual(compare({'pdg @ 1': '0' * 64})[0], 1)
            self.assertEqual(compare(known, [ours[0], ('1', ours[1][1]), ours[2]])[0], 1)
            different, said = compare(known, native)
            self.assertEqual(different, 1)
            self.assertIn('no difference for the recorded answer to pdg @ 1', said)
            self.assertEqual(compare(known, ours[:1])[0], 2)
            self.assertEqual(compare(known, [*ours[:2], ('no answer', '')])[0], 1)
            self.assertIn('no answer', record()[0])


if __name__ == '__main__':
    unittest.main()

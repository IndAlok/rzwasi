import gzip
import io
import unittest
import zipfile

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


if __name__ == '__main__':
    unittest.main()

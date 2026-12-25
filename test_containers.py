"""Verify the reference payloads independently of the browser picker."""
from pathlib import Path
from struct import pack, pack_into, unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from containers import generate
import debug_files


class ContainerTests(unittest.TestCase):
    def test_members_and_alignment(self):
        with TemporaryDirectory() as folder:
            fixtures = Path(folder)
            output = fixtures / 'containers'
            for name in ['tiny', 'elf32']:
                (fixtures / name).write_bytes(name.encode())
            high = bytearray(64)
            high[:6] = b'\x7fELF\x02\x01'
            pack_into('<H', high, 18, 62)
            pack_into('<Q', high, 24, 0xffff800000001000)
            (fixtures / 'high.elf').write_bytes(high)
            arm = bytes.fromhex('cffaedfe0c00000100000000') + bytes(4099)
            intel = bytes.fromhex('cffaedfe0700000103000000') + bytes(33)
            (fixtures / 'mac.o').write_bytes(arm)
            with (patch('containers.objects', side_effect=lambda root, _: (root / 'intel.o').write_bytes(intel)),
                  patch('containers.debug_companions')):
                generate(fixtures, output)
            self.assertEqual((output / 'high.elf').read_bytes(), high)
            for name in ['tiny', 'elf32']:
                self.assertEqual(check_output(['ar', 'p', output / 'samples.a', name]), name.encode())
            data = (output / 'universal').read_bytes()
            self.assertEqual(unpack_from('>II', data), (0xcafebabe, 2))
            for i, payload in enumerate((arm, intel)):
                cpu, subtype, offset, size, shift = unpack_from('>5I', data, 8 + 20 * i)
                self.assertEqual((cpu, subtype), unpack_from('<II', payload, 4))
                self.assertEqual(offset % (1 << shift), 0)
                self.assertEqual(data[offset:offset+size], payload)

    def test_debug_files_name_their_program(self):
        with TemporaryDirectory() as folder:
            output = Path(folder)
            debug_files.generate(output)
            program, pdb, apple, dsym = [(output / name).read_bytes() for name in ('point.exe', 'point.pdb', 'point.macho', 'point.dsym')]
            at = program.index(b'RSDS')
            self.assertEqual(program[at + 24:].split(b'\0')[0], rb'C:\build\point.pdb')
            self.assertIn(program[at + 4:at + 20], pdb)
            uuid = apple[apple.index(pack('<II', 0x1b, 24)) + 8:][:16]
            self.assertIn(pack('<II', 0x1b, 24) + uuid, dsym)
            self.assertNotIn(b'_area', apple)
            self.assertIn(b'_area', dsym)

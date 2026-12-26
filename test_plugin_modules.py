import unittest

from plugin_modules import forwarders, Module, table


def sized(data):
    return bytes([len(data)]) + data


def name(text):
    return sized(text.encode())


# an object with a function `own` of its own that calls `other(int, long long) -> double`, and an object `kept`.
OBJECT = b'\0asm\1\0\0\0' + b''.join(bytes([kind]) + sized(body) for kind, body in (
    (1, b'\1\x60' + sized(b'\x7f\x7e') + sized(b'\x7c')),
    (2, b'\2' + name('env') + name('__linear_memory') + b'\2\0\0' + name('env') + name('other') + b'\0\0'),
    (0, name('linking') + b'\2\x08' + sized(b'\4' + b'\0\0\1' + name('own') + b'\0\x10\0' + b'\1\0' + name('kept') + b'\0\0\4' + b'\0\4\2' + name('hidden'))),
))


class PluginModules(unittest.TestCase):
    def test_names_of_an_object(self):
        module = Module(OBJECT)
        self.assertEqual(module.needs, {'other': ((0x7f, 0x7e), (0x7c,))})
        self.assertEqual(module.defines, {'own': True, 'kept': False})

    def test_a_call_into_a_file(self):
        text = forwarders('large', Module(OBJECT).needs)
        self.assertIn('double other(int a0, long long a1) {', text)
        self.assertIn('rzweb_later("large", "other")', text)
        self.assertIn('\treturn real(a0, a1);', text)
        self.assertIn('void stop(void) {', forwarders('large', {'stop': ((), ())}))

    def test_offered_names(self):
        text = table(Module(OBJECT).defines)
        self.assertIn('extern void own(void);\nextern char kept[];', text)
        self.assertIn('\t(void *)own,\n\tkept,\n', text)


if __name__ == '__main__':
    unittest.main()

import tempfile, unittest
from pathlib import Path
from asphalt3.e32_inspect import inspect

class E32Tests(unittest.TestCase):
    def test_recognizes_e32_signature(self):
        data=bytearray(0x9c)
        data[0x10:0x14]=b'EPOC'
        data[0x00:0x04]=(0x1000007a).to_bytes(4,'little')
        data[0x08:0x0c]=(0x2000afe3).to_bytes(4,'little')
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'sample.exe'; p.write_bytes(data)
            result=inspect(p)
            self.assertEqual(result['signature'],'EPOC')
            self.assertEqual(result['header_fields']['uid1'],0x1000007a)
    def test_rejects_non_e32(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'not.exe'; p.write_bytes(b'not an E32')
            with self.assertRaises(ValueError): inspect(p)

if __name__ == '__main__': unittest.main()

import struct, tempfile, unittest
from pathlib import Path
from asphalt3.bar import parse, safe_relpath

class BarTests(unittest.TestCase):
    def test_minimal_archive(self):
        name=b'folder/test.bin\\0'; index=name+b'\\x80'+(0).to_bytes(3,'big')
        payload=b'ABCD'; blob=struct.pack('<II',len(index),len(payload))+index+payload
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'test.bar'; p.write_bytes(blob)
            data,start,size,entries=parse(p)
            self.assertEqual((start,size), (8+len(index),4))
            self.assertEqual(entries,[('folder/test.bin',0x80,0)])
            self.assertEqual(data[start:start+size],payload)
    def test_rejects_parent_path(self):
        self.assertNotIn('..', safe_relpath('../escape.bin').split('/'))
    def test_rejects_bad_length(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'bad.bar'; p.write_bytes(struct.pack('<II',0,1))
            with self.assertRaises(ValueError): parse(p)

if __name__ == '__main__': unittest.main()

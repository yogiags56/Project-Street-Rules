import unittest
from pathlib import Path

from stage4dl_analysis import analyze
import os
EXE_RAW = os.environ.get('ASPHALT3_EXE')
EXE = Path(EXE_RAW) if EXE_RAW else None
@unittest.skipUnless(EXE is not None and EXE.is_file(), "requires original asphalt3.exe via ASPHALT3_EXE")
class Stage4D3LTests(unittest.TestCase):
    def test_original_binary_identity_and_fingerprints(self):
        r=analyze(EXE)
        self.assertTrue(r['checks']['instruction_fingerprints_match'])
        self.assertTrue(r['checks']['rtti_chain_valid'])
    def test_twelve_bar_archive_names(self):
        r=analyze(EXE)
        self.assertTrue(r['checks']['archive_names_match'])
        self.assertEqual(len(r['archive_names']),12)
    def test_manager_primary_vtable_rtti(self):
        r=analyze(EXE)
        self.assertTrue(r['checks']['archive_vtable_typeinfo_matches'])

if __name__=='__main__': unittest.main(verbosity=2)

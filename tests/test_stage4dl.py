import os, unittest
from pathlib import Path
from stage4dl_analysis import analyze
EXE=os.environ.get("ASPHALT3_EXE")
@unittest.skipUnless(EXE and Path(EXE).is_file(),"requires original asphalt3.exe via ASPHALT3_EXE")
class Stage4D3LTests(unittest.TestCase):
 def test_binary_and_fingerprints(self):
  r=analyze(EXE); self.assertTrue(r["checks"]["instruction_fingerprints_match"]); self.assertTrue(r["checks"]["rtti_chain_valid"])
 def test_twelve_archive_names(self):
  r=analyze(EXE); self.assertTrue(r["checks"]["archive_names_match"]); self.assertEqual(len(r["archive_names"]),12)
 def test_manager_vtable_rtti(self):
  r=analyze(EXE); self.assertTrue(r["checks"]["archive_vtable_typeinfo_matches"])
if __name__=="__main__": unittest.main()
import os, unittest
from pathlib import Path
from stage4dm_archive_entry_layout import analyze, WORDS, CALLS
EXE=os.environ.get("ASPHALT3_EXE")
@unittest.skipUnless(EXE and Path(EXE).is_file(),"requires original asphalt3.exe via ASPHALT3_EXE")
class Stage4D3MTests(unittest.TestCase):
 def test_instruction_fingerprints(self):
  r=analyze(EXE); self.assertEqual(len(r["instruction_fingerprints"]),len(WORDS)); self.assertTrue(r["checks"]["all_instruction_fingerprints_match"])
 def test_direct_call_targets(self):
  r=analyze(EXE); self.assertEqual(len(r["direct_call_targets"]),len(CALLS)); self.assertTrue(r["checks"]["all_direct_call_targets_match"])
 def test_32_byte_entry_layout(self):
  r=analyze(EXE); self.assertEqual(r["entry_size_bytes"],32)
  self.assertEqual([x["offset"] for x in r["entry_fields"]],["0x00","0x04","0x08","0x0C","0x10","0x14","0x18","0x1C"])
if __name__=="__main__": unittest.main()
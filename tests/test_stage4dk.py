import os, unittest
from pathlib import Path
from asphalt3_stage4dk import analyze, INSTRUCTION_FINGERPRINTS, LITERAL_FINGERPRINTS, RTTI_FINGERPRINTS
EXE=os.environ.get("ASPHALT3_EXE")
@unittest.skipUnless(EXE and Path(EXE).is_file(),"requires original asphalt3.exe")
class Stage4D3KTests(unittest.TestCase):
 def test_all_fingerprints(self):
  r=analyze(EXE)
  self.assertEqual(r["fingerprint_count"],len(INSTRUCTION_FINGERPRINTS)+len(LITERAL_FINGERPRINTS)+len(RTTI_FINGERPRINTS))
  self.assertTrue(r["all_fingerprints_match"])
 def test_original_identity(self):
  r=analyze(EXE); self.assertEqual(r["sha256"],r["expected_sha256"]); self.assertEqual(r["file_size"],1505312)
if __name__=="__main__": unittest.main()
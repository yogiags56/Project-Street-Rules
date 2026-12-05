import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "recovered"))
from stage4dn_tree_lifecycle_audit import analyze, WORDS, CALLS

EXE_RAW = os.environ.get("ASPHALT3_EXE")
EXE = Path(EXE_RAW) if EXE_RAW else None

@unittest.skipUnless(EXE is not None and EXE.is_file(),
                     "requires original asphalt3.exe via ASPHALT3_EXE")
class Stage4D3NTreeLifecycleTests(unittest.TestCase):
    def test_lifecycle_instruction_fingerprints(self):
        result = analyze(EXE)
        self.assertEqual(result["checks"]["fingerprints_passed"], len(WORDS))
        self.assertEqual(result["checks"]["fingerprints_total"], len(WORDS))

    def test_lifecycle_call_targets(self):
        result = analyze(EXE)
        self.assertEqual(result["checks"]["call_targets_passed"], len(CALLS))
        self.assertEqual(result["checks"]["call_targets_total"], len(CALLS))

    def test_all_lifecycle_checks_pass(self):
        self.assertTrue(analyze(EXE)["checks"]["all_pass"])

if __name__ == "__main__":
    unittest.main(verbosity=2)

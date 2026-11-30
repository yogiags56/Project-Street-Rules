import os
import unittest
from pathlib import Path
from stage4dn_helper_trace import analyze, WORDS, CALLS, IMPORTS

EXE_RAW = os.environ.get("ASPHALT3_EXE")
EXE = Path(EXE_RAW) if EXE_RAW else None

@unittest.skipUnless(EXE is not None and EXE.is_file(), "requires original asphalt3.exe via ASPHALT3_EXE")
class Stage4D3NTests(unittest.TestCase):
    def test_instruction_fingerprints(self):
        result = analyze(EXE)
        self.assertEqual(len(result["instruction_fingerprints"]), len(WORDS))
        self.assertTrue(result["checks"]["all_instruction_fingerprints_match"])

    def test_direct_call_targets(self):
        result = analyze(EXE)
        self.assertEqual(len(result["direct_call_targets"]), len(CALLS))
        self.assertTrue(result["checks"]["all_direct_call_targets_match"])

    def test_import_thunks_and_ordinals(self):
        result = analyze(EXE)
        self.assertEqual(len(result["import_thunks"]), len(IMPORTS))
        self.assertTrue(result["checks"]["all_import_veneers_match"])
        self.assertTrue(result["checks"]["all_import_ordinals_match"])

if __name__ == "__main__": unittest.main()

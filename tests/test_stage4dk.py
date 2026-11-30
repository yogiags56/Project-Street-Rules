import os
import unittest
from pathlib import Path

from asphalt3_stage4dk import analyze, INSTRUCTION_FINGERPRINTS, LITERAL_FINGERPRINTS, RTTI_FINGERPRINTS

EXE = os.environ.get("ASPHALT3_EXE")

@unittest.skipUnless(EXE and Path(EXE).is_file(), "requires original asphalt3.exe")
class Stage4D3KOriginalExecutableTests(unittest.TestCase):
    def test_all_instruction_and_literal_fingerprints(self):
        result = analyze(EXE)
        self.assertEqual(result["fingerprint_count"], len(INSTRUCTION_FINGERPRINTS) + len(LITERAL_FINGERPRINTS) + len(RTTI_FINGERPRINTS))
        self.assertTrue(result["all_fingerprints_match"])

    def test_exact_original_executable_identity(self):
        result = analyze(EXE)
        self.assertEqual(result["sha256"], result["expected_sha256"])
        self.assertEqual(result["file_size"], 1_505_312)

if __name__ == "__main__": unittest.main()

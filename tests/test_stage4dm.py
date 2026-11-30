import os
import unittest
from pathlib import Path
from stage4dm_archive_entry_layout import analyze, WORDS, CALLS

EXE_RAW = os.environ.get("ASPHALT3_EXE")
EXE = Path(EXE_RAW) if EXE_RAW else None

@unittest.skipUnless(EXE is not None and EXE.is_file(), "requires original asphalt3.exe via ASPHALT3_EXE")
class Stage4D3MTests(unittest.TestCase):
    def test_original_executable_fingerprints(self):
        result = analyze(EXE)
        self.assertEqual(len(result["instruction_fingerprints"]), len(WORDS))
        self.assertTrue(result["checks"]["all_instruction_fingerprints_match"])

    def test_direct_call_targets(self):
        result = analyze(EXE)
        self.assertEqual(len(result["direct_call_targets"]), len(CALLS))
        self.assertTrue(result["checks"]["all_direct_call_targets_match"])

    def test_32_byte_entry_layout(self):
        result = analyze(EXE)
        self.assertEqual(result["entry_size_bytes"], 32)
        self.assertEqual([x["offset"] for x in result["entry_fields"]], ["0x00","0x04","0x08","0x0C","0x10","0x14","0x18","0x1C"])

if __name__ == "__main__": unittest.main(verbosity=2)

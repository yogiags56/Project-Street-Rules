import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEARCH_ROOTS = [ROOT / "src", ROOT / "tools"]

class RecoveredSourceSyntaxTests(unittest.TestCase):
    def test_all_recovered_python_sources_parse(self):
        files = sorted(p for base in SEARCH_ROOTS for p in base.rglob("*.py"))
        self.assertGreaterEqual(len(files), 10)
        for path in files:
            with self.subTest(path=str(path.relative_to(ROOT))):
                ast.parse(path.read_text(encoding="utf-8"), filename=str(path))

if __name__ == "__main__": unittest.main(verbosity=2)

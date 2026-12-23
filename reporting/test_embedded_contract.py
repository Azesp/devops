import re
import unittest
from pathlib import Path

class EmbeddedContractTests(unittest.TestCase):
    def test_parity(self):
        root = Path(__file__).resolve().parent.parent
        workflow = (root / ".github/workflows/consolidated-report.yml").read_text()
        matches = re.findall(r"^          cat > (reporting/[^ ]+) <<'AZESP_PAYLOAD'\n(.*?)^          AZESP_PAYLOAD$", workflow, re.M | re.S)
        expected = {"reporting/details.py", "reporting/consolidate.py", "reporting/validate_report.py", "reporting/schemas/report-v1.schema.json", "reporting/requirements.txt"}
        self.assertEqual(len(matches), len(expected))
        self.assertEqual({path for path, _ in matches}, expected)
        for path, body in matches:
            actual = "\n".join(line[10:] for line in body.splitlines()) + "\n"
            self.assertEqual(actual, (root / path).read_text().rstrip() + "\n", path)

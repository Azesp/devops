import copy
import json
import tempfile
import unittest
from pathlib import Path
from validate_report import validate

class ReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.report = json.loads((Path(__file__).parent / "examples/dbdeploy.json").read_text())

    def check(self, report):
        path = self.root / "report.json"
        path.write_text(json.dumps(report))
        return validate(path)

    def test_valid(self):
        self.assertEqual(self.check(self.report), self.report)

    def test_invalid_counts(self):
        self.report["summary"]["total"] += 1
        with self.assertRaises(ValueError):
            self.check(self.report)

    def test_invalid_gate(self):
        self.report["status"] = "failed"
        with self.assertRaises(ValueError):
            self.check(self.report)

    def test_missing_artifact(self):
        self.report["artifacts"] = [{"type": "html", "path": "missing.html"}]
        with self.assertRaises(ValueError):
            self.check(self.report)

    def test_traversal(self):
        from jsonschema import ValidationError
        self.report["artifacts"] = [{"type": "html", "path": "../outside.html"}]
        with self.assertRaises(ValidationError):
            self.check(self.report)

    def test_existing_artifact(self):
        (self.root / "report.html").write_text("example")
        self.report["artifacts"] = [{"type": "html", "path": "report.html"}]
        self.check(self.report)

if __name__ == "__main__":
    unittest.main()

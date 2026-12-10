import json
import tempfile
import unittest
from pathlib import Path
from consolidate import aggregate, render

class ConsolidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.fixture = json.loads((Path(__file__).parent / "examples/dbdeploy.json").read_text())

    def write(self, folder, category, passed=True):
        report = dict(self.fixture, category=category, status="passed" if passed else "failed", qualityGate={"passed": passed})
        path = self.root / folder
        path.mkdir()
        (path / "report.json").write_text(json.dumps(report))

    def test_success(self):
        self.write("a", "dbdeploy")
        self.write("b", "api-tester")
        result = aggregate(self.root, ["dbdeploy", "api-tester"])
        self.assertTrue(result["passed"])
        self.assertIn("PASS", render(result))

    def test_missing(self):
        self.write("a", "dbdeploy")
        result = aggregate(self.root, ["dbdeploy", "api-tester"])
        self.assertFalse(result["passed"])
        self.assertEqual(result["missing"], ["api-tester"])

    def test_failed_gate(self):
        self.write("a", "dbdeploy", False)
        self.assertFalse(aggregate(self.root, ["dbdeploy"])["passed"])

    def test_duplicate(self):
        self.write("a", "dbdeploy")
        self.write("b", "dbdeploy")
        with self.assertRaises(ValueError):
            aggregate(self.root, ["dbdeploy"])

    def test_empty(self):
        self.assertFalse(aggregate(self.root, ["dbdeploy"])["passed"])

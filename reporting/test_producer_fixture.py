import json
import tempfile
import unittest
from pathlib import Path

from consolidate import aggregate, render
from producer_fixture import build_fixture
from validate_report import validate


MARKER = "SYNTHETIC_PRIVATE_VALUE"
EXPECTED = ["api", "database"]


def event(code):
    return dict(code=code, durationMs=7, message=MARKER, headers={"Authorization": MARKER},
                payload={"body": MARKER}, connectionString=MARKER, sql=MARKER,
                error=MARKER, artifacts=[{"path": MARKER}], qualityGate={"passed": True})


class ProducerContractTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)

    def write(self, category, *codes):
        report = build_fixture(category, [event(code) for code in codes])
        path = self.root / category / "report.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(report), encoding="utf-8")
        self.assertNotIn(MARKER, path.read_text())
        self.assertEqual(validate(path), report)
        return report

    def combined(self, passed):
        result = aggregate(self.root, EXPECTED)
        self.assertIs(result["passed"], passed)
        self.assertNotIn(MARKER, json.dumps(result))
        self.assertNotIn(MARKER, render(result))
        return result

    def test_missing_skipped_and_recovery(self):
        self.write("database", "DRY_RUN_CLEAN")
        self.assertEqual(self.combined(False)["missing"], ["api"])
        self.write("api", "ASSERT_OK", "SKIPPED")
        skipped = self.combined(False)
        self.assertEqual(skipped["missing"], [])
        api = next(r for r in skipped["reports"] if r["category"] == "api")
        self.assertEqual((api["status"], api["summary"]["skipped"]), ("skipped", 1))
        self.write("api", "ASSERT_OK", "CONTRACT_OK", "LATENCY_OK")
        clean = self.combined(True)
        self.write("database", "DRIFT")
        self.combined(False)
        self.write("database", "DRY_RUN_CLEAN")
        self.assertEqual(clean, self.combined(True))

    def test_failed_outcomes_cannot_be_overridden_by_producer_gate(self):
        self.write("database", "MIGRATION_OK")
        self.write("api", "ASSERT_OK")
        for category, good, failures in (
            ("api", "ASSERT_OK", ("MUTED_FAILURE", "REBASE_PENDING", "ASSERT_FAILED",
                                  "LATENCY_EXCEEDED", "CONTRACT_FAILED")),
            ("database", "RECOVERY_VERIFIED", ("DRIFT", "BREAKING_CHANGE", "MIGRATION_FAILED",
                                              "ROLLBACK", "OVERRIDE_UNREVIEWED", "RECOVERY_PENDING")),
        ):
            for bad in failures:
                with self.subTest(category=category, outcome=bad):
                    report = self.write(category, bad, good)
                    self.assertEqual(report["status"], "failed")
                    self.assertEqual(report["durationMs"], 14)
                    self.assertEqual(report["summary"], dict(total=2, passed=1, failed=1,
                                                             skipped=0, warnings=0))
                    self.assertEqual(report["findings"][0]["code"], bad)
                    self.assertFalse(report["qualityGate"]["passed"])
                    self.combined(False)
                    self.write(category, good)
                    self.combined(True)

    def test_incomplete_run_dominates_failure_and_skip(self):
        for category, failure in (("api", "ASSERT_FAILED"), ("database", "ROLLBACK")):
            for code in ("CANCELLED", "TOOL_ERROR"):
                report = self.write(category, failure, code, "SKIPPED")
                self.assertEqual(report["status"], "error")
                self.assertEqual(report["summary"]["failed"], 2)
                self.assertFalse(report["qualityGate"]["passed"])

    def test_malformed_or_foreign_inputs_do_not_echo_raw_text(self):
        for inputs in (None, [], [None], [{}], [event(MARKER)], [event("DRIFT")],
                       [dict(code="ASSERT_OK")], [event("ASSERT_OK") | {"durationMs": True}],
                       [event("ASSERT_OK") | {"durationMs": -1}]):
            with self.assertRaises(ValueError) as error:
                build_fixture("api", inputs)
            self.assertNotIn(MARKER, str(error.exception))
        with self.assertRaises(ValueError):
            build_fixture("database", [event("ASSERT_OK")])
        with self.assertRaises(ValueError):
            build_fixture("other", [event("SKIPPED")])

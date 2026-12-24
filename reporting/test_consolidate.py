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


class KnowledgeContractTests(unittest.TestCase):
    def setUp(self):
        from consolidate import KNOWLEDGE_RULES
        from unittest.mock import patch
        import os
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        env = patch.dict(os.environ, REQUIRE_DETAILS="true", GITHUB_REPOSITORY="Azesp/example",
                         GITHUB_REF="refs/pull/1/merge", GITHUB_EVENT_NAME="pull_request",
                         PR_HEAD="b"*40, GITHUB_SHA="a"*40, GITHUB_RUN_ID="10", GITHUB_RUN_ATTEMPT="1")
        env.start()
        self.addCleanup(env.stop)
        stamp = "2026-01-01T00:00:00+00:00"
        roles = ("fixtures", "repository")
        self.data = dict(repository="Azesp/example", ref="refs/pull/1/merge", event="pull_request",
                         sha="a"*40, prHeadSha="b"*40, runId="10", attempt="1", durationMs=100,
                         startedUtc=stamp, endedUtc="2026-01-01T00:00:00.100Z", validatorRevision="fec8303fa77b1083440b300e3a828627bc8f77b2",
                         runnerOS="Linux", architecture="X64", python="3.12.0",
                         omissions={"validatorOutput":"withheld"},
                         rules=[dict(id=k, outcome="passed") for k in sorted(KNOWLEDGE_RULES)],
                         checks={name:"success" for name in roles},
                         phases={name:dict(exitCode=0, durationMs=20, outcome="success",
                                           startedUtc=f"2026-01-01T00:00:00.0{i}0Z",
                                           endedUtc=f"2026-01-01T00:00:00.0{i+2}0Z",
                                           command=["python3", "-I", ".knowledge-validator/scripts/validate-project-knowledge.py",
                                                    "--test" if name == "fixtures" else "."],
                                           configuration="isolated-offline") for i, name in zip((1,5), roles)})
        self.report = json.loads((Path(__file__).parent / "examples/dbdeploy.json").read_text())
        self.report.update(category="knowledge", runId="10",
                           artifacts=[dict(type="json", path="knowledge-details.json")])
        self.report["summary"].update(total=len(KNOWLEDGE_RULES), passed=len(KNOWLEDGE_RULES))

    def collect(self):
        (self.root / "report.json").write_text(json.dumps(self.report))
        (self.root / "knowledge-details.json").write_text(json.dumps(self.data))
        return aggregate(self.root, ["knowledge"])

    def test_bound(self):
        result = self.collect()
        self.assertTrue(result["passed"])
        self.assertIn("reports/knowledge/knowledge-details.json", render(result))

    def test_stale(self):
        for key in ("repository", "sha", "ref", "prHeadSha", "event", "runId", "attempt", "durationMs"):
            original = self.data[key]
            self.data[key] = "stale"
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.collect()
            self.data[key] = original

    def test_undeclared(self):
        self.report["artifacts"] = []
        with self.assertRaises(ValueError):
            self.collect()

    def test_missing_rule_even_with_adjusted_counts(self):
        self.data["rules"].pop()
        self.report["summary"].update(total=len(self.data["rules"]), passed=len(self.data["rules"]))
        with self.assertRaises(ValueError):
            self.collect()

    def test_phase_exit(self):
        self.data["phases"]["repository"]["exitCode"] = 1
        with self.assertRaises(ValueError):
            self.collect()

    def test_duplicate(self):
        self.data["rules"][0] = self.data["rules"][1]
        with self.assertRaises(ValueError):
            self.collect()

    def test_unavailable(self):
        self.data["rules"][0]["outcome"] = "unavailable"
        with self.assertRaises(ValueError):
            self.collect()

    def test_validator_revision(self):
        for revision in ("0"*40, "d"*40, None, "bad"):
            self.data["validatorRevision"] = revision
            with self.assertRaises(ValueError):
                self.collect()
        del self.data["validatorRevision"]
        with self.assertRaises(ValueError):
            self.collect()

    def test_additive_rule(self):
        self.data["rules"].append(dict(id="future", outcome="passed"))
        for key in ("total","passed"):
            self.report["summary"][key] += 1
        self.assertTrue(self.collect()["passed"])

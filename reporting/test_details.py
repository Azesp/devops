import json
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

from details import build_events, clean, coverage_rows, milliseconds, render
from embed_details import embed


class Details(unittest.TestCase):
    def test_payload_parity(self):
        for path in [*Path(".github/workflows").glob("dotnet-*.yml"), Path("actions/dotnet-build/action.yml")]:
            text = path.read_text()
            self.assertEqual(text, embed(text, 8 if path.name == "action.yml" else 10))

    def test_duration(self):
        self.assertEqual(milliseconds("00:00:01.2345678"), 1234.5678)
        self.assertIsNone(milliseconds(None))
        with self.assertRaises(ValueError):
            milliseconds("00:60:00")

    def test_redaction(self):
        identifier = "cb613f42-456c-0e89-0970-714b1d73e138"
        self.assertEqual(clean(identifier), identifier)
        self.assertEqual(clean("Authorization: Bearer hidden"), "[withheld]")

    def test_parallel_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"events"
            events = [dict(kind="project", project=p, durationMs=ms, success=True)
                      for p, ms in [("A.csproj",123), ("B.csproj",142)]]
            events.append(dict(kind="finish", success=True, pending=0))
            path.write_text("\n".join(map(json.dumps,events)))
            projects, _ = build_events(path, True)
            self.assertEqual([123,142], [p["durationMs"] for p in projects])
            with self.assertRaises(ValueError):
                build_events(path, False)

    def test_branches(self):
        xml = ET.fromstring('<coverage><packages><package name="App"><classes><class name="A.C"><lines>'
                            '<line number="1" hits="1" branch="true" condition-coverage="50% (1/2)"/>'
                            '</lines></class></classes></package></packages></coverage>')
        self.assertEqual(coverage_rows(xml, {"App"})[0]["branches"][0]["missed"], 1)
        with self.assertRaises(ValueError):
            coverage_rows(xml, {"Other"})

    def test_large_injection(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            render(folder, "test", {}, {}, [dict(name="<script>bad()</script>",durationMs=i)
                                            for i in range(2000)], ["Fixture"])
            self.assertNotIn("<script>bad()", (folder/"index.html").read_text())
            summary = json.loads((folder/"test-summary.json").read_text())
            self.assertEqual(len(summary["slowest"]), 10)
            self.assertEqual(summary["slowest"][0]["durationMs"], 1999)


class StrictMigration(unittest.TestCase):
    def test_missing_details_fail(self):
        from consolidate import verify_details
        with self.assertRaises(ValueError):
            verify_details(Path("."), dict(artifacts=[]), "test")

class PublicationTests(unittest.TestCase):
    def test_sensitive(self):
        for prefix in ("Authorization:\n", "session_id=", "Email: ", "Phone: ", "ENV_VALUE=", "https://", "Password=", "Bearer ", "user&#64;"):
            self.assertNotIn("canary", clean(prefix+"canary"))

    def test_filters(self):
        from details import exclusion_settings
        opts = dict(include="[A*]*", exclude=["[A2]*","[A1]Partial"], includeTestAssembly=False)
        rows, removed = exclusion_settings({"platformOptions":{"Coverlet":opts}}, {"A1","A2","B"}, "Tests")
        self.assertEqual(removed, {"A2","B"})
        self.assertTrue(all(row["reason"] for row in rows))
        opts["exclude"] = "invalid"
        with self.assertRaises(ValueError):
            exclusion_settings({"platformOptions":{"Coverlet":opts}}, {"A"}, "Tests")

    def test_layout(self):
        from details import production_assemblies
        from unittest.mock import patch, Mock
        from pathlib import Path
        import tempfile
        with tempfile.TemporaryDirectory(dir=".") as root, patch("subprocess.run") as run:
            project = Path(root)/"tests"/"Suite.csproj"
            project.parent.mkdir()
            (Path(root)/"App.csproj").touch()
            lib = dict(type="project",msbuildProject="../App.csproj")
            assets = dict(libraries={"App":lib})
            run.side_effect = [Mock(returncode=0,stdout=s) for s in ('{"Properties":{"TargetFrameworks":"net9.0;net10.0","AssemblyName":"App"}}',"First","Second")]
            self.assertEqual(production_assemblies(project,assets), {"First","Second"})
            lib["msbuildProject"] = "/missing.csproj"
            with self.assertRaises(ValueError):
                production_assemblies(project,assets)

class CoverageIntegrity(unittest.TestCase):
    def sample(self):
        return ET.fromstring('<coverage lines-valid="1" lines-covered="1" branches-valid="2" branches-covered="1">'
            '<packages><package name="App"><classes><class name="A.C" filename="C.cs">'
            '<methods><method name="M"><lines><line number="1" hits="1"/></lines></method></methods>'
            '<lines><line number="1" hits="1" branch="true" condition-coverage="50% (1/2)"/>'
            '</lines></class></classes></package></packages></coverage>')

    def test_repeated_reports_and_methods(self):
        from details import coverage_totals, coverage_groups
        xml = self.sample()
        rows = coverage_rows(xml, {"App"})
        counts = coverage_totals(rows+rows, xml)
        self.assertEqual(counts, dict(linesValid=1, linesCovered=1, branchesValid=2, branchesCovered=1))
        self.assertEqual(coverage_groups(rows+rows)["App"]["covered"], 1)

    def test_falsified_totals(self):
        from details import coverage_totals
        xml = self.sample()
        xml.find(".//class/lines/line").set("hits", "0")
        with self.assertRaises(ValueError):
            coverage_totals(coverage_rows(xml, {"App"}), xml)

    def test_method_only(self):
        xml = self.sample()
        xml.find(".//class/lines").clear()
        with self.assertRaises(ValueError):
            coverage_rows(xml, {"App"})

    def test_conflicting_observations(self):
        from details import coverage_groups
        rows = coverage_rows(self.sample(), {"App"})
        with self.assertRaises(ValueError):
            coverage_groups(rows+[dict(rows[0], covered=[], uncovered=[1])])

    def test_push_head(self):
        import os
        from consolidate import check_head
        from unittest.mock import patch
        with patch.dict(os.environ, GITHUB_EVENT_NAME="push", PR_HEAD=""):
            check_head(None)
            with self.assertRaises(ValueError):
                check_head("a"*40)

    def test_xml_reader_on_another_runner(self):
        import os
        from unittest.mock import patch
        policy = dict(productionAssemblies=["App"], testAssembly="Tests",
                      coverlet={"includeTestAssembly":False}, lineMinimum=None, branchMinimum=50)
        context = patch.dict(os.environ, COVERAGE_POLICY=json.dumps(policy))
        context.start()
        self.addCleanup(context.stop)
        from consolidate import verify_coverage
        from details import coverage_groups
        xml = self.sample()
        xml.find(".//class").set("filename", "home/runner/work/devops/devops/C.cs")
        rows = coverage_rows(xml, {"App"})
        self.assertEqual(rows[0]["source"], "C.cs")
        report = dict(summary=dict(total=1, passed=1, failed=0, skipped=0, warnings=0), artifacts=[])
        metrics = dict(productionAssemblies=["App"], reports=[], missingAssemblies=[],
                       exclusions=[dict(pattern="Tests", assemblies=["Tests"], reason="includeTestAssembly is false")])
        records = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for index in range(2):
                filename = f"coverage-{index}.xml"
                ET.ElementTree(xml).write(root/filename)
                report["artifacts"].append(dict(type="cobertura", path=filename))
                metrics["reports"].append(dict(report=filename, linesValid=1, linesCovered=1,
                    branchesValid=2, branchesCovered=1, lineRate=1, branchRate=0.5, branchMinimum=50))
                records.extend(dict(row, report=filename) for row in rows)
            metrics["groups"] = coverage_groups(records)
            verify_coverage(root, records, metrics, report)
            metrics["reports"][0]["branchMinimum"] = 51
            with self.assertRaises(ValueError):
                verify_coverage(root, records, metrics, report)
            metrics["reports"][0]["branchMinimum"] = 50
            metrics["productionAssemblies"].append("Missing")
            with self.assertRaises(ValueError):
                verify_coverage(root, records, metrics, report)


class TrustedPolicyTests(unittest.TestCase):
    def test_no_implicit_coverage_policy(self):
        from consolidate import trusted_coverage_policy
        import os
        from unittest.mock import patch
        for raw in ("", "{}", "null"):
            with patch.dict(os.environ, COVERAGE_POLICY=raw), self.assertRaises(ValueError):
                trusted_coverage_policy({})

    def test_excluded_production_and_test_assembly(self):
        from consolidate import trusted_coverage_policy
        import os
        from unittest.mock import patch
        policy = dict(productionAssemblies=["App", "Generated"], testAssembly="Tests",
                      coverlet={"includeTestAssembly":False, "exclude":"[Generated]*"},
                      lineMinimum=90, branchMinimum=None)
        metrics = dict(productionAssemblies=["App","Generated"], exclusions=[
            dict(pattern="[Generated]*", assemblies=["Generated"], reason="Coverlet exclude in testconfig.json"),
            dict(pattern="Tests", assemblies=["Tests"], reason="includeTestAssembly is false")])
        with patch.dict(os.environ, COVERAGE_POLICY=json.dumps(policy)):
            self.assertEqual(trusted_coverage_policy(metrics), ({"App"}, {"lineMinimum":90}))
            metrics["exclusions"][0]["assemblies"] = ["App"]
            with self.assertRaises(ValueError):
                trusted_coverage_policy(metrics)

    def test_failed_restore_timing_boundary(self):
        from consolidate import verify_build_commands
        phase = dict(command=["dotnet", "restore", "A.sln", "-logger:$RUNNER_TEMP/Logger.dll;$RUNNER_TEMP/restore.events"],
                     start="2026-01-01T00:00:00Z", end="2026-01-01T00:00:00.102Z", durationMs=100, exitCode=1)
        verify_build_commands({"restore":phase})
        for change in (dict(durationMs=99), dict(exitCode=0), dict(start="2026-01-01T00:00:00"),
                       dict(command=phase["command"]+["--unexpected"])):
            with self.assertRaises(ValueError):
                verify_build_commands({"restore":dict(phase, **change)})

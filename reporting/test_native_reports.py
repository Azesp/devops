"""Small contract fixtures complement real seven-category CI replay."""
import json
from pathlib import Path
import tempfile
import unittest

from export_spdx import convert
from native_reports import read_json, verify_native


class NativeReports(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def check(self, category, files, total, findings, warnings=0):
        for name, value in files.items():
            (self.root / name).write_text(json.dumps(value))
        report = dict(category=category, qualityGate=dict(passed=True), findings=findings,
                      artifacts=[dict(path=n, type="sarif" if n.endswith(".sarif") else "json") for n in files],
                      summary=dict(total=total, passed=total, failed=0, skipped=0, warnings=warnings))
        verify_native(self.root, report)

    def test_warning_projection(self):
        run = dict(tool=dict(name="Compiler", version="1"), results=[dict(level="warning", ruleId="CS1234")])
        files = {"evidence-0.json": [], "evidence-1.sarif": dict(version="1.0.0", runs=[run])}
        finding = dict(code="CS1234", severity="medium",
                       message="Inspect SARIF locations and rule help before rebuilding.")
        self.check("code-quality", files, 2, [finding], 1)
        with self.assertRaises(ValueError):
            self.check("code-quality", files, 2, [], 1)

    def test_moderate_transitive(self):
        problem = dict(severity="Moderate", advisoryurl="https://example.invalid/")
        package = dict(id="Fixture", resolvedVersion="1.0", vulnerabilities=[problem])
        project = dict(path="Fixture.csproj", frameworks=[dict(framework="net10.0", transitivePackages=[package])])
        native = dict(version=1, parameters="--vulnerable --include-transitive", projects=[project], sources=["fixture"])
        files = {"nuget.json": native, "metrics.json": dict(severity=dict(low=0, moderate=1, high=0, critical=0))}
        finding = dict(code="NUGET_AUDIT", severity="medium",
                       message="transitive Fixture 1.0. Check the advisory in nuget.json and upgrade the owning reference.")
        self.check("dependency-security", files, 1, [finding])
        problem["severity"] = "Critical"
        with self.assertRaises(ValueError):
            self.check("dependency-security", files, 1, [finding])

    def test_inventory_license_replay(self):
        licenses = [dict(license=dict(id="MIT"))]
        package = {"bom-ref": "dep", "name": "Fixture", "version": "1", "licenses": licenses}
        bom = dict(bomFormat="CycloneDX", specVersion="1.6", components=[package],
                   metadata=dict(component={"name": "Example", "bom-ref": "root"}),
                   dependencies=[dict(ref="root", dependsOn=["dep"])])
        files = {"bom.json": bom, "bom.spdx.json": convert(bom),
                 "license-compliance.json": dict(passed=True, findings=[]),
                 "dependencies.json": [dict(name="Fixture", version="1", licenses=licenses,
                                            relationship="direct", source=None)]}
        self.check("sbom", files, 3, [])
        licenses.clear()
        files["bom.spdx.json"] = convert(bom)
        with self.assertRaises(ValueError):
            self.check("sbom", files, 3, [])

    def test_duplicate_or_invalid_number(self):
        path = self.root / "input.json"
        for value in ('{"passed":false,"passed":true}', '[NaN]', '[Infinity]'):
            path.write_text(value)
            with self.assertRaises(ValueError):
                read_json(path)

    def test_size_limit(self):
        path = self.root / "input.json"
        with path.open("wb") as output:
            output.truncate(32_000_001)
        with self.assertRaisesRegex(ValueError, "exceeds limit"):
            read_json(path)

    def test_failed_producer_can_be_partial(self):
        verify_native(self.root, dict(category="sbom", qualityGate=dict(passed=False), artifacts=[]))

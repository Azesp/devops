"""Strict validation of the shared .NET producers' downloadable projections."""
import json
from pathlib import Path

from check_licenses import check
from export_spdx import convert


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate native JSON field")
    return result


def invalid_number(_):
    raise ValueError("Non-finite native JSON number")


def read_json(path):
    if path.stat().st_size > 32_000_000:
        raise ValueError("Native evidence exceeds limit")
    return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique,
                      parse_constant=invalid_number)


def same(left, right):
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def items(value, required=False):
    if not isinstance(value, list) or (required and not value):
        raise ValueError("Invalid native collection")
    return value


def text(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Invalid native identifier")
    return value


def quality(folder, roles):
    if roles != {"evidence-0.json": "json", "evidence-1.sarif": "sarif"}:
        raise ValueError("Unexpected analyzer reports")
    if items(read_json(folder / "evidence-0.json")):
        raise ValueError("Formatting changes required")
    sarif = read_json(folder / "evidence-1.sarif")
    if sarif["version"] != "1.0.0":
        raise ValueError("Unsupported compiler SARIF")
    findings = []
    for run in items(sarif["runs"], True):
        text(run["tool"]["name"])
        text(run["tool"]["version"])
        for result in items(run["results"]):
            level = result["level"]
            if level not in ("note", "none", "warning"):
                raise ValueError("Analyzer error or unsupported severity")
            findings.append(dict(code=text(result["ruleId"])[:100],
                                 severity="medium" if level == "warning" else "info",
                                 message="Inspect SARIF locations and rule help before rebuilding."))
    return 2, findings, sum(v["severity"] == "medium" for v in findings)


def audit(folder, roles):
    if roles != {"nuget.json": "json", "metrics.json": "json"}:
        raise ValueError("Unexpected audit reports")
    native = read_json(folder / "nuget.json")
    if (not same(native["version"], 1) or native["parameters"] != "--vulnerable --include-transitive"
            or native.get("problems")):
        raise ValueError("Unsupported or incomplete NuGet audit")
    for source in items(native["sources"], True):
        text(source)
    counts = dict(low=0, moderate=0, high=0, critical=0)
    findings = []
    for project in items(native["projects"], True):
        text(project["path"])
        for framework in items(project.get("frameworks", [])):
            text(framework["framework"])
            for key, relation in (("topLevelPackages", "direct"), ("transitivePackages", "transitive")):
                for package in items(framework.get(key, [])):
                    name = text(package["id"])
                    version = text(package["resolvedVersion"])
                    for problem in items(package["vulnerabilities"], True):
                        severity = text(problem["severity"]).lower()
                        text(problem["advisoryurl"])
                        if severity not in ("low", "moderate"):
                            raise ValueError("Blocking or unsupported audit severity")
                        counts[severity] += 1
                        findings.append(dict(code="NUGET_AUDIT", severity="medium" if severity=="moderate" else severity,
                                             message=f"{relation} {name} {version}. Check the advisory in nuget.json and upgrade the owning reference."[:500]))
    if not same(read_json(folder / "metrics.json"), {"severity": counts}):
        raise ValueError("Audit counts disagree")
    return 1, findings, 0


def sbom(folder, roles):
    names = ("bom.json", "bom.spdx.json", "license-compliance.json", "dependencies.json")
    if roles != dict.fromkeys(names, "json"):
        raise ValueError("Unexpected inventory reports")
    bom, spdx, compliance, inventory = (read_json(folder / name) for name in names)
    if bom["bomFormat"] != "CycloneDX" or bom["specVersion"] != "1.6":
        raise ValueError("Unsupported inventory format")
    root = text(bom["metadata"]["component"]["bom-ref"])
    edges = {}
    for edge in items(bom["dependencies"], True):
        ref = text(edge["ref"])
        if ref in edges:
            raise ValueError("Duplicate inventory edge")
        edges[ref] = {text(target) for target in items(edge["dependsOn"])}
    direct = edges[root]
    referenced = {ref for deps in edges.values() for ref in deps}
    expected = []
    for component in items(bom["components"]):
        ref = text(component["bom-ref"])
        relation = "direct" if ref in direct else "transitive" if ref in referenced else None
        expected.append(dict(name=text(component["name"]), version=component.get("version"),
                             licenses=component.get("licenses"), relationship=relation,
                             source=component.get("purl")))
    policy = read_json(Path(__file__).with_name("license-policy.json"))
    if (not same(expected, inventory) or check(bom, policy)
            or not same(compliance, {"passed": True, "findings": []})):
        raise ValueError("Inventory or license evidence contradicts gate")
    projection = convert(bom)
    # The exporter samples the clock independently, all other fields are deterministic.
    from datetime import datetime
    created = text(spdx["creationInfo"]["created"])
    datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ")
    projection["creationInfo"]["created"] = created
    if not same(projection, spdx):
        raise ValueError("SPDX projection mismatch")
    return 3, [], 0


def verify_native(folder, report):
    # Failed commands can leave partial files. Keep their red envelopes downloadable.
    if not report["qualityGate"]["passed"]:
        return
    roles = {item["path"]: item["type"] for item in report["artifacts"]}
    if len(roles) != len(report["artifacts"]):
        raise ValueError("Repeated native evidence")
    verify = {"code-quality": quality, "dependency-security": audit, "sbom": sbom}[report["category"]]
    total, findings, warnings = verify(folder, roles)
    counts = dict(total=total, passed=total, failed=0, skipped=0, warnings=warnings)
    if not same(counts, report["summary"]) or not same(findings[:1000], report["findings"]):
        raise ValueError("Native results contradict envelope")

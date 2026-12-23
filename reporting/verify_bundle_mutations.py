"""Replay the current, real seven-category bundle in a disposable directory."""
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import zipfile
from consolidate import aggregate


def verify(root):
    expected = "knowledge build test coverage code-quality dependency-security sbom".split()
    assert aggregate(root, expected)["passed"]
    rejected = 0
    failures = []

    def reject(paths, change, label=""):
        nonlocal rejected
        originals = {path: path.read_bytes() for path in paths}
        try:
            for path, raw in originals.items():
                data = json.loads(raw)
                change(data)
                path.write_text(json.dumps(data))
            try:
                aggregate(root, expected)
            except (ValueError, KeyError, TypeError):
                with tempfile.TemporaryDirectory() as out:
                    result = subprocess.run([sys.executable, "-B", str(Path(__file__).with_name("consolidate.py")),
                                             "--input", str(root), "--output", out, "--expected", *expected])
                    failure = json.loads((Path(out) / "summary.json").read_text())
                    assert result.returncode == 1 and failure["passed"] is False
                    assert failure["validationFailure"] and not failure["reports"]
                    failures.append({"case": rejected+1, "mutation": label,
                                     "files": [str(p.relative_to(root)) for p in paths],
                                     "passed": failure["passed"], "error": failure["validationFailure"]})
                rejected += 1
            else:
                raise AssertionError("Contradiction accepted")
        finally:
            for path, raw in originals.items():
                path.write_bytes(raw)

    knowledge = root / "knowledge/knowledge-details.json"
    reject([knowledge], lambda d: d.update(validatorRevision="0"*40))
    reject([knowledge], lambda d: d.pop("validatorRevision"))
    for category in ("build", "test", "coverage"):
        pair = [root / category / (category + suffix) for suffix in ("-summary.json", "-details.json")]
        for paths in ([pair[0]], [pair[1]], pair):
            reject(paths, lambda d: d["metadata"].update(prHead="0"*40))
        if os.environ["GITHUB_EVENT_NAME"] == "pull_request":
            reject(pair, lambda d: d["metadata"].pop("prHead"))
    build = root / "build/build-details.json"
    reject([build], lambda d: d["records"][0].update(outcome="Failed", success=False))
    reject([build], lambda d: d["records"][0].update(durationMs=-1))
    reject([build], lambda d: d["records"].pop())
    reject([root / "build/build-summary.json", build], lambda d: d["metrics"].update(uniqueProjects=0))
    reject([root / "build/build-summary.json", build], lambda d: d["metadata"]["commands"]["build"].update(durationMs=-1))
    coverage = root / "coverage/coverage-details.json"
    reject([coverage], lambda d: d.update(records=[dict(level="class", assembly="CoverageSmoke",
                                                       covered=[], uncovered=[], branches=[])]))
    reject([coverage, root / "coverage/coverage-summary.json"],
           lambda d: d["metrics"]["reports"][0].update(linesCovered=0))
    pair = [build, root / "build/build-summary.json"]
    def command(d):
        return d["metadata"]["commands"]["build"]

    reject(pair, lambda d: command(d).update(command=[], start="", end=""), "missing-command-and-times")
    reject(pair, lambda d: command(d).update(command=[]), "empty-command")
    reject(pair, lambda d: command(d)["command"].__setitem__(1, "restore"), "wrong-verb")
    reject(pair, lambda d: command(d)["command"].append(None), "invalid-argument")
    reject(pair, lambda d: command(d).pop("start"), "missing-start")
    reject(pair, lambda d: command(d).update(end="invalid"), "invalid-end")
    reject(pair, lambda d: command(d).update(start=command(d)["end"], end=command(d)["start"]), "reversed-times")
    reject(pair, lambda d: command(d).update(durationMs=command(d)["durationMs"] + 1000), "duration-drift")
    reject(pair, lambda d: d["metadata"]["commands"].pop("restore"), "missing-restore")
    reject(pair, lambda d: d["metadata"]["commands"].update(extra=command(d)), "unexpected-phase")
    reject([root / "build/metrics.json"], lambda m: m.update(compilerErrors=99), "build-download")

    metrics_file = root / "coverage/metrics.json"
    reject([metrics_file], lambda m: m["reports"][0].update(linesCovered=0), "coverage-download")
    copies = [coverage, root / "coverage/coverage-summary.json", metrics_file]
    def metrics(data):
        return data.get("metrics", data)

    reject(copies, lambda d: metrics(d)["reports"][0].pop("lineMinimum"), "missing-line-minimum")
    reject(copies, lambda d: metrics(d)["reports"][0].update(lineMinimum=0), "lowered-line-minimum")
    reject(copies, lambda d: metrics(d)["reports"][0].update(branchMinimum=None), "unexpected-branch-key")
    reject(copies, lambda d: metrics(d)["productionAssemblies"].append("Unapproved"), "production-scope")
    reject(copies, lambda d: metrics(d)["exclusions"].clear(), "exclusions")

    # Change every downloadable copy coherently. Only the caller's trusted
    # policy should prevent this from passing at a self-selected zero gate.
    from details import native, coverage_rows, coverage_groups
    import xml.etree.ElementTree as ET
    xml_path = root / "coverage/coverage-0.xml"
    original = xml_path.read_bytes()
    try:
        xml = native(xml_path)
        xml.set("lines-covered", "0")
        for node in xml.iter():
            if "hits" in node.attrib:
                node.set("hits", "0")
            if "line-rate" in node.attrib:
                node.set("line-rate", "0")
        ET.ElementTree(xml).write(xml_path, encoding="utf-8")
        rows = [dict(row, report=xml_path.name) for row in coverage_rows(native(xml_path), {"SmokePackage"})]

        def downgrade(data, remove):
            m = metrics(data)
            m["reports"][0].update(linesCovered=0, lineRate=0, lineMinimum=0)
            if remove:
                m["reports"][0].pop("lineMinimum")
            m["groups"] = coverage_groups(rows)
            if "records" in data:
                data["records"] = rows

        reject(copies, lambda d: downgrade(d, False), "zero-coverage-lowered-limit")
        reject(copies, lambda d: downgrade(d, True), "zero-coverage-omitted-limit")
    finally:
        xml_path.write_bytes(original)
    assert aggregate(root, expected)["passed"]
    if os.getenv("MUTATION_RESULTS"):
        Path(os.environ["MUTATION_RESULTS"]).write_text(json.dumps(dict(
            run=os.environ["GITHUB_RUN_ID"], attempt=os.environ["GITHUB_RUN_ATTEMPT"],
            testedSha=os.environ["GITHUB_SHA"], rejected=failures), indent=2))
    print("Real bundle accepted before and after", rejected, "rejected mutations")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(sys.argv[1]) as archive:
        if sum(e.file_size for e in archive.infolist()) > 100_000_000:
            raise ValueError("Oversized archive")
        for entry in archive.infolist():
            path = Path(tmp) / entry.filename
            if not path.resolve().is_relative_to(Path(tmp).resolve()) or path.exists():
                raise ValueError("Unsafe or duplicate archive member")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(archive.read(entry))
        verify(Path(tmp) / "reports")

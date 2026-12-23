"""Replay the current, real seven-category bundle in a disposable directory."""
import json
import os
from pathlib import Path
import sys
import tempfile
import zipfile
from consolidate import aggregate


def verify(root):
    expected = "knowledge build test coverage code-quality dependency-security sbom".split()
    assert aggregate(root, expected)["passed"]
    rejected = 0

    def reject(paths, change):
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
    assert aggregate(root, expected)["passed"]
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

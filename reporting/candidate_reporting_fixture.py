"""Run synthetic producer artifacts through the reporting chain without a live comment."""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import zipfile
from pathlib import Path
from unittest.mock import patch

REPO = "Azesp/fixture"
SOURCE_PATH = ".github/workflows/validate-candidate-reporting.yml"
CASES = {
    "positive": {"build": True, "test": True},
    "failed": {"build": True, "test": False},
    "missing": {"build": True},
    "recovery": {"build": True, "test": True},
}
FIRST_RUN = 100


def produce(output):
    for run, (scenario, categories) in enumerate(CASES.items(), FIRST_RUN):
        for category, passed in categories.items():
            report_dir = output / f"fixture-{scenario}-{category}"
            evidence = report_dir / "details" / "index.html"
            evidence.parent.mkdir(parents=True)
            evidence.write_text(f"<p>{scenario}:{category}</p>\n")
            report = {
                "schemaVersion": "1.0",
                "tool": {"name": "synthetic-fixture", "version": "1"},
                "runId": str(run),
                "category": category,
                "status": "passed" if passed else "failed",
                "durationMs": 1250,
                "summary": {
                    "total": 1, "passed": int(passed), "failed": int(not passed),
                    "warnings": 0, "skipped": 0,
                },
                "findings": [],
                "artifacts": [{"type": "html", "path": "details/index.html"}],
                "qualityGate": {"passed": passed},
            }
            (report_dir / "report.json").write_text(json.dumps(report))


def embedded_step(workflow, name):
    source = Path(".github/workflows", workflow).read_text()
    step = source.split(f"      - name: {name}\n", 1)[1]
    python = step.split("python3 - <<'PY'\n", 1)[1].split("\n          PY", 1)[0]
    return compile(textwrap.dedent(python), f"{workflow}::{name}", "exec")


def assemble(inputs, case_dir, scenario, categories):
    incoming = case_dir / "incoming"
    incoming.mkdir(parents=True)
    for category in categories:
        artifact = f"fixture-{scenario}-{category}"
        shutil.copytree(inputs / artifact, incoming / artifact)

    output = case_dir / "consolidated"
    run_id = FIRST_RUN + list(CASES).index(scenario)
    context = dict(os.environ, GITHUB_REPOSITORY=REPO, GITHUB_RUN_ID=str(run_id),
                   GITHUB_RUN_ATTEMPT="1", GITHUB_SHA="b"*40, PR_HEAD=f"{run_id:040x}")
    result = subprocess.run([
        sys.executable, "reporting/consolidate.py", "--input", str(incoming),
        "--output", str(output), "--expected", "build", "test",
    ], check=False, env=context)
    expected_pass = scenario in {"positive", "recovery"}
    assert result.returncode == (0 if expected_pass else 1), scenario
    summary = json.loads((output / "summary.json").read_text())
    assert summary["passed"] is expected_pass
    assert summary["missing"] == (["test"] if scenario == "missing" else [])
    assert {r["category"]: r["qualityGate"]["passed"] for r in summary["reports"]} == categories
    bundler = embedded_step("consolidated-report.yml", "Bundle validated report evidence")
    here = Path.cwd()
    try:
        os.chdir(case_dir)
        exec(bundler, {})
    finally:
        os.chdir(here)

    with zipfile.ZipFile(case_dir / "evidence-bundle" / "all-reports.zip") as evidence:
        assert set(evidence.namelist()) == {"summary.json", "index.html"} | {
            f"reports/{category}/{name}" for category in categories
            for name in ("report.json", "details/index.html")
        }
        for category in categories:
            assert evidence.read(f"reports/{category}/details/index.html") == (
                f"<p>{scenario}:{category}</p>\n".encode()
            )
    # The publisher reads the summary archive, separate from the evidence bundle.
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zipped:
        zipped.write(output / "summary.json", "summary.json")
        zipped.write(output / "index.html", "index.html")
    return archive.getvalue(), expected_pass


class PublisherFixture:
    def __init__(self):
        self.comments = []
        self.publisher = embedded_step(
            "publish-quality-comment.yml", "Validate source and publish bounded status"
        )

    def publish(self, run_id, archive, passed, event, *, stale=False):
        sha = f"{run_id:040x}"
        run = {
            "id": run_id, "name": "Candidate reporting fixture", "status": "completed",
            "conclusion": "success" if passed else "failure", "path": SOURCE_PATH,
            "run_attempt": 1, "head_sha": sha, "event":"pull_request", "head_repository":{"full_name":REPO},
            "pull_requests": [{"number": 7, "head":{"sha":sha}, "base":{"sha":"c"*40}}],
        }
        evidence_id = run_id + 1000
        summary_id = run_id + 2000
        artifacts = [
            {"name": "consolidated-quality-1", "id": summary_id, "workflow_run":{"id":run_id,"head_sha":sha},
             "expired": False, "size_in_bytes": len(archive)},
            {"name": "engineering-evidence-1", "id": evidence_id,
             "expired": False, "size_in_bytes": 50},
        ]
        writes = []

        def gh(args, **kwargs):
            assert args[:2] == ["gh", "api"]
            endpoint = args[2]
            prefix = f"repos/{REPO}"
            if endpoint == f"{prefix}/pulls/7":
                return json.dumps({
                    "state": "open", "base":{"sha":"c"*40}, "merge_commit_sha":"b"*40,
                    "head": {"sha": ("0" * 40 if stale else sha), "repo": {"full_name": REPO}},
                })
            if endpoint == f"{prefix}/actions/runs/{run_id}":
                return json.dumps(run)
            if endpoint == f"{prefix}/actions/runs/{run_id}/artifacts?per_page=100":
                return json.dumps([{"artifacts": artifacts}])
            if endpoint == f"{prefix}/actions/artifacts/{summary_id}/zip":
                return archive
            if endpoint == f"{prefix}/issues/7/comments?per_page=100":
                return json.dumps([self.comments])
            if "-X" in args:
                method = args[args.index("-X") + 1]
                body = args[-1].removeprefix("body=")
                if method == "POST":
                    assert endpoint == f"{prefix}/issues/7/comments"
                    assert not self.comments
                    self.comments.append({"id": 9, "user": {"login": "github-actions[bot]"}, "body": body})
                elif method == "PATCH":
                    assert endpoint == f"{prefix}/issues/comments/9"
                    self.comments[0]["body"] = body
                else:
                    raise AssertionError(method)
                writes.append((method, body))
                return "{}"
            raise AssertionError(endpoint)

        event.write_text(json.dumps({"workflow_run": run}))
        env = {
            "GITHUB_REPOSITORY": REPO, "GITHUB_EVENT_PATH": str(event),
            "EXPECTED_WORKFLOW": run["name"], "EXPECTED_PATH": SOURCE_PATH,
            "EXPECTED_CATEGORIES": "build test",
        }
        with patch.dict(os.environ, env), patch.object(subprocess, "check_output", side_effect=gh):
            if stale:
                try:
                    exec(self.publisher, {})
                except SystemExit as exc:
                    assert str(exc) == "Stale or untrusted PR"
                else:
                    raise AssertionError("Stale publication was accepted")
            else:
                exec(self.publisher, {})
        if stale:
            assert not writes
            return
        assert len(writes) == len(self.comments) == 1
        method, body = writes[0]
        assert method == ("POST" if run_id == FIRST_RUN else "PATCH")
        assert f"Commit: `{sha}`" in body
        assert f"Quality gate: {'🟢 PASS' if passed else '🔴 FAIL'}" in body
        assert f"/actions/runs/{run_id}/artifacts/{evidence_id}" in body
        return body


def verify(inputs):
    expected_artifacts = {
        f"fixture-{scenario}-{category}" for scenario, categories in CASES.items()
        for category in categories
    }
    assert {path.name for path in inputs.iterdir()} == expected_artifacts
    publisher = PublisherFixture()
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        event = root / "event.json"
        for run, (scenario, categories) in enumerate(CASES.items(), FIRST_RUN):
            archive, passed = assemble(inputs, root / scenario, scenario, categories)
            body = publisher.publish(run, archive, passed, event)
            for category, gate in categories.items():
                assert f"| {category} | {'🟢 PASS' if gate else '🔴 FAIL'} |" in body
            if scenario == "missing":
                assert "| test | 🟡 MISSING |" in body
            print(f"{scenario}: summary, bundle and managed comment verified", flush=True)
        current_comment = publisher.comments[0]["body"]
        publisher.publish(run, archive, passed, event, stale=True)
        assert publisher.comments[0]["body"] == current_comment
        print("stale: no write and recovered comment preserved")


if __name__ == "__main__":
    operation, directory = sys.argv[1:]
    {"produce": produce, "verify": verify}[operation](Path(directory).resolve())

import io
import json
import os
import pathlib
import subprocess
import tempfile
import textwrap
import unittest
import zipfile
from unittest.mock import patch

SOURCE = pathlib.Path(".github/workflows/publish-quality-comment.yml").read_text()
CODE = textwrap.dedent(SOURCE.split("python3 - <<'PY'\n", 1)[1].rsplit("\n          PY", 1)[0])

class PublisherTests(unittest.TestCase):
    def exercise(self, *, missing=False, stale=False, existing=False, wrong_run=False, duplicate=False, failed=False, newer=False, wrong_path=False, bad_counts=False, build=False, change=None, bad_origin=False, fork=False):
        repo = "Azesp/example"
        run = dict(id=123, name="Quality", status="completed", conclusion="success", run_attempt=1, head_sha="a"*40, event="pull_request", head_repository={"full_name":"other" if fork else repo}, pull_requests=[{"number":7,"head":{"sha":"a"*40},"base":{"sha":"c"*40}}], path=".github/workflows/quality.yml")
        pr = dict(state="open", merge_commit_sha="b"*40, base={"sha":"c"*40}, head={"repo":{"full_name":repo}, "sha":run["head_sha"]})
        report = dict(category="build" if build else "test", runId="999" if wrong_run else "123", status="passed", qualityGate={"passed":True})
        report.update(summary=dict(total=3, passed=2, failed=0, skipped=1, warnings=0), durationMs=1250)
        report["findings"] = [{"severity":"high","code":"EXAMPLE","message":"<unsafe> secret fixture"}]
        if build:
            report["findings"] = [{"severity":"high","code":"CS1002","message":"private raw compiler text"},{"severity":"medium","code":"NU1903","message":"private restore text"},{"severity":"high","code":"<unsafe>","message":"malicious fixture"}]
        report["artifacts"] = [{"type":"html","path":"index.html"},{"type":"json","path":"customer-secret-fixture.json"}]
        if bad_counts:
            report["summary"]["passed"] = "<unsafe>"
        if failed:
            report.update(status="failed", qualityGate={"passed":False})
            report["summary"].update(passed=1, failed=1)
        summary = dict(schemaVersion="1.0", passed=not failed, missing=[], reports=[report,report] if duplicate else [report])
        summary.update(identityVersion=1, repository=repo, sha="b"*40, prHead="a"*40, runId="123", attempt="1")
        summary.update(change or {})
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("summary.json", json.dumps(summary))
        writes = []
        def gh(args, **kwargs):
            path = args[2]
            if "-X" in args:
                writes.append(args)
                return "{}"
            if path.endswith("/pulls/7"):
                return json.dumps(pr)
            if path.endswith("/runs/123"):
                return json.dumps(dict(run, run_attempt=2 if stale else 1, path="unexpected.yml" if wrong_path else run["path"]))
            if "/artifacts?" in path:
                return json.dumps([{"artifacts":[] if missing else [{"name":"consolidated-quality-1","expired":False,"size_in_bytes":len(archive.getvalue()),"id":5,"workflow_run":{"id":999 if bad_origin else 123,"head_sha":"a"*40}}]}])
            if path.endswith("/zip"):
                return archive.getvalue()
            if "/comments?" in path:
                return json.dumps([[{"id":9,"user":{"login":"github-actions[bot]"},"body":"<!-- azesp-quality-report:v1 -->" + (" /actions/runs/124" if newer else "")}]] if existing else [[]])
            raise AssertionError(path)
        with tempfile.TemporaryDirectory() as d:
            event = pathlib.Path(d)/"event.json"
            event.write_text(json.dumps({"workflow_run":run}))
            env = dict(GITHUB_REPOSITORY=repo,GITHUB_EVENT_PATH=str(event),EXPECTED_WORKFLOW="Quality",EXPECTED_PATH=run["path"],EXPECTED_CATEGORIES="build" if build else "test")
            with patch.dict(os.environ,env), patch.object(subprocess,"check_output",side_effect=gh):
                if stale or newer or wrong_path or fork:
                    with self.assertRaises(SystemExit):
                        exec(compile(CODE,"publisher","exec"),{})
                else:
                    exec(compile(CODE,"publisher","exec"),{})
        return writes

    def test_summary_identity(self):
        for key, value in (("repository","Other/repo"), ("sha","0"*40), ("sha","a"*40),
                           ("prHead","b"*40), ("runId","999"), ("attempt","2"), ("identityVersion",None)):
            with self.subTest(field=key):
                self.assertIn("INVALID OR MISSING", self.exercise(change={key:value})[0][-1])

    def test_artifact_origin(self):
        self.assertIn("INVALID OR MISSING", self.exercise(bad_origin=True)[0][-1])

    def test_fork(self):
        self.assertEqual(self.exercise(fork=True), [])

    def test_pass(self):
        writes=self.exercise()
        self.assertEqual(len(writes),1)
        self.assertIn("POST",writes[0])
        self.assertIn("| test | 🟢 PASS | 3 | 2 | 0 | 1 | 0 | 1.25s |",writes[0][-1])

    def test_download_link(self):
        self.assertIn("https://github.com/Azesp/example/actions/runs/123/artifacts/5", self.exercise()[0][-1])

    def test_missing_downloads(self):
        self.assertIn("No current-attempt report archives discovered", self.exercise(missing=True)[0][-1])

    def test_expandable_details(self):
        body = self.exercise(failed=True)[0][-1]
        self.assertIn("<details open>", body)
        self.assertIn("high: 1", body)
        self.assertIn("HTML report — `index.html`", body)
        self.assertNotIn("customer-secret-fixture.json", body)
        self.assertNotIn("secret fixture", body)
        self.assertIn("<details>", self.exercise()[0][-1])
        self.assertIn("Quality gate: 🟢 PASS", self.exercise()[0][-1])
        self.assertIn("🟢 PASSED</summary>", self.exercise()[0][-1])
        self.assertIn("Quality gate: 🔴 FAIL", self.exercise(failed=True)[0][-1])
        self.assertIn("🔴 FAILED</summary>", self.exercise(failed=True)[0][-1])

    def test_build_codes(self):
        body = self.exercise(build=True, failed=True)[0][-1]
        self.assertIn("<details open>", body)
        self.assertIn("`CS1002` — error", body)
        self.assertIn("`NU1903` — warning", body)
        self.assertNotIn("<unsafe>", body)
        self.assertNotIn("private raw compiler text", body)
        self.assertNotIn("private restore text", body)
        self.assertNotIn("malicious fixture", body)

    def test_bad_counts(self):
        self.assertIn("INVALID OR MISSING",self.exercise(bad_counts=True)[0][-1])

    def test_missing(self):
        self.assertIn("INVALID OR MISSING",self.exercise(missing=True)[0][-1])

    def test_wrong_run(self):
        self.assertIn("INVALID OR MISSING",self.exercise(wrong_run=True)[0][-1])

    def test_stale(self):
        self.assertEqual(self.exercise(stale=True),[])

    def test_update(self):
        self.assertIn("PATCH",self.exercise(existing=True)[0])

    def test_duplicate(self):
        self.assertIn("INVALID OR MISSING",self.exercise(duplicate=True)[0][-1])

    def test_failed_gate(self):
        self.assertIn("| test | 🔴 FAIL |",self.exercise(failed=True)[0][-1])

    def test_newer_comment(self):
        self.assertEqual(self.exercise(existing=True,newer=True),[])

    def test_wrong_workflow_path(self):
        self.assertEqual(self.exercise(wrong_path=True),[])

if __name__ == "__main__":
    unittest.main()

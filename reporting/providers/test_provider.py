from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import metadata
import verify
from schema import unique, validate, deadline

NOW = datetime(2026, 12, 13, tzinfo=timezone.utc)


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.raw = verify.REGISTRY.read_bytes()
        self.data = verify.load_registry(self.raw)

    def test_hash(self):
        with self.assertRaisesRegex(ValueError, "snapshot"):
            verify.load_registry(self.raw + b" ")

    def test_duplicate_keys(self):
        with self.assertRaises(ValueError):
            json.loads('{"decision":"approved","decision":"pending"}', object_pairs_hook=unique)

    def test_schema(self):
        for field, value in (("decision", "approved"), ("package", "Other"), ("version", "*"),
                             ("termsSha256", ""), ("project", "../product.csproj")):
            data = json.loads(self.raw)
            data["providers"][0][field] = value
            with self.subTest(field=field), self.assertRaises((ValueError, KeyError)):
                validate(data)

    def test_scope(self):
        for field, value in (("execution", True), ("platform", "linux/arm64"),
                             ("packable", True), ("repository", "*"), ("redistribution", 0)):
            data = json.loads(self.raw)
            data["scope"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate(data)

    def test_expiry(self):
        end = deadline(self.data)
        verify.eligible_time(self.data, end - timedelta(microseconds=1))
        for now in (end, end + timedelta(seconds=1)):
            with self.assertRaisesRegex(ValueError, "expired"):
                verify.eligible_time(self.data, now)

    def test_snapshot(self):
        manifest = (verify.BASE / "source.json").read_bytes()
        schema = (verify.BASE / "schema.py").read_bytes()
        with self.assertRaises(ValueError):
            verify.snapshot(manifest, schema + b" ", self.raw)
        with patch.object(verify, "REVISION", "0" * 40), self.assertRaises(ValueError):
            verify.snapshot(manifest, schema, self.raw)
        with self.assertRaises(ValueError):
            verify.snapshot(manifest + b" ", schema, self.raw)

    def test_wrong_caller(self):
        with self.assertRaisesRegex(ValueError, "caller"):
            verify.inspect(self.data, Path(), Path(), "Azesp/other", "Azesp.FactorySandbox.sln", NOW)

    def test_archive(self):
        row = self.data["providers"][0]
        for version, expected in (("9.0.5", "identity"), ("9.0.4", "archive")):
            with self.assertRaisesRegex(ValueError, expected):
                verify.match(row, "Npgsql", version, verify.REGISTRY, None)

    def test_platform(self):
        image = self.data["providers"][0]["image"]
        item = dict(os="linux", architecture="amd64", digest=image["platformDigest"])
        for entries in ([item], [], [item, item], [item | {"architecture": "arm64"}],
                        [item | {"digest": "sha256:wrong"}]):
            with patch.object(metadata, "get", return_value=json.dumps(dict(name="17.6", images=entries))):
                if entries == [item]:
                    metadata.postgres(image)
                else:
                    with self.assertRaises(ValueError):
                        metadata.postgres(image)

    def test_mcr_digest(self):
        with patch.object(metadata, "get", return_value=b"{}") as fetch:
            with self.assertRaisesRegex(ValueError, "manifest"):
                metadata.sql(self.data["providers"][1]["image"])
            fetch.assert_called_once()

    def test_restored_graph_remains_denied(self):
        import hashlib
        from tempfile import TemporaryDirectory
        from zipfile import ZipFile
        with TemporaryDirectory() as directory:
            root = Path(directory)
            notice = root / "docs/licenses/Npgsql-9.0.4.txt"
            notice.parent.mkdir(parents=True)
            notice.write_bytes(b"test notice")
            for row in self.data["providers"]:
                project = root / row["project"]
                (project.parent / "obj").mkdir(parents=True)
                project.write_text("<Project><PropertyGroup><IsPackable>false</IsPackable>"
                                   "<IsTestProject>true</IsTestProject><TargetFramework>net10.0"
                                   "</TargetFramework></PropertyGroup></Project>")
                key = row["package"] + "/" + row["version"]
                assets = project.parent / "obj/project.assets.json"
                assets.write_text(json.dumps({"targets": {"net10.0": {key: {}}}}))
                archive = root / key.lower() / (key.lower().replace("/", ".") + ".nupkg")
                archive.parent.mkdir(parents=True)
                kind, value = row["license"].split(":")
                with ZipFile(archive, "w") as package:
                    package.writestr("test.nuspec", '<package><metadata><id>' + row["package"] +
                                     '</id><version>' + row["version"] + '</version><license type="' +
                                     kind + '">' + value + '</license></metadata></package>')
                    if kind == "file":
                        package.writestr(value, notice.read_bytes())
                row["sha256"] = hashlib.sha256(archive.read_bytes()).hexdigest()
                row["termsSha256"] = hashlib.sha256(notice.read_bytes()).hexdigest()

            def run():
                return verify.inspect(self.data, root, root, "Azesp/factory-sandbox", "Azesp.FactorySandbox.sln", NOW)

            self.assertEqual(run(), ["Npgsql/9.0.4: pending", "Microsoft.Data.SqlClient.SNI.runtime/6.0.2: pending"])
            notice.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "notice"):
                run()
            notice.write_bytes(b"test notice")
            assets.write_text(assets.read_text().replace("6.0.2", "6.0.3"))
            with self.assertRaisesRegex(ValueError, "resolved version"):
                run()
            project.write_text(project.read_text().replace("false", "true"))
            with self.assertRaisesRegex(ValueError, "IsPackable"):
                run()

class RedirectTests(unittest.TestCase):
    target = ("https://" + metadata.CDN + "/prefix/docker/registry/v2/blobs/sha256/00/"
              + metadata.CONFIG + "/data")

    def fetch(self, locations, raw=b"{}"):
        from io import BytesIO
        redirects = [metadata.HTTPError(metadata.ORIGIN, 307, "", {"Location": location}, BytesIO())
                     for location in locations]
        with patch.object(metadata, "build_opener") as builder:
            send = builder.return_value.open
            send.side_effect = redirects + [BytesIO(raw)]
            result = metadata.get(metadata.ORIGIN)
            for call in send.call_args_list:
                self.assertEqual(call.args[0].header_items(), [("Accept", "application/json")])
            return result

    def test_allowed(self):
        self.assertEqual(self.fetch([self.target, self.target + "?next=1"]), b"{}")

    def test_forbidden(self):
        for url in (self.target.replace("https:", "http:"), self.target + "/layer",
                    self.target.replace(metadata.CDN, "other.example"),
                    self.target.replace(metadata.CDN, "user@" + metadata.CDN),
                    self.target.replace(metadata.CDN, metadata.CDN + ":8080")):
            with self.subTest(url=url), self.assertRaises(ValueError):
                self.fetch([url])

    def test_loop_and_limit(self):
        with self.assertRaisesRegex(ValueError, "loop"):
            self.fetch([self.target] * 2)
        with self.assertRaises(ValueError):
            self.fetch([self.target + "?n=" + str(i) for i in range(3)])

    def test_oversize(self):
        with self.assertRaisesRegex(ValueError, "size"):
            self.fetch([self.target], b"x" * (metadata.LIMIT + 1))

    def test_wrong_config_hash(self):
        import hashlib
        manifest = json.dumps({"config": {"digest": "sha256:" + metadata.CONFIG}}).encode()
        image = dict(source="fixture", platformDigest="sha256:" + hashlib.sha256(manifest).hexdigest())
        with patch.object(metadata, "get", side_effect=[manifest, b"wrong"]):
            with self.assertRaisesRegex(ValueError, "config hash"):
                metadata.sql(image)

class DiagnosticTests(unittest.TestCase):
    def run_check(self, replies, expected=1):
        from contextlib import redirect_stdout
        from io import StringIO
        output = StringIO()
        rows = verify.load_registry(verify.REGISTRY.read_bytes())["providers"]
        with patch.object(metadata, "build_opener") as builder, redirect_stdout(output):
            builder.return_value.open.side_effect = replies
            self.assertEqual(metadata.check_rows(rows), expected)
        self.assertIn("execution remain uncleared", output.getvalue())
        self.assertNotIn("private-marker", output.getvalue())
        return output.getvalue()

    def test_http_status_without_url_and_continue(self):
        from io import BytesIO
        error = metadata.HTTPError("https://example.invalid/private-marker", 403,
                                   "private-marker", {}, BytesIO())
        output = self.run_check([error, BytesIO(b"private-marker")])
        self.assertIn("Npgsql unverified HTTP 403", output)
        self.assertIn("unverified SQL manifest", output)

    def test_missing_platform_and_network_error(self):
        from io import BytesIO
        output = self.run_check([BytesIO(b'{"name":"17.6","images":[]}'),
                                 OSError("private-marker")])
        self.assertIn("expected one postgres linux/amd64 entry", output)
        self.assertIn("unverified OSError", output)

    def test_digest_drift_and_invalid_payload(self):
        from io import BytesIO
        tag = {"name": "17.6", "images": [
            {"os": "linux", "architecture": "amd64", "digest": "private-marker"}]}
        output = self.run_check([BytesIO(json.dumps(tag).encode()), BytesIO(b"bad")])
        self.assertIn("postgres platform digest", output)
        output = self.run_check([BytesIO(b"private-marker"), BytesIO(b"bad")])
        self.assertIn("JSONDecodeError", output)

    def test_valid_drift_is_visible_but_denied(self):
        from io import BytesIO
        observed = "sha256:" + "a" * 64
        tag = {"name": "17.6", "images": [
            {"os": "linux", "architecture": "amd64", "digest": observed}]}
        output = self.run_check([BytesIO(json.dumps(tag).encode()), BytesIO(b"bad")])
        self.assertIn("linux/amd64 observed " + observed, output)
        self.assertIn("platform digest mismatch", output)

    def test_malformed_observation_is_never_printed(self):
        from io import BytesIO
        for digest in ("sha256:" + "a" * 64 + "\nprivate-marker", None, "sha256:" + "A" * 64):
            tag = {"name": "17.6", "images": [
                {"os": "linux", "architecture": "amd64", "digest": digest}]}
            output = self.run_check([BytesIO(json.dumps(tag).encode()), BytesIO(b"bad")])
            self.assertIn("digest format", output)
            self.assertNotIn("linux/amd64 observed", output)

    def test_redirect_denial_reports_only_the_failed_rule(self):
        from io import BytesIO
        import hashlib
        manifest = json.dumps({"config": {"digest": "sha256:" + metadata.CONFIG}}).encode()
        image = {"source": "https://example.invalid/manifest",
                 "platformDigest": "sha256:" + hashlib.sha256(manifest).hexdigest()}
        target = RedirectTests.target
        for destination, reason in (
                (target.replace("https:", "http:"), "scheme"),
                (target.replace(metadata.CDN, "other.invalid"), "authority"),
                (target + "#x", "fragment"),
                (target.replace("/prefix/", "/../"), "path encoding"),
                (target.replace(metadata.CONFIG, "wrong"), "config path")):
            error = metadata.HTTPError(metadata.ORIGIN, 307, "", {
                "Location": destination + "?private-marker"}, BytesIO())
            with patch.object(metadata, "build_opener") as builder:
                send = builder.return_value.open
                send.side_effect = [BytesIO(manifest), error]
                with self.assertRaises(metadata.MetadataFailure) as caught:
                    metadata.sql(image)
                self.assertEqual(str(caught.exception), "redirect " + reason)
                self.assertEqual(send.call_count, 2)

    def test_success_remains_metadata_only(self):
        with patch.object(metadata, "postgres") as pg, patch.object(metadata, "sql") as sql:
            self.run_check([], expected=0)
            pg.assert_called_once()
            sql.assert_called_once()


class WorkflowTests(unittest.TestCase):
    def exercise(self, solution, components, repository="Azesp/factory-sandbox"):
        import os
        import subprocess
        from tempfile import TemporaryDirectory
        from textwrap import dedent
        root = verify.BASE.parents[1]
        workflow = (root / ".github/workflows/dotnet-sbom.yml").read_text()
        self.assertIn("    env:\n      SOLUTION: ${{ inputs.solution }}", workflow)
        script = dedent(workflow.split("id: licenses\n        run: |\n")[1].split("      - name:")[0])
        with TemporaryDirectory() as directory:
            temp = Path(directory)
            (temp / ".azesp-contract").symlink_to(root)
            (temp / "sbom").mkdir()
            (temp / "sbom/bom.json").write_text(json.dumps(
                {"bomFormat": "CycloneDX", "components": components}))
            env = {"PATH": os.environ["PATH"], "RUNNER_TEMP": directory, "PYTHONDONTWRITEBYTECODE": "1"}
            if repository is not None:
                env["GITHUB_REPOSITORY"] = repository
            if solution is not None:
                env["SOLUTION"] = solution
            run = subprocess.run(["bash", "-eo", "pipefail", "-c", script], cwd=temp,
                                 env=env, capture_output=True, text=True)
            report = json.loads((temp / "sbom/license-compliance.json").read_bytes())
            return run.returncode, report["passed"], run.stderr

    def test_solutions_and_missing_inputs(self):
        for solution in ("Azesp.FactorySandbox.sln", "./Azesp.FactorySandbox.slnx"):
            code, passed, error = self.exercise(solution, [])
            self.assertEqual((code, passed), (1, True))
            self.assertTrue("csproj" in error or "expired" in error, error)
        for repo, solution in (("Azesp/factory-sandbox", None), (None, "other.sln")):
            self.assertEqual(self.exercise(solution, [], repo)[:2], (1, True))

    def test_alternate_graph(self):
        packages = [{"name": "Npgsql", "licenses": [{"license": {"id": "MIT"}}]}]
        nested = [{"name": "parent", "licenses": [{"expression": "MIT"}], "components": packages}]
        self.assertEqual(self.exercise("alternate.sln", nested)[:2], (1, True))
        self.assertEqual(self.exercise("unrelated.sln", [])[:2], (0, True))
        self.assertEqual(self.exercise("alternate.sln", nested, "Azesp/other")[:2], (0, True))
        self.assertEqual(self.exercise("tests/Azesp.SqlServer.Tests/Azesp.SqlServer.Tests.csproj", [])[:2],
                         (1, True))

    def test_spdx_failure_preserved(self):
        for name in ("Npgsql", "other"):
            self.assertEqual(self.exercise("other.sln", [{"name": name}])[:2], (1, False))


class DispatchTests(unittest.TestCase):
    def test_dispatch_contract(self):
        import re
        workflow = (verify.BASE.parents[1] / ".github/workflows/provider-metadata.yml").read_text()
        guard, = re.findall(r"^    if: (.+)$", workflow, re.M)
        # Interpret only exact equality joined by AND. Fail on new syntax.
        clauses = [re.fullmatch(r"github\.(\w+) == '([^']+)'", item).groups()
                   for item in guard.split(" && ")]
        def allows(**changes):
            context = dict(event_name="workflow_dispatch", repository="Azesp/devops",
                           ref="refs/heads/main", ref_protected=False) | changes
            return all(context[key] == value for key, value in clauses)
        self.assertTrue(allows())
        self.assertTrue(allows(ref_protected=True))
        for change in (dict(repository="other/devops"), dict(ref="refs/heads/other"),
                       dict(ref="refs/tags/main"), dict(event_name="pull_request"),
                       dict(event_name="push"), dict(event_name="pull_request_target")):
            self.assertFalse(allows(**change))
        self.assertEqual(workflow.replace(guard, "GUARD"), """name: Provider manifest evidence only
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  metadata:
    if: GUARD
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          ref: ${{ github.sha }}
          persist-credentials: false
          sparse-checkout: reporting/providers
          sparse-checkout-cone-mode: false
      - run: python3 -I -B reporting/providers/metadata.py
""")

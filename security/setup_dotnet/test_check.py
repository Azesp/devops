import hashlib
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs

import check


class Enforcement(unittest.TestCase):
    def setUp(self):
        self.record, self.files, self.rows = check.policy(check.HERE)
        self.env = dict(GITHUB_REPOSITORY="Azesp/devops", GITHUB_JOB="fixture",
                        RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS="Linux", RUNNER_ARCH="X64",
                        ImageOS="ubuntu24", GITHUB_REF="refs/pull/72/merge",
                        GITHUB_WORKFLOW_REF="Azesp/devops/" + self.record["workflow"] +
                                            "@refs/pull/72/merge")
        self.call = dict(action="actions/setup-dotnet", commit=self.record["commit"],
                         inputs={"dotnet-version": "10.0.x"}, purpose="isolated development CI",
                         product_outputs=[])

    def scope(self, env=None, call=None, runner="2.327.1", node="v24.22.3"):
        check.check_scope(self.record, env or self.env, call or self.call, runner, node)

    def test_time(self):
        for instant in ("2026-12-12T00:00:00", "2027-03-11T23:59:59"):
            check.check_time(self.record, datetime.fromisoformat(instant).replace(tzinfo=timezone.utc))
        for instant in ("2026-12-11T23:59:59", "2027-03-12T00:00:00", "2027-03-13T00:00:00"):
            with self.assertRaises(ValueError):
                check.check_time(self.record, datetime.fromisoformat(instant).replace(tzinfo=timezone.utc))

    def test_context(self):
        self.scope()
        for key in self.env:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.scope(env={**self.env, key: "other"})
        for key in ("INPUT_CACHE", "DOTNET_CHECK_LATEST", "NUGET_AUTH_TOKEN", "DOTNET_INSTALL_DIR"):
            with self.assertRaises(ValueError):
                self.scope(env={**self.env, key: ""})
        for runner in ("2.327.0", "", "2.327.1-preview"):
            with self.assertRaises(ValueError):
                self.scope(runner=runner)
        with self.assertRaises(ValueError):
            self.scope(node="v20.0.0")

    def test_forbidden_invocations(self):
        for key in ("cache", "source-url", "architecture", "auth", "workloads", "dotnet-version"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.scope(call={**self.call, "inputs": {**self.call["inputs"], key: "other"}})
        for delta in (dict(action="other"), dict(commit="v6.1.0"), dict(purpose="product"),
                      dict(product_outputs=["dist/setup/index.js"])):
            with self.assertRaises(ValueError):
                self.scope(call={**self.call, **delta})

    def test_evidence(self):
        check.verified(check.ROOT / self.record["workflow"], self.record["workflow_sha256"])
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ("decision.json", "inventory.tsv", "files.json"):
                shutil.copy(check.HERE / name, root)
            for path in list(root.iterdir()):
                original = path.read_bytes()
                path.unlink()
                with self.assertRaises(ValueError):
                    check.policy(root)
                path.write_bytes(original + b" ")
                with self.assertRaises(ValueError):
                    check.policy(root)
                path.write_bytes(original)

    def test_tree(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            files = {}
            for name in (*self.record["entry_points"], "LICENSE", "package-lock.json"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(name.encode())
                files[name] = hashlib.sha256(path.read_bytes()).hexdigest()
            record = dict(self.record, entry_points={n: files[n] for n in self.record["entry_points"]})
            check.check_tree(root, record, files, record["commit"])
            with self.assertRaises(ValueError):
                check.check_tree(root, record, files, "other")
            for name in files:
                (root / name).write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    check.check_tree(root, record, files, record["commit"])
                (root / name).write_bytes(name.encode())
            (root / "extra").symlink_to(root / "LICENSE")
            with self.assertRaises(ValueError):
                check.check_tree(root, record, files, record["commit"])

    def test_refresh(self):
        def fetch(path):
            if path.endswith("latest"):
                return {"tag_name": "v6.1.0"}
            if "/commits/" in path:
                return {"sha": self.record["commit"]}
            spec = parse_qs(path.split("?")[1])["affects"][0]
            name = spec.rsplit("@", 1)[0]
            expected = {"minimatch": [("GHSA-c859-jr93-m5j4", "medium"),
                                       ("GHSA-g3hv-75wg-m249", "medium")],
                        "fast-xml-parser": [("GHSA-7cfw-w2rf-f3jc", "medium"),
                                            ("GHSA-474x-hrwr-fgx4", "low")]}
            return [dict(withdrawn_at=None, ghsa_id=ghsa, severity=level,
                         vulnerabilities=[dict(package=dict(ecosystem="npm", name=name))])
                    for ghsa, level in expected.get(name, [])]

        check.refresh(self.record, self.rows, fetch)
        for match, replacement in (("latest", {"tag_name": "v6.1.1"}), ("/commits/", {"sha": "x"}),
                                   ("minimatch", []), ("actions&", [None] * 100)):
            with self.subTest(match=match), self.assertRaises(ValueError):
                check.refresh(self.record, self.rows, lambda p: replacement if match in p else fetch(p))

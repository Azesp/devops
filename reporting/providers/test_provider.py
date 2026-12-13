import json
from pathlib import Path
import unittest
from unittest.mock import patch

import metadata
import verify
from schema import unique, validate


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
        self.data["revalidateBy"] = "2000-01-01T00:00:00Z"
        with self.assertRaisesRegex(ValueError, "expired"):
            validate(self.data)

    def test_wrong_caller(self):
        with self.assertRaisesRegex(ValueError, "caller"):
            verify.inspect(self.data, Path(), Path(), "Azesp/other", "Azesp.FactorySandbox.sln")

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
                return verify.inspect(self.data, root, root, "Azesp/factory-sandbox", "Azesp.FactorySandbox.sln")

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

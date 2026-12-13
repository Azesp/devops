"""Additional denial gate. No v1 decision can override SPDX findings."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
from xml.etree import ElementTree
from zipfile import ZipFile

BASE = Path(__file__).resolve().parent
REGISTRY = BASE / "registry.json"
REVISION = "4c92134c1ded86d15b438596df80ca383d06144b"
MANIFEST_SHA256 = "c7ba55c73bcff4557f6bf2f6fcf0458cb36e03b2e0086fd24c86dbe3f330e9c8"


def snapshot(raw, schema, registry):
    if hashlib.sha256(raw).hexdigest() != MANIFEST_SHA256:
        raise ValueError("Unreviewed source manifest")
    expected = {"revision": REVISION, "schema.py": hashlib.sha256(schema).hexdigest(),
                "registry.json": hashlib.sha256(registry).hexdigest()}
    if json.loads(raw) != expected:
        raise ValueError("Source revision or snapshot mismatch")


def check_snapshot(raw):
    snapshot((BASE / "source.json").read_bytes(), (BASE / "schema.py").read_bytes(), raw)


check_snapshot(REGISTRY.read_bytes())
sys.path.insert(0, str(BASE))
from schema import fresh, require, unique, validate


def load_registry(raw):
    check_snapshot(raw)
    data = json.loads(raw, object_pairs_hook=unique)
    validate(data)
    return data


def eligible_time(data, now):
    require(fresh(data, now), "expired")


def match(row, name, version, archive, notice):
    require((name, version) == (row["package"], row["version"]), "package identity")
    require(hashlib.sha256(archive.read_bytes()).hexdigest() == row["sha256"], "archive")
    with ZipFile(archive) as z:
        manifest, = [n for n in z.namelist() if n.endswith(".nuspec")]
        meta = ElementTree.fromstring(z.read(manifest)).find("{*}metadata")
        require((meta.findtext("{*}id"), meta.findtext("{*}version")) == (name, version), "manifest")
        license_node, = meta.findall("{*}license")
        require(license_node.get("type") + ":" + license_node.text == row["license"], "terms")
        terms = z.read("LICENSE.txt") if row["license"] == "file:LICENSE.txt" else notice.read_bytes()
        require(hashlib.sha256(terms).hexdigest() == row["termsSha256"], "notice")


def inspect(data, root, cache, repository, solution, now):
    validate(data)
    eligible_time(data, now)
    scope = data["scope"]
    require(repository == scope["repository"] and solution in (scope["solution"], scope["solution"] + "x"), "caller")
    blocked = []
    for row in data["providers"]:
        project = root / row["project"]
        xml = ElementTree.parse(project)
        for prop, expected in (("IsPackable", "false"), ("IsTestProject", "true"),
                               ("TargetFramework", scope["framework"])):
            node, = xml.iter(prop)
            require(not node.attrib and node.text == expected, prop)
        assets = json.loads((project.parent / "obj/project.assets.json").read_bytes(), object_pairs_hook=unique)
        targets = assets["targets"]
        require(list(targets) == [scope["framework"]], "target")
        key, = [k for k in targets[scope["framework"]]
                if k.split("/")[0].lower() == row["package"].lower()]
        name, version = key.split("/")
        require((name, version) == (row["package"], row["version"]), "resolved version")
        archive = cache / key.lower() / (key.lower().replace("/", ".") + ".nupkg")
        match(row, name, version, archive, root / "docs/licenses/Npgsql-9.0.4.txt")
        # Schema v1 has no approved variant. Never map pending evidence to an exception.
        blocked.append(f"{key}: {row['decision']}")
    return blocked


def relevant(components):
    names = {"npgsql", "microsoft.data.sqlclient", "microsoft.data.sqlclient.sni.runtime",
             "testcontainers.mssql", "testcontainers.postgresql"}
    for component in components:
        name = component["name"].casefold()
        package = component.get("purl", "").casefold().split("@")[0].split("/")[-1]
        if name in names or package in names or relevant(component.get("components", [])):
            return True
    return False


def main():
    repository = os.environ["GITHUB_REPOSITORY"]
    solution = os.environ["SOLUTION"].strip()
    require(repository and solution, "caller")
    if repository.casefold() != "azesp/factory-sandbox":
        return
    solution = str(Path(solution))
    if solution not in ("Azesp.FactorySandbox.sln", "Azesp.FactorySandbox.slnx"):
        report = json.loads(Path(sys.argv[1]).read_bytes(), object_pairs_hook=unique)
        require(report["bomFormat"] == "CycloneDX" and isinstance(report["components"], list), "inventory")
        projects = {"Azesp.SqlServer.Tests.csproj", "Azesp.PostgreSql.Tests.csproj"}
        require(Path(solution).name not in projects and not relevant(report["components"]),
                "unsupported provider graph")
        return
    registry = load_registry(REGISTRY.read_bytes())
    cache = Path(os.environ.get("NUGET_PACKAGES") or Path.home() / ".nuget/packages")
    denied = inspect(registry, Path.cwd(), cache, repository, solution, datetime.now(timezone.utc))
    sys.exit("Provider clearance required: " + ", ".join(denied))


if __name__ == "__main__":
    main()

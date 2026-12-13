"""Additional denial gate. No v1 decision can override SPDX findings."""
import hashlib
import json
import os
from pathlib import Path
import sys
from xml.etree import ElementTree
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from schema import require, unique, validate

# Azesp/azesp-governance@16113d45b5fed392b6958ea1b4860566575e895c
REGISTRY = Path(__file__).with_name("registry.json")
SHA256 = "3406a0c5850b3eccc6885257a6fa349234c294d6882b6fe7fdf79eaa50414349"


def load_registry(raw):
    require(hashlib.sha256(raw).hexdigest() == SHA256, "unreviewed snapshot")
    data = json.loads(raw, object_pairs_hook=unique)
    validate(data)
    return data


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


def inspect(data, root, cache, repository, solution):
    validate(data)
    scope = data["scope"]
    require(repository == scope["repository"] and solution == scope["solution"], "caller")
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


if __name__ == "__main__":
    registry = load_registry(REGISTRY.read_bytes())
    cache = Path(os.environ.get("NUGET_PACKAGES") or Path.home() / ".nuget/packages")
    denied = inspect(registry, Path.cwd(), cache, os.environ["GITHUB_REPOSITORY"], os.environ["SOLUTION"])
    sys.exit("Provider clearance required: " + ", ".join(denied))

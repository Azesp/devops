"""Fail-closed A01–A06 preflight. Never execute the candidate or emit adoption authority."""
import csv
import hashlib
import io
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import platform
import re
import subprocess
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DECISION = "8eaed5ad67b0e3775e917a842b2ed0dbdcd2a2754682f99a805cf07e755811b9"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verified(path, digest):
    require(path.is_file() and not path.is_symlink(), f"Missing or linked file: {path}")
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest, f"Changed file: {path}")
    return data


def policy(directory):
    record = json.loads(verified(directory / "decision.json", DECISION))
    files = json.loads(verified(directory / "files.json", record["manifest_sha256"]))
    inventory = verified(directory / "inventory.tsv", record["inventory_sha256"])
    rows = list(csv.DictReader(io.StringIO(inventory.decode()), delimiter="\t"))
    require(len(rows) == 59 and sum("E06" in r["entries"] for r in rows) == 44,
            "Incomplete entry-point inventories")
    return record, files, rows


def check_time(record, now):
    start, end = (datetime.fromisoformat(record[key].replace("Z", "+00:00"))
                  for key in ("approved", "expires"))
    require(start <= now < end, "Outside approved UTC window")


def check_scope(record, env, invocation, runner_version, node_version):
    expected = {
        "GITHUB_REPOSITORY": record["repository"],
        "GITHUB_JOB": record["job"],
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux",
        "RUNNER_ARCH": record["architecture"],
        "ImageOS": "ubuntu24",
    }
    for key, value in expected.items():
        require(env.get(key) == value, f"Unapproved {key}")
    ref = env.get("GITHUB_REF", "")
    require(ref == "refs/heads/main" or re.fullmatch(r"refs/pull/[0-9]+/merge", ref),
            "Unexpected workflow ref")
    require(env.get("GITHUB_WORKFLOW_REF") ==
            f"{record['repository']}/{record['workflow']}@{ref}", "Unexpected workflow")
    require(re.fullmatch(r"\d+\.\d+\.\d+", runner_version)
            and tuple(map(int, runner_version.split("."))) >= (2, 327, 1), "Runner version")
    require(re.fullmatch(r"v24\.\d+\.\d+", node_version), "Node version")
    require(invocation == {k: record[k] for k in
                           ("action", "commit", "inputs", "purpose", "product_outputs")},
            "Invocation outside approval")
    for name in env:
        require(not name.upper().startswith(("INPUT_", "DOTNET_CHECK_LATEST", "NUGET_AUTH_TOKEN",
                                            "DOTNET_INSTALL_DIR", "DOTNET_INSTALL_SCRIPT",
                                            "DOTNET_INSTALL_ARCH", "NUGET_CREDENTIALPROVIDERS_PATH")),
                f"Unsupported override: {name}")


def check_tree(root, record, files, head):
    require(head == record["commit"] and not root.is_symlink(), "Wrong checkout")
    actual = set()
    for path in root.rglob("*"):
        relative = path.relative_to(root)
        if relative.parts[0] == ".git":
            continue
        require(not path.is_symlink(), "Linked upstream path")
        if not path.is_dir():
            actual.add(relative.as_posix())
    require(actual == set(files), "Unexpected upstream file set")
    for name, digest in files.items():
        verified(root / name, digest)
    for name, digest in record["entry_points"].items():
        require(files[name] == digest, "Entry-point mismatch")


def output(*args):
    return subprocess.check_output(args, text=True, timeout=30).strip()


def github(path):
    return json.loads(output("gh", "api", path))


def refresh(record, rows, fetch):
    release = fetch("repos/actions/setup-dotnet/releases/latest")
    require(release["tag_name"] == record["version"], "Reassess upstream release")
    tag = fetch("repos/actions/setup-dotnet/commits/" + record["version"])
    require(tag["sha"] == record["commit"], "Release tag changed")
    queries = [("actions", "actions/setup-dotnet@6.1.0", {})]
    for row in rows:
        expected = {item: level for level in ("critical", "high", "medium", "low")
                    for item in row[level].split(",") if item != "-"}
        queries.append(("npm", row["package"], expected))
    for ecosystem, spec, expected in queries:
        query = urlencode(dict(ecosystem=ecosystem, affects=spec, per_page=100))
        items = fetch("advisories?" + query)
        require(isinstance(items, list) and len(items) < 100, "Invalid or truncated advisory set")
        actual = {}
        for item in items:
            if item["withdrawn_at"] is None:
                require(any(v["package"]["ecosystem"] == ecosystem
                            and v["package"]["name"] == spec.rsplit("@", 1)[0]
                            for v in item["vulnerabilities"]), "Unexpected advisory package")
                actual[item["ghsa_id"]] = item["severity"]
        require(actual == expected, f"Reassess advisories for {spec}")


def worker_directory():
    pid = os.getppid()
    while pid > 1:
        process = Path("/proc") / str(pid)
        executable = (process / "exe").resolve(strict=True)
        if executable.name == "Runner.Worker":
            return executable.parent
        pid = int((process / "status").read_text().split("PPid:")[1].split()[0])
    raise ValueError("Hosted runner worker unavailable")


def main():
    record, files, rows = policy(HERE)
    check_time(record, datetime.now(timezone.utc))
    verified(ROOT / record["workflow"], record["workflow_sha256"])
    require(platform.machine() == "x86_64", "Unsupported hardware")
    worker = worker_directory()
    invocation = {"action": "actions/setup-dotnet", "commit": output(
        "git", "-C", str(ROOT / "upstream"), "rev-parse", "HEAD"),
        "inputs": {"dotnet-version": "10.0.x"}, "purpose": "isolated development CI",
        "product_outputs": []}
    check_scope(record, os.environ, invocation, output(worker / "Runner.Listener", "--version"),
                output(worker.parent / "externals/node24/bin/node", "--version"))
    check_tree(ROOT / "upstream", record, files, invocation["commit"])
    refresh(record, rows, github)
    check_time(record, datetime.now(timezone.utc))
    print("Verified both bundles, 59 packages and 60 advisory queries. Fixture only.")


if __name__ == "__main__":
    main()

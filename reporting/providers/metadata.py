"""Read only fixed public metadata endpoints. Never fetch an image layer."""
import hashlib
import json
from pathlib import Path
import sys
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPRedirectHandler, Request

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify import REGISTRY, load_registry, require


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def get(url, accept="application/json"):
    with build_opener(NoRedirect).open(Request(url, headers={"Accept": accept}), timeout=20) as response:
        raw = response.read(2097153)
        require(len(raw) <= 2097152, "metadata size")
        return raw


def postgres(image):
    tag = json.loads(get("https://hub.docker.com/v2/repositories/library/postgres/tags/17.6"))
    require(tag["name"] == "17.6", "tag")
    entry, = [x for x in tag["images"] if x["os"] == "linux" and x["architecture"] == "amd64"]
    require(entry["digest"] == image["platformDigest"], "postgres platform digest")
    print("PostgreSQL linux/amd64", entry["digest"])


def sql(image):
    raw = get(image["source"], "application/vnd.docker.distribution.manifest.v2+json")
    require("sha256:" + hashlib.sha256(raw).hexdigest() == image["platformDigest"], "SQL manifest")
    config = json.loads(raw)["config"]["digest"]
    require(config == "sha256:00ba1b9b25cb254d31590c6fbd3ba6368780a1a1e245bc923e4ff1593619ddcd", "config")
    print("MCR manifest matched", image["platformDigest"])
    raw = get("https://mcr.microsoft.com/v2/mssql/server/blobs/" + config)
    require("sha256:" + hashlib.sha256(raw).hexdigest() == config, "config hash")
    data = json.loads(raw)
    require((data["os"], data["architecture"]) == ("linux", "amd64"), "SQL platform")
    print("SQL linux/amd64 confirmed")


if __name__ == "__main__":
    rows = load_registry(REGISTRY.read_bytes())["providers"]
    checks = {"Npgsql": postgres, "Microsoft.Data.SqlClient.SNI.runtime": sql}
    failed = False
    for row in rows:
        try:
            checks[row["package"]](row["image"])
        except HTTPError as error:
            print(row["package"], "metadata unavailable, HTTP", error.code)
            failed = True
        except (OSError, ValueError, KeyError, TypeError) as error:
            print(row["package"], "unverified", type(error).__name__)
            failed = True
    print("Metadata only. Provenance, CVEs, terms and execution remain uncleared.")
    sys.exit(int(failed))

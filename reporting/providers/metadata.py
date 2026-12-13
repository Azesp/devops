"""Read only fixed public metadata endpoints. Never fetch an image layer."""
import hashlib
import json
from pathlib import Path
import sys
from urllib.parse import urlsplit
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPRedirectHandler, Request

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify import eligible_time, REGISTRY, load_registry, require


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


CONFIG = "00ba1b9b25cb254d31590c6fbd3ba6368780a1a1e245bc923e4ff1593619ddcd"
ORIGIN = "https://mcr.microsoft.com/v2/mssql/server/blobs/sha256:" + CONFIG
CDN = "centralus.data.mcr.microsoft.com"
LIMIT = 2097152


def get(url, accept="application/json"):
    # No cookie jar, credentials or inherited request headers. Only this config may redirect.
    config = url == ORIGIN
    visited = set()
    for hop in range(3):
        require(url not in visited, "redirect loop")
        visited.add(url)
        try:
            response = build_opener(NoRedirect).open(Request(url, headers={"Accept": accept}), timeout=20)
        except HTTPError as error:
            with error:
                require(config and error.code in (307, 308) and hop < 2, f"HTTP {error.code}")
                target = error.headers["Location"]
                require(target and not any(ord(c) <= 32 or ord(c) >= 127 for c in target), "redirect")
                dest = urlsplit(target)
                require(dest.scheme == "https" and dest.netloc in (CDN, CDN + ":443")
                        and not dest.fragment and "%" not in dest.path and chr(92) not in dest.path
                        and ".." not in dest.path.split("/")
                        and dest.path.endswith("/docker/registry/v2/blobs/sha256/00/" + CONFIG + "/data"),
                        "redirect destination")
                url = target
                continue
        with response:
            raw = response.read(LIMIT + 1)
            require(len(raw) <= LIMIT, "metadata size")
            return raw
    raise ValueError("redirect limit")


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
    require(config == "sha256:" + CONFIG, "config")
    print("MCR manifest matched", image["platformDigest"])
    raw = get(ORIGIN)
    require("sha256:" + hashlib.sha256(raw).hexdigest() == config, "config hash")
    data = json.loads(raw)
    require((data["os"], data["architecture"]) == ("linux", "amd64"), "SQL platform")
    print("SQL linux/amd64 confirmed")


if __name__ == "__main__":
    registry = load_registry(REGISTRY.read_bytes())
    eligible_time(registry, datetime.now(timezone.utc))
    rows = registry["providers"]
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

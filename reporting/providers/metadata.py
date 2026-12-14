"""Read only fixed public metadata endpoints. Never fetch an image layer."""
import hashlib
import json
import re
from pathlib import Path
import sys
from urllib.parse import urlsplit
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.request import build_opener, HTTPRedirectHandler, Request

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify import eligible_time, REGISTRY, load_registry


class MetadataFailure(ValueError):
    """Only fixed, locally defined reasons may be reported."""


def require(ok, reason):
    if not ok:
        raise MetadataFailure(reason)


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
                if not config or error.code not in (307, 308):
                    raise MetadataFailure(f"HTTP {int(error.code)}") from None
                require(hop < 2, "redirect limit")
                target = error.headers["Location"]
                require(target and not any(ord(c) <= 32 or ord(c) >= 127 for c in target), "redirect")
                dest = urlsplit(target)
                require(dest.scheme == "https", "redirect scheme")
                require(dest.netloc in (CDN, CDN + ":443"), "redirect authority")
                require(not dest.fragment, "redirect fragment")
                require("%" not in dest.path and chr(92) not in dest.path
                        and ".." not in dest.path.split("/"), "redirect path encoding")
                require(dest.path.endswith("/docker/registry/v2/blobs/sha256/00/" + CONFIG + "/data"),
                        "redirect config path")
                url = target
                continue
        with response:
            raw = response.read(LIMIT + 1)
            require(len(raw) <= LIMIT, "metadata size")
            return raw
    raise MetadataFailure("redirect limit")


def postgres(image):
    tag = json.loads(get("https://hub.docker.com/v2/repositories/library/postgres/tags/17.6"))
    require(tag["name"] == "17.6", "tag")
    matches = [x for x in tag["images"] if x["os"] == "linux" and x["architecture"] == "amd64"]
    require(len(matches) == 1, "expected one postgres linux/amd64 entry")
    entry = matches[0]
    observed = entry["digest"]
    require(isinstance(observed, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", observed),
            "postgres platform digest format")
    # Only normalized public identifiers may enter logs. Never adopt the observed value.
    print("PostgreSQL linux/amd64 observed", observed)
    require(observed == image["platformDigest"], "postgres platform digest mismatch")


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


def check_rows(rows):
    checks = {"Npgsql": postgres, "Microsoft.Data.SqlClient.SNI.runtime": sql}
    failed = False
    for row in rows:
        try:
            checks[row["package"]](row["image"])
        except MetadataFailure as error:
            print(row["package"], "unverified", str(error))
            failed = True
        except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
            # Raw exception text can contain response fragments or signed URLs.
            print(row["package"], "unverified", type(error).__name__)
            failed = True
    print("Metadata only. Provenance, CVEs, terms and execution remain uncleared.")
    return int(failed)


if __name__ == "__main__":
    registry = load_registry(REGISTRY.read_bytes())
    eligible_time(registry, datetime.now(timezone.utc))
    sys.exit(check_rows(registry["providers"]))

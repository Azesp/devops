import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def dependency_graph(bom):
    """Support flat component inventories only, with explicit dependsOn edges."""
    root = bom["metadata"]["component"]
    refs = set()
    if bom.get("services") or bom.get("compositions") or bom.get("formulation"):
        raise ValueError("Unsupported inventory graph")
    for component in [root, *bom["components"]]:
        ref = component["bom-ref"]
        if not isinstance(ref, str) or not ref.strip() or ref in refs:
            raise ValueError("Invalid or duplicate component reference")
        if component.get("components") or component.get("pedigree"):
            raise ValueError("Nested inventory is unsupported")
        refs.add(ref)

    edges = {}
    if not isinstance(bom["dependencies"], list):
        raise ValueError("Expected dependency list")
    for edge in bom["dependencies"]:
        source = edge["ref"]
        if set(edge) != {"ref", "dependsOn"} or source not in refs or source in edges:
            raise ValueError("Unsupported, unknown or duplicate dependency source")
        targets = edge["dependsOn"]
        if not isinstance(targets, list) or any(target not in refs for target in targets):
            raise ValueError("Unknown dependency target")
        if len(set(targets)) != len(targets):
            raise ValueError("Duplicate dependency target")
        edges[source] = targets
    if root["bom-ref"] not in edges:
        raise ValueError("Missing root dependency record")
    return edges


def convert(bom):
    if bom.get("bomFormat") != "CycloneDX":
        raise ValueError("Expected CycloneDX")
    edges = dependency_graph(bom)
    digest = hashlib.sha256(json.dumps(bom, sort_keys=True).encode()).hexdigest()
    packages = []
    relationships = []
    refs = {}
    for c in [bom["metadata"]["component"], *bom["components"]]:
        sid = "SPDXRef-Package-" + str(len(packages) + 1)
        refs[c["bom-ref"]] = sid
        licenses = c.get("licenses", [])
        declared = " AND ".join("(" + x + ")" for x in [l.get("expression") or l.get("license", {}).get("id") for l in licenses] if x) or "NOASSERTION"
        package = {"SPDXID": sid, "name": c["name"], "downloadLocation": "NOASSERTION", "filesAnalyzed": False, "licenseConcluded": "NOASSERTION", "licenseDeclared": declared, "copyrightText": "NOASSERTION"}
        if c.get("version"):
            package["versionInfo"] = c["version"]
        if c.get("purl"):
            package["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": c["purl"]}]
        packages.append(package)
        relationships.append({"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": sid})
    for source, targets in edges.items():
        for target in targets:
            relationships.append({"spdxElementId": refs[source], "relationshipType": "DEPENDS_ON",
                                  "relatedSpdxElement": refs[target]})
    return {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "Azesp dependency inventory", "documentNamespace": "https://github.com/Azesp/devops/sbom/" + digest, "creationInfo": {"created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "creators": ["Tool: Azesp-SBOM-Exporter-1.0"]}, "packages": packages, "relationships": relationships}

if __name__ == "__main__":
    Path(sys.argv[2]).write_text(json.dumps(convert(json.loads(Path(sys.argv[1]).read_text())), indent=2))

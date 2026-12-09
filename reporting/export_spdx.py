import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

def convert(bom):
    if bom.get("bomFormat") != "CycloneDX":
        raise ValueError("Expected CycloneDX")
    digest = hashlib.sha256(json.dumps(bom, sort_keys=True).encode()).hexdigest()
    packages = []
    relationships = []
    refs = {}
    def visit(components):
        for c in components:
            sid = "SPDXRef-Package-" + str(len(packages) + 1)
            ref = c.get("bom-ref")
            if ref:
                refs[ref] = sid
            licenses = c.get("licenses", [])
            declared = " AND ".join("(" + x + ")" for x in [l.get("expression") or l.get("license", {}).get("id") for l in licenses] if x) or "NOASSERTION"
            package = {"SPDXID": sid, "name": c["name"], "downloadLocation": "NOASSERTION", "filesAnalyzed": False, "licenseConcluded": "NOASSERTION", "licenseDeclared": declared, "copyrightText": "NOASSERTION"}
            if c.get("version"):
                package["versionInfo"] = c["version"]
            if c.get("purl"):
                package["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": c["purl"]}]
            packages.append(package)
            relationships.append({"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": sid})
            visit(c.get("components", []))
    root = bom.get("metadata", {}).get("component")
    if root:
        visit([root])
    visit(bom.get("components", []))
    if not packages:
        raise ValueError("SBOM has no project or dependency components")
    for d in bom.get("dependencies", []):
        for target in d.get("dependsOn", []):
            if d.get("ref") in refs and target in refs:
                relationships.append({"spdxElementId": refs[d["ref"]], "relationshipType": "DEPENDS_ON", "relatedSpdxElement": refs[target]})
    return {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "Azesp dependency inventory", "documentNamespace": "https://github.com/Azesp/devops/sbom/" + digest, "creationInfo": {"created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "creators": ["Tool: Azesp-SBOM-Exporter-1.0"]}, "packages": packages, "relationships": relationships}

if __name__ == "__main__":
    Path(sys.argv[2]).write_text(json.dumps(convert(json.loads(Path(sys.argv[1]).read_text())), indent=2))

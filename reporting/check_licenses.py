import json
import sys
from spdx_expression import permitted
from pathlib import Path

def check(bom, policy):
    if bom.get("bomFormat") != "CycloneDX" or not isinstance(bom.get("components"), list):
        raise ValueError("Invalid CycloneDX report")
    allowed = set(policy["allowed"])
    findings = []
    def visit(components):
        for component in components:
            licenses = component.get("licenses", [])
            ids = [entry.get("expression") or entry.get("license", {}).get("id") for entry in licenses]
            if not ids or any(not permitted(value, allowed) for value in ids):
                findings.append({"component": component["name"], "version": component.get("version"), "licenses": ids, "status": "blocked"})
            visit(component.get("components", []))
    visit(bom["components"])
    return findings

if __name__ == "__main__":
    bom, policy = [json.loads(Path(p).read_text()) for p in sys.argv[1:3]]
    findings = check(bom, policy)
    Path(sys.argv[3]).write_text(json.dumps({"passed": not findings, "findings": findings}, indent=2))
    sys.exit(bool(findings))

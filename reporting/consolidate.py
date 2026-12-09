import argparse
import html
import json
from pathlib import Path
from validate_report import validate

def aggregate(root, expected):
    reports = {}
    for path in sorted(root.rglob("report.json")):
        report = validate(path)
        category = report["category"]
        if category in reports:
            raise ValueError("Duplicate report category: " + category)
        reports[category] = report
    missing = sorted(set(expected) - reports.keys())
    passed = bool(expected) and not missing and all(r["qualityGate"]["passed"] for r in reports.values())
    return {"schemaVersion": "1.0", "passed": passed, "missing": missing, "reports": list(reports.values())}

def render(result):
    rows = "".join("<tr><td>" + html.escape(r["category"]) + "</td><td>" + html.escape(r["status"]) + "</td><td>" + str(r["qualityGate"]["passed"]) + "</td></tr>" for r in result["reports"])
    return '<!doctype html><html lang="en"><meta charset="utf-8"><title>Engineering quality report</title><h1>Engineering quality report</h1><p>Gate: ' + ("PASS" if result["passed"] else "FAIL") + "</p><p>Missing: " + html.escape(", ".join(result["missing"])) + "</p><table><thead><tr><th>Category</th><th>Status</th><th>Gate passed</th></tr></thead><tbody>" + rows + "</tbody></table></html>"

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected", nargs="+", required=True)
    args = parser.parse_args()
    result = aggregate(args.input, args.expected)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "summary.json").write_text(json.dumps(result, indent=2))
    (args.output / "index.html").write_text(render(result))
    raise SystemExit(0 if result["passed"] else 1)

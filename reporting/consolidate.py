import argparse
import html
import os
import json
from pathlib import Path
from validate_report import validate

def verify_details(folder, report, category):
    if category not in ("build","test","coverage"):
        return
    declared = {a["path"] for a in report["artifacts"]}
    required = {category+suffix for suffix in ("-summary.json","-details.json","-report.html","-report.md",".log")}
    if category == "build":
        required.add("restore.log")
    if not required <= declared or any(not (folder/name).stat().st_size for name in required):
        raise ValueError("Missing detailed evidence")
    data = json.loads((folder/(category+"-details.json")).read_text())
    records = data.pop("records")
    if data != json.loads((folder/(category+"-summary.json")).read_text()) or not isinstance(records,list):
        raise ValueError("Inconsistent details")
    if report["qualityGate"]["passed"]:
        if not records or data["errors"] or data["status"] != "PASS":
            raise ValueError("Empty successful evidence")
        if category == "test":
            counts = report["summary"]
            passed = sum(case["outcome"] == "Passed" for case in records)
            skipped = sum(case["outcome"] in ("NotExecuted","Skipped") for case in records)
            if (len(records) != counts["total"] or passed != counts["passed"] or skipped != counts["skipped"]
                    or len({case["executionId"] for case in records}) != len(records)):
                raise ValueError("Test case mismatch")
        for phase in {"test":["test"],"build":["restore","build"],"coverage":["coverage"]}[category]:
            if data["metadata"]["commands"][phase]["exitCode"] != 0:
                raise ValueError("Command failed")


def aggregate(root, expected):
    reports, details = {}, {}
    for path in sorted(root.rglob("report.json")):
        report = validate(path)
        category = report["category"]
        if category in reports:
            raise ValueError("Duplicate report category: " + category)
        if os.getenv("REQUIRE_DETAILS") == "true":
            if report["runId"] != os.environ["GITHUB_RUN_ID"]:
                raise ValueError("Stale run")
            verify_details(path.parent, report, category)
        sidecar = path.parent / (category + "-summary.json")
        if sidecar.exists():
            data = json.loads(sidecar.read_text())
            metadata = data["metadata"]
            for field, key in (("sha","GITHUB_SHA"), ("run","GITHUB_RUN_ID"),
                               ("attempt","GITHUB_RUN_ATTEMPT"), ("repository","GITHUB_REPOSITORY")):
                if os.getenv(key) and metadata.get(field) != os.environ[key]:
                    raise ValueError("Stale execution evidence")
            if report["runId"] != metadata["run"] or (data["status"] == "PASS") != report["qualityGate"]["passed"]:
                raise ValueError("Inconsistent sidecar")
            details[category] = {k:data.get(k, []) for k in ("metrics","slowest","errors","failures")}
        reports[category] = report
    missing = sorted(set(expected) - reports.keys())
    passed = bool(expected) and not missing and all(r["qualityGate"]["passed"] for r in reports.values())
    return {"schemaVersion": "1.0", "details": details, "repository": os.getenv("GITHUB_REPOSITORY"), "sha": os.getenv("GITHUB_SHA"), "passed": passed, "missing": missing, "reports": list(reports.values())}

def render(result):
    rows = []
    for report in result["reports"]:
        name = report["category"]
        target = f"reports/{name}/report.json"
        if any(a["path"] == "index.html" for a in report["artifacts"]):
            target = f"reports/{name}/index.html"
        detail = result["details"].get(name, report["summary"])
        rows.append(f'<tr><th><a href="{target}">{name}</a></th><td>{report["status"]}</td>'
                    f'<td>{report["durationMs"]}</td><td><pre>{html.escape(json.dumps(detail, indent=2))}</pre></td></tr>')
    status = "PASS" if result["passed"] else "FAIL"
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><title>Engineering quality report</title>'
            f'<h1>Engineering quality · {status}</h1><p>{html.escape(str(result["repository"]))} {html.escape(str(result["sha"]))}</p>'
            f'<p>Missing: {html.escape(", ".join(result["missing"]))}</p>'
            f'<p>{html.escape(result.get("validationFailure", ""))}</p>'
            '<p>Open the extracted engineering evidence archive for category links.</p>'
            '<table><thead><tr><th>Category</th><th>Status</th><th>Milliseconds</th><th>Metrics</th></tr></thead>'
            '<tbody>' + "".join(rows) + '</tbody></table></html>')

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected", nargs="+", required=True)
    args = parser.parse_args()
    try:
        result = aggregate(args.input, args.expected)
    except Exception as error:
        # Preserve a failing diagnosis without echoing untrusted payloads.
        result = dict(schemaVersion="1.0", repository=os.getenv("GITHUB_REPOSITORY"),
                      sha=os.getenv("GITHUB_SHA"), passed=False, missing=args.expected, reports=[],
                      details={}, validationFailure=type(error).__name__)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "summary.json").write_text(json.dumps(result, indent=2))
    (args.output / "index.html").write_text(render(result))
    raise SystemExit(0 if result["passed"] else 1)

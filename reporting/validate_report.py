import json
import sys
from pathlib import Path
from jsonschema import Draft202012Validator

def validate(path):
    path = Path(path)
    if path.stat().st_size > 2_000_000:
        raise ValueError("Report exceeds size limit")
    report = json.loads(path.read_text(encoding="utf-8"))
    schema = json.loads((Path(__file__).parent / "schemas/report-v1.schema.json").read_text())
    Draft202012Validator(schema).validate(report)
    s = report["summary"]
    if s["total"] != s["passed"] + s["failed"] + s["skipped"]:
        raise ValueError("Inconsistent test counts")
    if report["qualityGate"]["passed"] and (report["status"] != "passed" or s["failed"]):
        raise ValueError("Inconsistent quality gate")
    root = path.resolve().parent
    for artifact in report["artifacts"]:
        target = (root / artifact["path"]).resolve()
        if not target.is_relative_to(root) or not target.is_file():
            raise ValueError("Invalid or missing artifact")
    return report

if __name__ == "__main__":
    try:
        validate(sys.argv[1])
    except Exception:
        sys.exit("Report validation failed")
    print("Report validation passed")

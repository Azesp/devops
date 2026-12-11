import re
import json
import os
import sys

HEADINGS = ["Linked issue", "Objective and expected outcomes", "Changes and scope",
            "Acceptance criteria and evidence", "Validation", "Security and compatibility",
            "Risks and rollback", "Review checklist", "Automated engineering quality"]
CHECKS = ["Issue exists and scope matches", "Applicable checks passed",
          "No secrets or unrelated changes", "Documentation and handover updated",
          "Outcomes verified or outstanding work documented", "Required approvals obtained"]

def validate(body):
    body = re.sub(r"<!--.*?-->", "", body or "", flags=re.S)
    parts = re.split(r"(?m)^##[ \t]+([^\n]+)\s*$", body)
    if [x.strip() for x in parts[1::2]] != HEADINGS:
        return ["Canonical headings missing, duplicated or out of order"]
    sections = dict(zip(HEADINGS, parts[2::2]))
    errors = [f"Empty section: {h}" for h, v in sections.items() if not v.strip()]
    if not re.search(r"(?im)\b(?:refs|closes|fixes|resolves)\s+(?:[\w.-]+/[\w.-]+)?#[1-9]\d*\b", sections["Linked issue"]):
        errors.append("Missing linked issue")
    for check in CHECKS:
        if not re.search(r"(?m)^- \[[ xX]\] " + re.escape(check) + r"\s*$", sections["Review checklist"]):
            errors.append("Missing checklist item: " + check)
    return errors

if __name__ == "__main__":
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
        event = json.load(f)
    errors = validate(event.get("pull_request", {}).get("body"))
    for error in errors:
        print(error)
    sys.exit(bool(errors))

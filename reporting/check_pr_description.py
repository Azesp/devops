import re
import json
import os
import sys

HEADINGS = ["Linked issue", "Objective and expected outcomes", "Changes and scope",
            "Acceptance criteria and evidence", "Validation", "Security and compatibility",
            "Risks and rollback", "Author checklist", "Reviewer checklist", "Reviewer decision", "Automated engineering quality"]
AUTHOR_CHECKS = ["Issue exists and scope matches","Coding and architecture standards followed","Applicable tests added or updated","Dependency suitability and licensing verified","No secrets or unrelated changes","Documentation and handover updated","Applicable checks passed","Risks and rollback documented"]
REVIEWER_CHECKS = ["Acceptance criteria and edge cases reviewed","Architecture and maintainability reviewed","Security and dependency risks reviewed","Tests and negative scenarios reviewed","Exact-head CI evidence reviewed","Compatibility and rollback reviewed","No unresolved blocking findings"]

def validate(body):
    body = re.sub(r"<!--.*?-->", "", body or "", flags=re.S)
    parts = re.split(r"(?m)^##[ \t]+([^\n]+)\s*$", body)
    if [x.strip() for x in parts[1::2]] != HEADINGS:
        return ["Canonical headings missing, duplicated or out of order"]
    sections = dict(zip(HEADINGS, parts[2::2]))
    errors = [f"Empty section: {h}" for h, v in sections.items() if not v.strip()]
    if not re.search(r"(?im)\b(?:refs|closes|fixes|resolves)\s+(?:[\w.-]+/[\w.-]+)?#[1-9]\d*\b", sections["Linked issue"]):
        errors.append("Missing linked issue")
    for heading, checks in [("Author checklist", AUTHOR_CHECKS), ("Reviewer checklist", REVIEWER_CHECKS)]:
        for check in checks:
            pattern = r"(?m)^- (?:\\[[ xX]\\] " + re.escape(check) + r"|\\[N/A\\] " + re.escape(check) + r" — \\S[^\\n]*)\\s*$"
            if not re.search(pattern, sections[heading]):
                errors.append("Missing checklist item: " + check)
    if not re.search(r"(?im)^Decision: (pending|approved|changes requested|blocked)\\s*$", sections["Reviewer decision"]):
        errors.append("Missing reviewer decision")
    return errors

if __name__ == "__main__":
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
        event = json.load(f)
    errors = validate(event.get("pull_request", {}).get("body"))
    for error in errors:
        print(error)
    sys.exit(bool(errors))

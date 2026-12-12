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
            pattern = r"(?m)^- (?:\[[ xX]\] " + re.escape(check) + r"|\[N/A\] " + re.escape(check) + r" — \S[^\n]*)\s*$"
            if not re.search(pattern, sections[heading]):
                errors.append("Missing checklist item: " + check)
    if not re.search(r"(?im)^Decision: (pending|approved|changes requested|blocked)\s*$", sections["Reviewer decision"]):
        errors.append("Missing reviewer decision")
    return errors

DEVELOPMENT_PREFIXES = {"codex", "chatgpt", "kiro", "opencode", "feature", "fix", "hotfix"}


def validate_event(event):
    """Check format only. Branch names do not authenticate writers or approve work."""
    pr = event.get("pull_request")
    if not isinstance(pr, dict):
        return ["Missing pull request"]
    errors = validate(pr.get("body"))
    head = pr.get("head")
    branch = head.get("ref") if isinstance(head, dict) else None
    if not isinstance(branch, str) or not branch.strip():
        errors.append("Missing pull request head branch")
    else:
        prefix, _, suffix = branch.partition("/")
        if prefix in DEVELOPMENT_PREFIXES and not re.fullmatch(
                r"[1-9][0-9]*-[a-z0-9]+(?:-[a-z0-9]+)*", suffix):
            errors.append("Expected development branch prefix/<positive-local-issue>-<lowercase-slug>")
    return errors


if __name__ == "__main__":
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
        event = json.load(f)
    errors = validate_event(event)
    for error in errors:
        print(error)
    sys.exit(bool(errors))

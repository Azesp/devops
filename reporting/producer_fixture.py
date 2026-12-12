"""Synthetic #20 outcome contract. No tool parser, publisher or production entry point."""
from collections import Counter

TOOLS = {"api": "API Tester", "database": "DbDeploy"}
SUCCESS = {
    "api": {"ASSERT_OK", "CONTRACT_OK", "LATENCY_OK"},
    "database": {"DRY_RUN_CLEAN", "MIGRATION_OK", "RECOVERY_VERIFIED"},
}
FAILURE = {
    "api": {"ASSERT_FAILED", "CONTRACT_FAILED", "LATENCY_EXCEEDED",
            "MUTED_FAILURE", "REBASE_PENDING"},
    "database": {"DRIFT", "BREAKING_CHANGE", "OVERRIDE_UNREVIEWED",
                 "MIGRATION_FAILED", "ROLLBACK", "RECOVERY_PENDING"},
}
MESSAGES = {
    "failed": "Required check did not pass.",
    "error": "Execution did not complete.",
    "skipped": "Required check was skipped.",
}


def classify(category, code):
    if code in SUCCESS[category]:
        return "passed"
    if code in FAILURE[category]:
        return "failed"
    if code in {"CANCELLED", "TOOL_ERROR"}:
        return "error"
    if code == "SKIPPED":
        return "skipped"
    raise ValueError("Unknown outcome for this tool")


def build_fixture(category, events):
    """Project only known outcomes and timings. Never pass through producer text."""
    if not isinstance(category, str) or category not in TOOLS:
        raise ValueError("Unknown fixture category")
    if not isinstance(events, list) or not events:
        raise ValueError("Expected a nonempty list of checks")
    counts = Counter()
    findings = []
    duration = 0
    for event in events:
        if not isinstance(event, dict) or not isinstance(event.get("code"), str):
            raise ValueError("Missing outcome code")
        elapsed = event.get("durationMs")
        if type(elapsed) is not int or elapsed < 0:
            raise ValueError("Invalid check duration")
        duration += elapsed
        code = event["code"]
        status = classify(category, code)
        counts[status] += 1
        if status != "passed":
            findings.append(dict(code=code, message=MESSAGES[status],
                                 severity="medium" if status == "skipped" else "high"))

    status = next(key for key in ("error", "failed", "skipped", "passed") if counts[key])
    return {
        "schemaVersion": "1.0", "runId": "synthetic-20",
        "tool": {"name": TOOLS[category], "version": "fixture"},
        "category": category, "status": status, "durationMs": duration,
        "summary": dict(total=len(events), passed=counts["passed"], skipped=counts["skipped"],
                        failed=counts["failed"] + counts["error"], warnings=0),
        "findings": findings, "artifacts": [], "qualityGate": {"passed": status == "passed"},
    }

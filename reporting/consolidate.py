import argparse
from datetime import datetime
import math
import re
from collections import Counter
import html
import os
import json
from pathlib import Path
from validate_report import validate

# Governance merge 05ab797 selects this separate, immutable validator checkout.
KNOWLEDGE_VALIDATOR = "fec8303fa77b1083440b300e3a828627bc8f77b2"

# Required rule families in the Governance #227 contract. Extra rules are additive.
KNOWLEDGE_RULES = {"execution." + key for key in
                   ("identity", "timing", "fixtures", "repository", "log", "reconcile")}
KNOWLEDGE_RULES.add("agents.discovery")
KNOWLEDGE_RULES.update("skill." + name for name in
                       ("Purpose", "End goal", "Capabilities", "Boundaries", "Discovery", "Continuation"))
KNOWLEDGE_RULES.update(prefix + name for prefix in ("document.", "links.") for name in
                       ("SKILL.md", "AGENTS.md", "README.md", "ARCHITECTURE.md", "DECISIONS.md",
                        "STATUS.md", "HANDOVER.md", "ROADMAP.md", "skills/README.md", "docs/README.md"))


def verify_knowledge(folder, report):
    """Validate the reviewed knowledge producer before accepting strict bundles."""
    filename = "knowledge-details.json"
    if report["artifacts"] != [{"type": "json", "path": filename}]:
        raise ValueError("Unexpected knowledge artifacts")
    data = json.loads((folder / filename).read_text())
    if data.get("validatorRevision") != KNOWLEDGE_VALIDATOR:
        raise ValueError("Unapproved knowledge validator")
    check_head(data.get("prHeadSha"))
    for field, variable in (("repository", "GITHUB_REPOSITORY"), ("sha", "GITHUB_SHA"),
                            ("ref", "GITHUB_REF"), ("event", "GITHUB_EVENT_NAME"),
                            ("runId", "GITHUB_RUN_ID"), ("attempt", "GITHUB_RUN_ATTEMPT")):
        if not os.getenv(variable) or data.get(field) != os.environ[variable]:
            raise ValueError("Stale knowledge identity")
    if data["event"] == "pull_request":
        if not os.getenv("PR_HEAD") or data.get("prHeadSha") != os.environ["PR_HEAD"]:
            raise ValueError("Stale knowledge PR head")
    elif data.get("prHeadSha") or not data["omissions"].get("prHeadSha"):
        raise ValueError("Missing non-PR explanation")
    if data["durationMs"] != report["durationMs"] or not data["omissions"].get("validatorOutput"):
        raise ValueError("Inconsistent knowledge metadata")
    rules = data["rules"]
    ids = {rule["id"] for rule in rules}
    counts = report["summary"]
    outcomes = [rule["outcome"] for rule in rules]
    if (not ids or len(ids) != len(rules) or len(ids) != counts["total"]
            or not KNOWLEDGE_RULES <= ids
            or set(outcomes) - {"passed", "failed", "unavailable"}
            or outcomes.count("passed") != counts["passed"] or counts["skipped"]):
        raise ValueError("Inconsistent knowledge rule evidence")
    if report["qualityGate"]["passed"]:
        elapsed = 0
        for phase in ("fixtures", "repository"):
            record = data["phases"][phase]
            if (data["checks"][phase] != "success" or record["outcome"] != "success"
                    or type(record["exitCode"]) is not int or record["exitCode"] != 0
                    or type(record["durationMs"]) is not int or record["durationMs"] < 0
                    or not all(record.get(k) for k in ("command", "configuration", "startedUtc", "endedUtc"))):
                raise ValueError("Invalid knowledge phase")
            elapsed += record["durationMs"]
        if elapsed > report["durationMs"] or not all(data.get(k) for k in
                ("runnerOS", "architecture", "python", "validatorRevision", "startedUtc", "endedUtc")):
            raise ValueError("Incomplete knowledge execution")


def check_head(head):
    if os.environ["GITHUB_EVENT_NAME"] == "pull_request":
        if not valid_sha(head) or head != os.environ.get("PR_HEAD"):
            raise ValueError("Unverified PR head")
    elif os.getenv("PR_HEAD") or head is not None:
        raise ValueError("Unexpected PR head")


def valid_sha(value):
    return isinstance(value, str) and re.fullmatch(r"(?!0{40}$)[0-9a-f]{40}", value)


def number(value):
    return type(value) in (float, int) and math.isfinite(value) and value >= 0


def utc_stamp(value):
    if not isinstance(value, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)", value):
        raise ValueError("Missing or invalid UTC timestamp")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def verify_build_commands(commands):
    # Only restore failure may prevent compilation. Never echo untrusted argv.
    if set(commands) != {"restore", "build"} and not (
            set(commands) == {"restore"} and commands["restore"]["exitCode"] != 0):
        raise ValueError("Unexpected build phase set")
    target = None
    previous = None
    for phase in ("restore", "build"):
        if phase not in commands:
            break
        record = commands[phase]
        args = record["command"]
        if (not isinstance(args, list) or len(args) < 4
                or not all(isinstance(arg, str) and arg.strip() for arg in args)
                or args[:2] != ["dotnet", phase]
                or not re.fullmatch(r"[A-Za-z0-9_./ -]+\.(?:slnx?|[cfv]sproj|vbproj|proj)", args[2], re.I)
                or args[2].startswith(("-", "/")) or ".." in Path(args[2]).parts):
            raise ValueError("Invalid build command")
        if target is not None and target != args[2]:
            raise ValueError("Build target differs from restore")
        target = args[2]
        logger = f"-logger:$RUNNER_TEMP/Logger.dll;$RUNNER_TEMP/{phase}.events"
        options = [["-c", "Release", "--no-restore", "--nologo", logger]]
        if phase == "restore":
            options = [[logger], [logger, "-p:NuGetAudit=true", "-p:NuGetAuditMode=all",
                                  "-p:NuGetAuditLevel=high", "-p:WarningsAsErrors=NU1903%3BNU1904%3BNU1900%3BNU1905"]]
        if args[3:] not in options:
            raise ValueError("Unexpected build command options")
        start, end = utc_stamp(record["start"]), utc_stamp(record["end"])
        duration = record["durationMs"]
        if (type(duration) is not int or duration < 0 or end < start
                or (previous is not None and start < previous)
                or abs((end-start).total_seconds()*1000-duration) > 2):
            raise ValueError("Build timing mismatch")
        previous = end


def trusted_coverage_policy(metrics):
    from details import exclusion_settings
    policy = json.loads(os.environ.get("COVERAGE_POLICY", ""))
    if not isinstance(policy, dict) or set(policy) != {
            "productionAssemblies", "testAssembly", "coverlet", "lineMinimum", "branchMinimum"}:
        raise ValueError("Missing coverage policy")
    names = policy["productionAssemblies"]
    test = policy["testAssembly"]
    filters = policy["coverlet"]
    if (not isinstance(names, list) or not names or not isinstance(test, str) or not test.strip()
            or not all(isinstance(n, str) and n.strip() for n in names)
            or len(set(names)) != len(names) or test in names or not isinstance(filters, dict)
            or set(filters) - {"include", "exclude", "excludeByFile", "excludeByAttribute", "includeTestAssembly"}
            or filters.get("includeTestAssembly") is not False):
        raise ValueError("Invalid coverage scope")
    rules, excluded = exclusion_settings({"platformOptions": {"Coverlet": filters}}, set(names), test)
    if metrics["productionAssemblies"] != sorted(names) or metrics["exclusions"] != rules:
        raise ValueError("Coverage scope differs from caller policy")
    limits = {}
    for key in ("lineMinimum", "branchMinimum"):
        value = policy[key]
        if value is not None:
            if not number(value) or value > 100:
                raise ValueError("Invalid coverage threshold")
            limits[key] = value
    return set(names) - excluded, limits


def verify_build(records, metrics, report, commands):
    verify_build_commands(commands)
    projects, codes, diagnostics = [], Counter(), Counter()
    for row in records:
        kind = row["kind"]
        path = row["project"]
        if kind == "project":
            if (not isinstance(path, str) or not path or not Path(path).suffix.endswith("proj")
                    or not row["name"] or not number(row["durationMs"])
                    or type(row["success"]) is not bool
                    or row["outcome"] != ("Passed" if row["success"] else "Failed")):
                raise ValueError("Invalid project execution")
            projects.append(row)
        elif kind in ("error", "warning") and row["outcome"] == kind and isinstance(row["message"], str):
            codes[kind + ":" + str(row["code"])] += 1
            diagnostics[path, kind] += 1
        else:
            raise ValueError("Unexpected build record")
    for row in projects:
        for kind, key in (("warning","projectWarnings"), ("error","projectErrors")):
            if type(row[key]) is not int or row[key] != diagnostics[row["project"], kind]:
                raise ValueError("Project diagnostic mismatch")
    passed = sum(p["success"] for p in projects)
    errors = sum(n for (_, k), n in diagnostics.items() if k == "error")
    warnings = sum(diagnostics.values()) - errors
    summary = dict(total=len(projects), passed=passed, failed=len(projects)-passed,
                   skipped=0, warnings=warnings)
    expected = dict(projectExecutions=summary, uniqueProjects=len({p["project"] for p in projects}),
                    compilerWarnings=warnings, compilerErrors=errors, diagnosticCounts=dict(codes))
    for phase, key in (("restore","restore"), ("build","compile")):
        command = commands.get(phase)
        expected[key] = "skipped" if command is None else ("success" if command["exitCode"] == 0 else "failure")
    if (json.dumps(metrics, sort_keys=True) != json.dumps(expected, sort_keys=True)
            or report["summary"] != summary
            or report["durationMs"] != sum(c["durationMs"] for c in commands.values())):
        raise ValueError("Build metrics disagree with execution")
    if report["qualityGate"]["passed"] and (not projects or errors or summary["failed"]):
        raise ValueError("Failed build reported as passing")


def verify_coverage(folder, records, metrics, report):
    from details import coverage_rows, coverage_totals, coverage_groups, native, observed_classes
    expected, limits = trusted_coverage_policy(metrics)
    files = {a["path"] for a in report["artifacts"] if a["type"] == "cobertura"}
    if not expected or not files or metrics["missingAssemblies"] or report["summary"] != dict(
            total=1, passed=1, failed=0, skipped=0, warnings=0):
        raise ValueError("Invalid coverage manifest")
    reconstructed = []
    for index, metric in enumerate(metrics["reports"]):
        filename = metric["report"]
        if filename != f"coverage-{index}.xml" or filename not in files:
            raise ValueError("Unbound coverage XML")
        files.remove(filename)
        xml = native(folder / filename)
        rows = coverage_rows(xml, expected)
        counts = coverage_totals(rows, xml)
        for key, count in counts.items():
            if type(metric[key]) is not int or count != metric[key]:
                raise ValueError("Coverage count mismatch")
        for kind, plural in (("line", "lines"), ("branch", "branches")):
            valid = counts[plural+"Valid"]
            rate = counts[plural+"Covered"]/valid if valid else None
            key = kind+"Minimum"
            limit = limits.get(key)
            if (key in metric) != (key in limits) or (key in limits and (
                    not number(metric[key]) or metric[key] != limit)):
                raise ValueError("Coverage minimum differs from caller policy")
            if rate != metric[kind+"Rate"] or (limit is not None and (
                    not number(limit) or limit > 100 or rate is None or rate*100 < limit)):
                raise ValueError("Coverage rate or gate mismatch")
        for row in rows:
            row["report"] = filename
        reconstructed.extend(rows)
    if (files or records != reconstructed or observed_classes(records) != expected
            or coverage_groups(records) != metrics["groups"]):
        raise ValueError("Coverage records disagree with native production evidence")


def verify_details(folder, report, category):
    if category == "knowledge":
        return verify_knowledge(folder, report)
    if category not in ("build","test","coverage"):
        return
    declared = {a["path"] for a in report["artifacts"]}
    required = {category+suffix for suffix in ("-summary.json","-details.json","-report.html","-report.md",".log")}
    if category in ("build", "coverage"):
        required.add("metrics.json")
    if category == "build":
        required.add("restore.log")
    if not required <= declared or any(not (folder/name).stat().st_size for name in required):
        raise ValueError("Missing detailed evidence")
    data = json.loads((folder/(category+"-details.json")).read_text())
    records = data.pop("records")
    if data != json.loads((folder/(category+"-summary.json")).read_text()) or not isinstance(records,list):
        raise ValueError("Inconsistent details")
    if category in ("build", "coverage"):
        downloaded = json.loads((folder / "metrics.json").read_text())
        if json.dumps(downloaded, sort_keys=True) != json.dumps(data["metrics"], sort_keys=True):
            raise ValueError("Downloadable metrics disagree with details")
    check_head(data["metadata"].get("prHead"))
    commands = data["metadata"]["commands"]
    for command in commands.values():
        if type(command["exitCode"]) is not int or not number(command["durationMs"]):
            raise ValueError("Invalid command evidence")
    if category == "build":
        verify_build(records, data["metrics"], report, commands)
    if report["qualityGate"]["passed"]:
        if not records or data["errors"] or data["status"] != "PASS":
            raise ValueError("Empty successful evidence")
        if category == "coverage":
            verify_coverage(folder, records, data["metrics"], report)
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
    return {"schemaVersion": "1.0", "identityVersion": 1, "runId": os.getenv("GITHUB_RUN_ID"),
            "attempt": os.getenv("GITHUB_RUN_ATTEMPT"), "prHead": os.getenv("PR_HEAD") or None,
            "details": details, "repository": os.getenv("GITHUB_REPOSITORY"), "sha": os.getenv("GITHUB_SHA"), "passed": passed, "missing": missing, "reports": list(reports.values())}

def render(result):
    rows = []
    for report in result["reports"]:
        name = report["category"]
        target = f"reports/{name}/report.json"
        if any(a["path"] == "index.html" for a in report["artifacts"]):
            target = f"reports/{name}/index.html"
        elif name == "knowledge" and any(a["path"] == "knowledge-details.json" for a in report["artifacts"]):
            target = "reports/knowledge/knowledge-details.json"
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

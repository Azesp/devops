"""Standard-library sidecars for native workflow evidence."""
import html
import fnmatch
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

SENSITIVE = re.compile(
    r"(?i)cookie\s*:|client[_-]?secret|user\s*id\s*=|database\s*=|host\s*=|signedurl|"
    r"(?:email|phone|address|ssn|patient|username|full[_ -]?name|first[_ -]?name|last[_ -]?name)\s*[\"']?\s*[:=]|"
    r"(?:access[_-]?token|refresh[_-]?token|session[_-]?id|sas[_-]?key|signature|credential)|"
    r"AKIA[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.|"
    r"authorization|bearer |password|passwd|pwd\s*=|secret|api[_-]?key|token\s*[:=]|"
    r"connectionstring|data source=|server=|accountkey|private key|://|@|github_pat_|"
    r"gh[pousr]_|AZESP_SYNTHETIC_|(?:/home/|/Users/|\\Users\\)|(?-i:[A-Z_]{3,})=\S|"
    r"\b(?:\d[ -]?){10,}\b|[a-z0-9+/=_-]{48,}"
)


def clean(value):
    if not isinstance(value, str):
        return value
    if re.fullmatch(r"(?:[0-9]+:)?[a-fA-F0-9-]{36}(?::[a-fA-F0-9-]{36})?", value):
        return value
    value = value.replace(os.getcwd() + "/", "").replace(os.getcwd().lstrip("/") + "/", "")
    if os.getenv("RUNNER_TEMP"):
        value = value.replace(os.environ["RUNNER_TEMP"]+"/", "$RUNNER_TEMP/")
    value = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", value)
    if re.search(r"(?i)private key|(?:authorization|password|passwd|secret|token|bearer|credential|cookie)[^\n]{0,12}\n", value):
        return "[withheld]"
    if "PRIVATE KEY" in value.upper():
        return "[withheld]"
    return "\n".join("[withheld]" if SENSITIVE.search(line) or SENSITIVE.search(html.unescape(line))
                     else line for line in value.split("\n"))


def sanitize(data):
    if isinstance(data, dict):
        return {clean(k): sanitize(v) for k, v in data.items()}
    if isinstance(data, list):
        return [sanitize(v) for v in data]
    return clean(data)


def native(path):
    if path.is_symlink() or path.stat().st_size > 64_000_000:
        raise ValueError("Unsafe evidence")
    data = path.read_bytes().decode("utf-8-sig")
    if "<!DOCTYPE" in data:
        raise ValueError("DTD prohibited")
    return ET.fromstring(data)


def milliseconds(value):
    if value is None:
        return None
    match = re.fullmatch(r"(?:(\d+)\.)?(\d+):([0-5]\d):([0-5]\d(?:\.\d+)?)", value)
    if not match:
        raise ValueError("Invalid duration")
    days, hours, minutes, seconds = match.groups()
    return round((((int(days or 0)*24 + int(hours))*60 + int(minutes))*60 + float(seconds))*1000, 4)


def trx(path, number):
    root = native(path)
    definitions = {}
    for test in root.findall("./{*}TestDefinitions/{*}UnitTest"):
        execution = test.find("{*}Execution")
        key = (test.attrib["id"], execution.get("id") if execution is not None else None)
        if key in definitions:
            raise ValueError("Duplicate definition")
        definitions[key] = test
    rows, errors, seen = [], [], set()
    for result in root.findall("./{*}Results//{*}UnitTestResult"):
        tid, eid = result.attrib["testId"], result.attrib["executionId"]
        definition = definitions.get((tid, eid))
        if definition is None:
            definition = definitions.get((tid, None))
        if not tid or not eid or not result.get("testName"):
            errors.append("Missing test identity")
        if definition is None or eid in seen:
            errors.append("Unresolved or repeated execution")
        seen.add(eid)
        if definition is None:
            definition = ET.Element("Unavailable")
        method = definition.find("{*}TestMethod")
        attrs = {} if method is None else method.attrib
        cls, name = attrs.get("className"), attrs.get("name")
        assembly = attrs.get("codeBase") or definition.get("storage")
        directory = Path(assembly).parent if assembly else None
        candidates = []
        if directory and directory.is_relative_to(Path.cwd()) and "bin" in directory.parts:
            source = Path(*directory.parts[:directory.parts.index("bin")])
            if source.resolve().is_relative_to(Path.cwd()):
                candidates = list(source.glob("*.csproj"))
        traits = [(p.findtext("{*}Key"), p.findtext("{*}Value")) for p in definition.findall(".//{*}Property")]
        categories = [p.get("TestCategory") for p in definition.findall(".//{*}TestCategoryItem")]
        message = result.findtext(".//{*}ErrorInfo/{*}Message")
        outcome = result.get("outcome", "Unknown")
        exception = re.match(r"([\w.]+Exception)\b", message or "")
        output = result.findtext(".//{*}StdOut")
        rows.append(dict(id=f"{number}:{tid}:{eid}", testId=tid, executionId=eid,
                         name=result.get("testName"), qualified=f"{cls}.{name}" if cls and name else None,
                         description=definition.findtext("{*}Description") or dict(traits).get("Description"),
                         project=str(candidates[0]) if len(candidates)==1 else None, assembly=re.split(r"[/\\]", assembly)[-1] if assembly else None,
                         namespace=cls.rpartition(".")[0] if cls else None, className=cls, method=name,
                         categories=categories, traits=[list(pair) for pair in traits],
                         outcome=outcome, durationMs=milliseconds(result.get("duration")),
                         start=result.get("startTime"), end=result.get("endTime"), message=message,
                         exception=exception[1] if exception else None, stack=result.findtext(".//{*}StackTrace"),
                         skipReason=message or output if outcome in ("NotExecuted", "Skipped") else None,
                         stdout=output, stderr=result.findtext(".//{*}StdErr")))
    counters = root.find("./{*}ResultSummary/{*}Counters")
    counts = Counter(r["outcome"] for r in rows)
    result_summary = root.find("./{*}ResultSummary")
    if result_summary is not None and result_summary.get("outcome") in ("Failed", "Aborted", "Error", "Timeout"):
        errors.append("TRX execution did not succeed")
    if counters is None or not rows:
        errors.append("No cases or counters")
    else:
        for key, actual in dict(total=len(rows), passed=counts["Passed"], failed=counts["Failed"],
                                notExecuted=counts["NotExecuted"] + counts["Skipped"]).items():
            if int(counters.get(key, "-1")) != actual:
                errors.append("Counter mismatch " + key)
    return rows, errors


def save(folder, name, value):
    (folder / name).write_text(json.dumps(value, indent=2, allow_nan=False))


def render(folder, category, meta, metrics, rows, errors):
    folder.mkdir(exist_ok=True)
    rows = sanitize(rows)
    metrics = sanitize(metrics)
    status = "FAIL" if errors else "PASS"
    slow = sorted((r for r in rows if r.get("durationMs") is not None),
                  key=lambda r: -r["durationMs"])[:10]
    summary = dict(metadata=meta, metrics=metrics, status=status, errors=errors,
                   slowest=[{k: r.get(k) for k in ("name", "durationMs", "id")} for r in slow],
                   withheld="Binary logs, raw TRX and unsafe diagnostics are excluded")
    summary["failures"] = [dict(name=r.get("name"), outcome=r.get("outcome"), code=r.get("code"))
                           for r in rows if r.get("outcome") not in ("Passed","Covered","Skipped","NotExecuted","warning")][:10]
    save(folder, category+"-summary.json", summary)
    save(folder, category+"-details.json", dict(summary, records=rows))
    esc = html.escape
    overview = esc(json.dumps(summary, indent=2))
    badges = Counter(r.get("outcome", "Unavailable") for r in rows)
    badges.update({"Elapsed ms":sum(c["durationMs"] for c in meta.get("commands",{}).values())}
                  if meta.get("commands") else {})
    cards = "".join(f"<div><dt>{esc(k)}</dt><dd>{v}</dd></div>" for k,v in badges.items())
    problems = "".join(f"<li>{esc(e)}</li>" for e in errors)
    timings = "".join(f'<li>{esc(r.get("name") or "Unavailable")} · {r["durationMs"]} ms</li>' for r in slow)
    ranking = f"<details><summary>Slowest {len(slow)} executions</summary><ol>{timings}</ol></details>" if slow else ""
    if category == "coverage":
        for item in metrics["reports"]:
            for key in ("line","branch"):
                rate = item[key+"Rate"]
                label = f"{rate:.2%}" if rate is not None else "Unavailable"
                cards += f"<div><dt>{key.title()} coverage</dt><dd>{label}</dd></div>"
    body = []
    markdown = [f"# {category} {status}", "", "    " + overview.replace("\n", "\n    ")]
    for row in rows:
        detail = esc(json.dumps(row, indent=2))
        markdown.append("    " + detail.replace("\n", "\n    "))
        values = [row.get(k) for k in ("outcome", "assembly", "durationMs")]
        cells = "".join("<td>"+esc(str(v if v is not None else "Unavailable"))+"</td>" for v in values)
        description = esc(row.get("description") or "Description unavailable") if category == "test" else ""
        body.append(f'<tr>{cells}<td><details><summary>{esc(row.get("name") or "Unavailable")}</summary><pre>{detail}</pre></details>{description}</td></tr>')
    page = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{font:16px system-ui;color:#17324a;max-width:75rem;margin:auto;padding:1rem}
table{width:100%;border-collapse:collapse}td,th{padding:.6rem;border-bottom:1px solid #bbc;text-align:left}
pre,td{white-space:pre-wrap;overflow-wrap:anywhere}button,input,select{font:inherit;padding:.4rem}
dl,nav{display:flex;flex-wrap:wrap;gap:.8rem}dl div{padding:1rem;background:#eaf2fa;border-radius:.4rem}
dd{font-size:1.4rem;font-weight:bold;margin:0}nav{margin:1.5rem 0}details{padding:.5rem 0}
h1{border-bottom:3px solid #197669;padding-bottom:.6rem}.FAIL{color:#a71610;border-color:currentColor}
summary{font-weight:bold}summary,button{cursor:pointer}section{overflow:auto}tr:nth-child(odd){background:#eef6fa}</style>"""
    page += (f'<title>{category} {status}</title><h1 class="{status}">{category.title()} · {status}</h1>'
             f'<p>{esc(meta.get("repository",""))} · <code>{esc(meta.get("sha",""))}</code></p>'
             f'<dl>{cards}</dl><ul>{problems}</ul>{ranking}'
             f'<details><summary>Execution metadata and metrics</summary><pre>{overview}</pre></details>')
    page += """<nav><label>Search <input type="search"></label>
<label>Outcome <select><option value="">All</option></select></label>
<button id="group">Group by assembly</button></nav><section><table><thead><tr>"""
    page += "".join(f"<th><button>{name}</button></th>" for name in ("Outcome","Assembly","Milliseconds","Execution details"))
    page += "</tr></thead><tbody>" + "".join(body) + """</tbody></table></section>
<script>
const table=document.querySelector('tbody'),rows=Array.from(table.rows),
search=document.querySelector('input'),filter=document.querySelector('select');
for(const v of new Set(rows.map(r=>r.cells[0].textContent)))filter.add(new Option(v,v));
function refresh(){for(const r of rows)r.hidden=(filter.value && filter.value!==r.cells[0].textContent)
|| !r.textContent.toLowerCase().includes(search.value.toLowerCase())}
search.oninput=filter.onchange=refresh;
let direction=1;
function sort(i){rows.sort((a,b)=>direction*(i===2 ? (parseFloat(a.cells[i].textContent)||0)-(parseFloat(b.cells[i].textContent)||0)
:a.cells[i].textContent.localeCompare(b.cells[i].textContent)));direction*=-1;for(const r of rows)table.append(r)}
document.querySelectorAll('th button').forEach((b,i)=>b.onclick=()=>sort(i));
document.querySelector('#group').onclick=()=>sort(1);
</script></html>"""
    (folder / (category+"-report.html")).write_text(page)
    (folder / (category+"-report.md")).write_text("\n\n".join(markdown))
    (folder / "index.html").write_text(page)


def publish(folder, category, meta, metrics, rows, errors, counts, findings, tool, duration):
    render(folder, category, meta, metrics, rows, errors)
    allowed = {category+suffix for suffix in ("-summary.json","-details.json","-report.md","-report.html",".log")}
    allowed.update(("index.html","summary.json","metrics.json","restore.log","report.json"))
    if any(p.is_symlink() or not p.is_file() or (p.name not in allowed and not
           (category=="coverage" and re.fullmatch(r"coverage-[0-9]+\.xml",p.name))) for p in folder.iterdir()):
        raise ValueError("Unapproved evidence in publication directory")
    artifacts = [{"path": p.name, "type": {".json":"json", ".html":"html", ".xml":"cobertura"}.get(p.suffix,"other")}
                 for p in sorted(folder.iterdir()) if p.is_file() and p.name != "report.json"]
    save(folder, "report.json", dict(schemaVersion="1.0", runId=os.environ["GITHUB_RUN_ID"],
         category=category, tool=tool, status="failed" if errors else "passed", durationMs=duration,
         summary=counts, findings=findings[:1000], artifacts=artifacts, qualityGate={"passed":not errors}))
    return bool(errors)


def tests(root, meta, duration, success):
    rows, errors = [], []
    folder = root / "test-envelope"
    folder.mkdir(exist_ok=True)
    for number, path in enumerate(sorted((root / "test-results").rglob("*.trx"))):
        try:
            cases, problems = trx(path, number)
            rows.extend(cases)
            errors.extend(problems)
        except (OSError, ValueError, KeyError, ET.ParseError):
            errors.append("Malformed TRX")
    if len({row["executionId"] for row in rows}) != len(rows):
        errors.append("Duplicate TRX execution")
    if not rows or not success:
        errors.append("Test execution failed or evidence missing")
    counts = Counter(r["outcome"] for r in rows)
    skipped = counts["Skipped"] + counts["NotExecuted"]
    bad = [r for r in rows if r["outcome"] not in ("Passed", "Skipped", "NotExecuted")]
    if bad:
        errors.append("Failed or unsupported test outcomes")
    findings = [dict(code="TEST_FAILURE", severity="high",
                     message=clean(f'{r["name"]} ({r["outcome"]}) {r["message"] or ""}')[:400]) for r in bad]
    legacy = dict(total=len(rows), passed=counts["Passed"], failed=len(bad), notExecuted=skipped)
    save(folder, "summary.json", legacy)
    summary = dict(total=len(rows), passed=counts["Passed"], failed=len(bad), skipped=skipped, warnings=0)
    return publish(folder, "test", meta, sanitize(counts), rows, errors, summary, findings,
                   dict(name="dotnet test", version=meta["sdk"]), duration)


def build_events(path, success):
    events = [json.loads(line) for line in path.read_text().splitlines()]
    if not events or events[-1] != dict(kind="finish", success=success, pending=0):
        raise ValueError("Incomplete build")
    projects, diagnostics = [], []
    for event in events[:-1]:
        if event["kind"] == "project" and type(event["success"]) is bool and event["durationMs"] >= 0:
            project = Path(event["project"])
            if project.suffix.endswith("proj") and event.get("targets") in (None, "", "Build", "Rebuild"):
                projects.append(dict(event, name=project.stem, assembly=project.name,
                                     outcome="Passed" if event["success"] else "Failed"))
        elif event["kind"] in ("warning", "error"):
            diagnostics.append(dict(event, name=event["code"], outcome=event["kind"], assembly=event["project"]))
        else:
            raise ValueError("Invalid event")
    return projects, diagnostics


def execute(root, phase, command):
    import datetime
    import subprocess
    import time
    start = datetime.datetime.now(datetime.timezone.utc)
    clock = time.monotonic_ns()
    with (root / (phase+".raw")).open("xb") as log:
        result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
    duration = (time.monotonic_ns()-clock)//1000000
    end = datetime.datetime.now(datetime.timezone.utc)
    save(root, phase+".command", dict(command=sanitize(command), exitCode=result.returncode,
                                     start=start.isoformat(), end=end.isoformat(), durationMs=duration))
    return result.returncode


def metadata(root):
    import platform
    import subprocess
    def version(*args):
        raw = subprocess.check_output(["dotnet", *args], text=True).strip()
        if args[0] == "msbuild" and re.fullmatch(r"[0-9.]+(?:\+[a-f0-9]+)?",raw):
            return raw
        return clean(raw)
    event_path = os.getenv("GITHUB_EVENT_PATH")
    event = json.loads(Path(event_path).read_text()) if event_path else {}
    return dict(prHead=event.get("pull_request",{}).get("head",{}).get("sha"), repository=os.environ["GITHUB_REPOSITORY"], branch=clean(os.getenv("GITHUB_HEAD_REF") or os.getenv("GITHUB_REF_NAME")),
                sha=os.environ["GITHUB_SHA"], run=os.environ["GITHUB_RUN_ID"], attempt=os.environ["GITHUB_RUN_ATTEMPT"],
                os=platform.system(), architecture=platform.machine(), configuration="Release", sdk=version("--version"),
                runtime=[line.split(" [")[0] for line in version("--list-runtimes").splitlines()],
                msbuild=version("msbuild", "-version", "-nologo"), commands={})


def collect(root, folder, meta, phase):
    folder.mkdir(exist_ok=True)
    command = root / (phase+".command")
    log = root / (phase+".raw")
    if not command.is_file() or not log.is_file() or not log.stat().st_size:
        (folder / (phase+".log")).write_text("Missing output or command did not execute")
        return "skipped" if not command.exists() else "failure"
    (folder / (phase+".log")).write_text(clean(log.read_text(errors="replace")))
    record = json.loads(command.read_text())
    meta["commands"][phase] = record
    return "success" if record["exitCode"] == 0 else "failure"


def builds(root, meta):
    folder = root / "build-report"
    restore, compile_status = [collect(root, folder, meta, phase) for phase in ("restore", "build")]
    errors, projects, diagnostics = [], [], []
    for phase, state in (("restore", restore), ("build", compile_status)):
        if state != "success":
            errors.append(phase + " did not succeed")
        if state == "skipped":
            continue
        try:
            items, messages = build_events(root / (phase+".events"), state == "success")
            diagnostics.extend(messages)
            if phase == "build":
                projects.extend(items)
        except (OSError, ValueError, TypeError, KeyError):
            errors.append("Invalid MSBuild evidence for " + phase)
    for project in projects:
        path = Path(project["project"])
        if not project.get("framework") and path.resolve().is_relative_to(Path.cwd()) and path.is_file():
            try:
                frameworks = {n.text for n in native(path).findall(".//TargetFramework") if not n.get("Condition")}
                if len(frameworks) == 1:
                    project["declaredFramework"] = frameworks.pop()
            except (ValueError, ET.ParseError):
                pass
    for item in projects:
        messages = [d for d in diagnostics if d["project"] == item["project"]]
        item["projectWarnings"] = sum(m["kind"] == "warning" for m in messages)
        item["projectErrors"] = len(messages) - item["projectWarnings"]
    if not projects:
        errors.append("No project events")
    codes = Counter(r["kind"]+":"+str(r["code"]) for r in diagnostics)
    warnings = sum(r["kind"] == "warning" for r in diagnostics)
    failed = sum(not p["success"] for p in projects)
    if failed or len(diagnostics) > warnings:
        errors.append("Project or diagnostic failure")
    summary = dict(total=len(projects), passed=len(projects)-failed, failed=failed, skipped=0, warnings=warnings)
    metrics = dict(uniqueProjects=len({p["project"] for p in projects}), restore=restore, compile=compile_status, compilerWarnings=warnings,
                   compilerErrors=len(diagnostics)-warnings, diagnosticCounts=codes, projectExecutions=summary)
    save(folder, "metrics.json", sanitize(metrics))
    findings = [dict(code=clean(r["code"] or "MSBUILD")[:100], severity="high" if r["kind"]=="error" else "medium",
                     message=clean(f'{r["project"]} {r["message"]}')[:400]) for r in diagnostics]
    return publish(folder, "build", meta, metrics, projects+diagnostics, errors, summary, findings,
                   dict(name="dotnet build", version=meta["sdk"]), sum(c["durationMs"] for c in meta["commands"].values()))



def coverage_totals(rows, xml=None):
    """Count once per assembly/source/line within one report, never per method."""
    seen = {}
    for row in rows:
        if row["level"] != "class":
            continue
        branches = {b["line"]: (b["covered"], b["missed"]) for b in row["branches"]}
        if len(branches) != len(row["branches"]):
            raise ValueError("Duplicate branch evidence")
        for hit, numbers in ((True, row["covered"]), (False, row["uncovered"])):
            for line in numbers:
                key = (row["assembly"], row["source"] or row["className"], line)
                value = (hit, *branches.get(line, (0, 0)))
                if seen.setdefault(key, value) != value:
                    raise ValueError("Conflicting line evidence")
    totals = dict(linesValid=len(seen), linesCovered=sum(v[0] for v in seen.values()),
                  branchesValid=sum(v[1]+v[2] for v in seen.values()),
                  branchesCovered=sum(v[1] for v in seen.values()))
    if xml is not None:
        for kind in ("lines", "branches"):
            for field in ("valid", "covered"):
                if int(xml.attrib[kind+"-"+field]) != totals[kind+field.title()]:
                    raise ValueError("Cobertura totals disagree with class lines")
    return totals


def coverage_groups(rows):
    groups = {}
    for row in rows:
        if row["level"] == "class":
            for key in (row["assembly"], row["assembly"]+":"+row["namespace"]):
                groups.setdefault(key, []).append(row)
    result = {}
    for key, items in groups.items():
        counts = coverage_totals(items)
        result[key] = dict(covered=counts["linesCovered"], missed=counts["linesValid"]-counts["linesCovered"],
                           branchesCovered=counts["branchesCovered"],
                           branchesMissed=counts["branchesValid"]-counts["branchesCovered"])
    return result


def observed_classes(rows):
    return {r["assembly"] for r in rows if r["level"] == "class" and (r["covered"] or r["uncovered"])}


def coverage_source(filename):
    # Cobertura can emit the hosted workspace prefix without its leading slash.
    # Normalize identically when replaying the ZIP outside the producer workspace.
    if filename:
        filename = re.sub(r"^/?home/runner/work/([^/]+)/\1/", "", filename)
    return clean(filename)


def coverage_rows(xml, production):
    rows, found = [], set()
    for package in xml.findall("./packages/package"):
        assembly = package.attrib["name"]
        for cls in package.findall("./classes/class"):
            name = cls.attrib["name"]
            for node in [cls, *cls.findall("./methods/method")]:
                lines, missed, branches = [], [], []
                for line in node.findall("./lines/line"):
                    number = int(line.attrib["number"])
                    hits = int(line.attrib["hits"])
                    if hits < 0 or number < 1:
                        raise ValueError("Invalid line")
                    (lines if hits else missed).append(number)
                    if line.get("branch", "").lower() == "true":
                        match = re.search(r"\((\d+)/(\d+)\)", line.attrib["condition-coverage"])
                        if not match or not int(match[2]) or int(match[1]) > int(match[2]):
                            raise ValueError("Invalid branches")
                        branches.append(dict(line=number, covered=int(match[1]), missed=int(match[2])-int(match[1])))
                if node is cls and (lines or missed):
                    found.add(assembly)
                rows.append(dict(name=name if node is cls else name+"."+node.attrib["name"]+node.get("signature", ""),
                                 assembly=assembly, namespace=name.rpartition(".")[0], className=name,
                                 level="class" if node is cls else "method", source=coverage_source(cls.get("filename")),
                                 covered=lines, uncovered=missed, branches=branches,
                                 outcome="Incomplete" if missed or any(b["missed"] for b in branches) else "Covered"))
    if not found or not found <= production:
        raise ValueError("Production evidence missing")
    return rows


def production_assemblies(project, assets):
    """Resolve literal targets or evaluated MSBuild names for imported/conditional layouts."""
    import subprocess
    production = set()
    for library in assets["libraries"].values():
        if library["type"] != "project":
            continue
        relative = library.get("msbuildProject") or library.get("path")
        if not relative:
            raise ValueError("Project path unavailable")
        source = (project.parent/relative.replace(chr(92), "/")).resolve()
        if not source.is_relative_to(Path.cwd()) or not source.is_file() or source == project.resolve():
            raise ValueError("Untrusted or missing project")
        if source.suffix.lower() not in (".csproj",".fsproj",".vbproj"):
            raise ValueError("Unsupported production project")
        query = subprocess.run(["dotnet","msbuild",str(source),"-nologo","-property:Configuration=Release",
                                "-getProperty:AssemblyName,IsTestProject,TargetFrameworks"],
                               text=True, capture_output=True, timeout=45)
        if query.returncode:
            raise ValueError("Cannot evaluate project")
        properties = json.loads(query.stdout)["Properties"]
        if properties.get("IsTestProject","").lower()=="true":
            continue
        frameworks = properties.get("TargetFrameworks","").split(";")
        for framework in frameworks:
            name = properties["AssemblyName"]
            if framework:
                target = subprocess.run(["dotnet","msbuild",str(source),"-nologo","-property:Configuration=Release",
                                         "-property:TargetFramework="+framework,"-getProperty:AssemblyName"],
                                        text=True,capture_output=True,timeout=45)
                if target.returncode:
                    raise ValueError("Cannot evaluate target")
                name = target.stdout.strip()
            if not name or clean(name) != name:
                raise ValueError("Missing assembly name")
            production.add(name)
    return production


def exclusion_settings(settings, production, test_name):
    options = settings.get("platformOptions",{}).get("Coverlet",{})
    def split(key):
        value = options.get(key,"")
        values = value.split(",") if isinstance(value,str) else value
        if not isinstance(values,list) or not all(isinstance(v,str) for v in values):
            raise ValueError("Invalid coverage filter")
        return [v.strip() for v in values if v.strip()]

    exclusions, excluded = [], set()
    include = split("include")
    if include:
        patterns = [re.fullmatch(r"\[([^\]]+)\](.+)", entry) for entry in include]
        if not all(patterns):
            raise ValueError("Invalid include filter")
        excluded.update(name for name in production if not any(fnmatch.fnmatchcase(name, m[1]) for m in patterns))
        exclusions.append(dict(pattern=clean(",".join(include)), assemblies=sorted(excluded), reason="Outside Coverlet include in testconfig.json"))
    for key in ("exclude","excludeByAttribute","excludeByFile"):
        for entry in split(key):
            affected = []
            if key == "exclude":
                match = re.fullmatch(r"\[([^\]]+)\](.+)",entry)
                if not match:
                    raise ValueError("Invalid assembly filter")
                if match[2]=="*":
                    affected = sorted(name for name in production if fnmatch.fnmatchcase(name,match[1]))
                    excluded.update(affected)
            exclusions.append(dict(pattern=clean(entry), assemblies=affected, reason="Coverlet "+key+" in testconfig.json"))
    if options.get("includeTestAssembly") is False:
        exclusions.append(dict(pattern=test_name, assemblies=[test_name], reason="includeTestAssembly is false"))
    return exclusions, excluded


def coverage(root, meta):
    project = Path(os.environ["PROJECT"])
    folder = root / "coverage-envelope"
    folder.mkdir(exist_ok=True)
    errors, rows, reports, versions = [], [], [], []
    if os.environ["COVERAGE_OUTCOME"] != "success" or os.environ["TEST_OUTCOME"] != "success":
        errors.append("Coverage execution failed")
    import subprocess
    exclusions, production, excluded = [], set(), set()
    try:
        assets = json.loads((project.parent/"obj/project.assets.json").read_text())
        production = production_assemblies(project, assets)
        config = project.parent/"testconfig.json"
        settings = json.loads(config.read_text()) if config.exists() else {}
        exclusions, excluded = exclusion_settings(settings, production, project.stem)
        versions = [k.split("/")[1] for k in assets["libraries"] if k.lower().startswith("coverlet.mtp/")]
        if not versions:
            errors.append("Missing Coverlet.MTP version")
        for index, path in enumerate(sorted((root/"coverage").rglob("coverage.cobertura*.xml"))):
            xml = native(path)
            current = coverage_rows(xml, production - excluded)
            coverage_totals(current, xml)
            name = f"coverage-{index}.xml"
            rows.extend(dict(row, report=name) for row in current)
            metric = dict(report=name)
            for kind in ("lines","branches"):
                valid = int(xml.attrib[kind+"-valid"])
                covered = int(xml.attrib[kind+"-covered"])
                if not 0 <= covered <= valid or (kind=="lines" and not valid):
                    raise ValueError("Invalid coverage")
                rate = covered/valid if valid else None
                label = "line" if kind=="lines" else "branch"
                metric.update({kind+"Valid":valid,kind+"Covered":covered,label+"Rate":rate})
                limit = os.getenv(label.upper()+"_MINIMUM","")
                if limit:
                    threshold = float(limit)
                    metric[label+"Minimum"] = threshold
                    if not 0 <= threshold <= 100 or rate is None or rate*100 < threshold:
                        errors.append(label+" threshold violation")
            reports.append(metric)
            # Inspect structured values separately from XML syntax and native timestamps.
            values = [value for node in xml.iter() for key,value in node.attrib.items()
                      if not (node is xml and key=="timestamp" and value.isdigit())]
            values.extend(xml.itertext())
            if all(not SENSITIVE.search(v.replace(str(Path.cwd()).lstrip("/")+"/","")) for v in values) and not re.search(r"<!--|<\?(?!xml )",path.read_text()):
                (folder/name).write_bytes(path.read_bytes())
            else:
                errors.append("Unsafe coverage XML withheld")
    except (ValueError, OSError, TypeError, KeyError, AttributeError, subprocess.TimeoutExpired, ET.ParseError):
        errors.append("Invalid coverage or missing production assembly")
    if not reports:
        errors.append("Missing coverage")
    try:
        groups = coverage_groups(rows)
    except ValueError:
        groups = {}
        errors.append("Conflicting coverage across reports")
    observed = observed_classes(rows)
    missing = sorted(production - excluded - observed)
    if missing:
        errors.append("Referenced production assembly missing")
    if excluded & observed:
        errors.append("Excluded assembly present")
    metrics = dict(productionAssemblies=sorted(production), reports=reports, groups=groups, exclusions=exclusions, missingAssemblies=missing)
    save(folder, "metrics.json", sanitize(metrics))
    duration = root / "coverage-duration-ms"
    cmd = root/"coverage.command"
    if cmd.is_file():
        meta["commands"]["coverage"] = json.loads(cmd.read_text())
        if meta["commands"]["coverage"]["exitCode"] != 0:
            errors.append("Coverage command failed")
    else:
        errors.append("Missing coverage command")
    log = root/"coverage.raw"
    if log.exists():
        (folder/"coverage.log").write_text(clean(log.read_text(errors="replace")))
    else:
        errors.append("Missing coverage log")
    counts = dict(total=1, passed=int(not errors), failed=int(bool(errors)), skipped=0, warnings=0)
    return publish(folder, "coverage", meta, metrics, rows, errors, counts,
                   [dict(code="COVERAGE",severity="high",message=e) for e in errors],
                   dict(name="Coverlet MTP", version=",".join(versions) or "unknown"),
                   int(duration.read_text()) if duration.exists() else 0)


def main():
    root = Path(os.environ["RUNNER_TEMP"])
    phase = sys.argv[1]
    if phase == "run":
        return execute(root, sys.argv[2], sys.argv[3:])
    meta = metadata(root)
    if phase == "coverage":
        return coverage(root, meta)
    if phase == "build":
        return builds(root, meta)
    if phase == "test":
        state = collect(root, root / "test-envelope", meta, phase)
        return tests(root, meta, meta["commands"].get("test", {}).get("durationMs", 0),
                     state == "success" and os.environ["TEST_OUTCOME"] == "success")


if __name__ == "__main__":
    sys.exit(main())

"""Regenerate reusable payloads without checking out consumer-controlled tools."""
from pathlib import Path
import re
import textwrap

base = Path(__file__).resolve().parents[1]
workflows = base / ".github/workflows"


def embed(text, indent):
    for name in ("details.py", "ProjectLogger.cs"):
        payload = (base / "reporting" / name).read_text().rstrip()
        pattern = rf"(^ +cat > [^\n]*?/{re.escape(name)}. <<'SOURCE'\n).*?^ +SOURCE$"
        body = textwrap.indent(payload, " "*indent) + "\n" + " "*indent + "SOURCE"
        text = re.sub(pattern, lambda m: m[1]+body, text, flags=re.M | re.S)
    return text


if __name__ == "__main__":
    for name in ("dotnet-build", "dotnet-build-test", "dotnet-coverage"):
        path = workflows / (name+".yml")
        path.write_text(embed(path.read_text(), 10))
    path = base / "actions/dotnet-build/action.yml"
    path.write_text(embed(path.read_text(), 8))

    path = workflows / "consolidated-report.yml"
    prefix, rest = path.read_text().split("cat > reporting/consolidate.py <<'AZESP_PAYLOAD'\n", 1)
    suffix = rest.split("          AZESP_PAYLOAD\n", 1)[1]
    suffix = "          cat > reporting/validate_report.py " + suffix.split("          cat > reporting/validate_report.py ", 1)[1]
    for name in ("details.py", "native_reports.py", "export_spdx.py", "check_licenses.py",
                 "spdx_expression.py", "license-policy.json"):
        helper = (base / "reporting" / name).read_text().rstrip()
        suffix = (f"          cat > reporting/{name} <<'AZESP_PAYLOAD'\n"
                  + textwrap.indent(helper, " "*10) + "\n          AZESP_PAYLOAD\n" + suffix)
    source = (base / "reporting/consolidate.py").read_text().rstrip()
    path.write_text(prefix + "cat > reporting/consolidate.py <<'AZESP_PAYLOAD'\n"
                    + textwrap.indent(source, " "*10) + "\n          AZESP_PAYLOAD\n" + suffix)

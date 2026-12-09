import json
import sys
from pathlib import Path

def verify(path, marker):
    raw = Path(path).read_text(encoding="utf-8")
    report = json.loads(raw)
    if marker in raw or marker in json.dumps(report, ensure_ascii=False):
        raise ValueError("Unredacted synthetic marker in report")
    if not any(run.get("results") for run in report["runs"]):
        raise ValueError("Expected synthetic secret finding missing")

if __name__ == "__main__":
    try:
        verify(sys.argv[1], sys.argv[2])
    except Exception:
        sys.exit("Secret redaction verification failed")
    print("Synthetic secret finding and redaction verified")

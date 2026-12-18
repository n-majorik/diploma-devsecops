"""Summarize scanner output and fail if coverage is incomplete."""
import json
import sys
from pathlib import Path


def load_report(name):
    report = json.loads(Path(f"reports/{name}.json").read_text(encoding="utf-8"))
    if report["errors"]:
        raise SystemExit(f"{name}: {report['errors']}")
    return report


def check_coverage(name, scanned, expected):
    missing = expected - {Path(filename) for filename in scanned}
    if missing:
        raise SystemExit(f"{name}: пропущены файлы {sorted(map(str, missing))}")


bandit = load_report("bandit")
semgrep = load_report("semgrep")
application = Path("flaskr")
python_files = set(application.rglob("*.py")) | {Path("wsgi.py")}
templates = set(application.rglob("*.html"))
sql_files = set(application.rglob("*.sql"))
check_coverage("Bandit", bandit["metrics"], python_files)
check_coverage("Semgrep", semgrep["paths"]["scanned"], python_files | templates | sql_files)

print("## Статический анализ")
print(f"Проверено файлов Python — {len(python_files)}, HTML — {len(templates)}, SQL — {len(sql_files)}.")
counts = f"Находки Bandit — {len(bandit['results'])}, Semgrep — {len(semgrep['results'])}."
print(f"\n{counts}")
print(f"::notice title=SAST::{counts}", file=sys.stderr)
for item in bandit["results"]:
    print(f"- Bandit {item['test_id']} ({item['issue_severity']}) — {item['filename']}:{item['line_number']}")
for item in semgrep["results"]:
    print(f"- Semgrep {item['check_id']} ({item['extra']['severity']}) — {item['path']}:{item['start']['line']}")

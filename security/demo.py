"""Run the real decision code on isolated synthetic reports without publishing."""
import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from gateway import JOBS

script = Path(__file__).with_name("gateway.py").resolve()
reports = {
    "bandit": {"errors": [], "results": []},
    "semgrep": {"errors": [], "results": []},
    "zap": {"messages": 1, "routes": ["GET /"], "alerts": [
        {"risk": "Medium", "pluginId": "10202"}
    ]},
    "trivy-config": {"Results": [{"Target": "Dockerfile"}]},
    "trivy-image": {"Results": [{"Target": "demo-image"}]},
    "pip-audit": {"dependencies": [{"vulns": []}]},
    "gitleaks": [],
}
output = Path("gateway")
output.mkdir(exist_ok=True)
for decision, expected_status in (("ALLOW", 0), ("BLOCK", 1)):
    with TemporaryDirectory() as tmp:
        folder = Path(tmp) / "reports"
        folder.mkdir()
        if decision == "BLOCK":
            reports["trivy-image"]["Results"][0]["Vulnerabilities"] = [
                {"Severity": "HIGH", "Status": "affected"}
            ]
        for name, data in reports.items():
            (folder / f"{name}.json").write_text(json.dumps(data))
        env = dict(os.environ, JOB_RESULTS=json.dumps(dict.fromkeys(JOBS, "success")))
        run = subprocess.run([sys.executable, str(script)], cwd=tmp, env=env, stdout=subprocess.PIPE)
        result = json.loads((Path(tmp) / "gateway/decision.json").read_text(encoding="utf-8"))
        if run.returncode != expected_status or result["decision"] != decision or result["errors"]:
            raise RuntimeError(f"Unexpected result for {decision}")
        result["synthetic"] = True
        (output / f"demo-{decision.lower()}.json").write_text(
            json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        print(f"::notice title=Учебный пример::{decision}, код {run.returncode}")

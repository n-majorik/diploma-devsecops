import json

import pytest

from security.gateway import JOBS, evaluate, markdown


@pytest.fixture
def reports(tmp_path):
    clean = {
        "bandit": {"errors": [], "results": []},
        "semgrep": {"errors": [], "results": []},
        "zap": {"messages": 1, "routes": ["GET /"], "alerts": []},
        "trivy-config": {"Results": [{"Target": "Dockerfile"}]},
        "trivy-image": {"Results": [{"Target": "image"}]},
        "pip-audit": {"dependencies": [{"vulns": []}]},
        "gitleaks": [],
    }
    for name, data in clean.items():
        (tmp_path / f"{name}.json").write_text(json.dumps(data))
    return tmp_path


SUCCESS = dict.fromkeys(JOBS, "success")


@pytest.mark.parametrize("level, decision", [
    ("Medium", "ALLOW"), ("Low", "ALLOW"), ("High", "BLOCK"), ("Critical", "BLOCK")
])
def test_threshold(reports, level, decision):
    path = reports / "zap.json"
    data = json.loads(path.read_text())
    data["alerts"].append({"risk": level, "pluginId": "10202"})
    path.write_text(json.dumps(data))
    result = evaluate(reports, SUCCESS)
    assert result["decision"] == decision
    assert "CSRF" in markdown(result)


def test_secret_is_not_disclosed(reports):
    (reports / "gitleaks.json").write_text('[{"Secret":"sample-value"}]')
    result = evaluate(reports, SUCCESS)
    assert result["decision"] == "BLOCK"
    assert "sample-value" not in markdown(result)


def test_incomplete_scan(reports):
    assert evaluate(reports, {**SUCCESS, "sast": "failure"})["decision"] == "BLOCK"
    path = reports / "bandit.json"
    path.write_text("{")
    assert evaluate(reports, SUCCESS)["decision"] == "BLOCK"
    path.unlink()
    assert evaluate(reports, SUCCESS)["decision"] == "BLOCK"

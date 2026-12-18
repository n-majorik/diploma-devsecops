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


@pytest.mark.parametrize("scanner, payload", [
    ("bandit", {"errors": [], "results": [{"issue_severity": "HIGH"}]}),
    ("semgrep", {"errors": [], "results": [{"extra": {"severity": "ERROR"}}]}),
    ("trivy-image", {"Results": [{"Vulnerabilities": [{"Severity": "CRITICAL"}]}]}),
    ("trivy-config", {"Results": [{"Misconfigurations": [
        {"ID": "demo", "Status": "FAIL", "Severity": "HIGH"}
    ]}]}),
    ("pip-audit", {"dependencies": [{"vulns": [{"id": "test"}]}]}),
])
def test_other_scanners_block(reports, scanner, payload):
    (reports / f"{scanner}.json").write_text(json.dumps(payload))
    result = evaluate(reports, SUCCESS)
    assert result["decision"] == "BLOCK"
    assert not result["errors"]
    assert result["recommendations"]


def test_image_count_includes_package_statuses(tmp_path, monkeypatch):
    from security.checks import trivy_counts

    monkeypatch.chdir(tmp_path)
    folder = tmp_path / "reports"
    folder.mkdir()
    data = {"Results": [{"Vulnerabilities": [
        {"Status": "affected", "Severity": "HIGH"},
        {"Status": "fixed", "Severity": "UNKNOWN"},
    ]}]}
    (folder / "trivy-image.json").write_text(json.dumps(data))
    counts = trivy_counts("trivy-image", "Vulnerabilities")
    assert "HIGH: 1" in counts and "UNKNOWN: 1" in counts

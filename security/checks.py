"""Validate the four scanner reports and publish counts without sensitive data."""
import json
import sys
from collections import Counter
from pathlib import Path


def report(name):
    return json.loads(Path(f"reports/{name}.json").read_text(encoding="utf-8"))


def trivy_counts(name, field):
    results = report(name)["Results"]
    if not results:
        raise ValueError(f"{name}: нет данных о проверенных объектах")
    counts = Counter(
        entry["Severity"]
        for result in results
        for entry in result.get(field, [])
        if field == "Vulnerabilities" or entry.get("Status", "FAIL") == "FAIL"
    )
    return ", ".join(f"{level}: {counts[level]}" for level in
                     ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"))


def repository_summary(exit_code):
    leaks = report("gitleaks")
    if not isinstance(leaks, list):
        raise ValueError("Ожидался список результатов Gitleaks")
    dependencies = report("pip-audit")["dependencies"]
    if not dependencies or any("skip_reason" in dep for dep in dependencies):
        raise ValueError("Неполная проверка зависимостей")
    findings = sum(len(dep["vulns"]) for dep in dependencies)
    if exit_code != int(findings > 0):
        raise ValueError(f"Ошибка pip-audit, код {exit_code}")
    config = trivy_counts("trivy-config", "Misconfigurations")
    print(f"::notice title=Gitleaks::Срабатывания: {len(leaks)}")
    print(f"::notice title=pip-audit::Пакеты: {len(dependencies)}, находки: {findings}")
    print(f"::notice title=Trivy config::{config}")


if __name__ == "__main__":
    if sys.argv[1] == "image":
        print("::notice title=Trivy image::" + trivy_counts("trivy-image", "Vulnerabilities"))
    else:
        repository_summary(int(sys.argv[2]))

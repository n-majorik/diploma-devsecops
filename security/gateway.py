"""Decide whether the tested image may be published. Never print raw reports."""
import json
import os
from collections import Counter
from pathlib import Path

JOBS = {"test", "sast", "security-checks", "container"}
REPORTS = ("bandit", "semgrep", "zap", "trivy-config", "trivy-image", "gitleaks", "pip-audit")
BLOCK = {"HIGH", "CRITICAL", "SECRET", "UNKNOWN"}
LEVELS = BLOCK | {"MEDIUM", "LOW", "INFO"}
ZAP_ADVICE = {
    "10020": "Запретить встраивание страниц через frame-ancestors и X-Frame-Options.",
    "10021": "Добавить X-Content-Type-Options с режимом nosniff.",
    "10038": "Настроить Content-Security-Policy и вынести встроенные обработчики в отдельный файл.",
    "10202": "Добавить проверку CSRF-токенов для запросов, изменяющих данные.",
}


def findings(name, data):
    if name == "gitleaks":
        if not isinstance(data, list):
            raise ValueError
        for _ in data:
            yield "SECRET", "Отозвать найденный ключ, заменить его и перенести в хранилище секретов."
    elif name == "pip-audit":
        if not data["dependencies"]:
            raise ValueError
        for dep in data["dependencies"]:
            if "skip_reason" in dep:
                raise ValueError
            for _ in dep["vulns"]:
                yield "UNKNOWN", "Сверить исправленные версии в pip-audit.json и обновить зависимость."
    elif name in ("bandit", "semgrep"):
        if data["errors"]:
            raise ValueError
        for entry in data["results"]:
            if name == "bandit":
                yield entry["issue_severity"], "Проверить строку и рекомендацию по идентификатору Bandit."
            else:
                level = entry["extra"]["severity"]
                yield {"ERROR": "HIGH", "WARNING": "MEDIUM"}.get(level, level), (
                    "Проверить участок кода и применить рекомендацию правила из semgrep.json."
                )
    elif name == "zap":
        if not data["routes"] or data["messages"] < len(data["routes"]):
            raise ValueError
        for entry in data["alerts"]:
            level = entry["risk"].upper()
            if level == "INFORMATIONAL":
                yield "INFO", ""
            else:
                yield level, ZAP_ADVICE.get(str(entry["pluginId"]), "Проверить рекомендации в zap.html.")
    else:
        if not data["Results"]:
            raise ValueError
        config = name == "trivy-config"
        field = "Misconfigurations" if config else "Vulnerabilities"
        for target in data["Results"]:
            for entry in target.get(field, []):
                if config and entry.get("Status", "FAIL") != "FAIL":
                    continue
                if config:
                    advice = "Проверить параметр из trivy-config.json и применить указанное в Resolution исправление."
                    if entry.get("ID") == "DS-0026":
                        advice = "Добавить HEALTHCHECK в Dockerfile для запуска образа вне Compose."
                else:
                    advice = "Обновить пакет или базовый образ с учётом FixedVersion из trivy-image.json."
                yield entry["Severity"], advice


def evaluate(directory, jobs):
    errors = [name for name in sorted(JOBS) if jobs.get(name) != "success"]
    counts = {}
    advice = set()
    for name in REPORTS:
        levels = Counter()
        try:
            data = json.loads((directory / f"{name}.json").read_text(encoding="utf-8"))
            for level, tip in findings(name, data):
                if level not in LEVELS:
                    raise ValueError
                levels[level] += 1
                if tip:
                    advice.add(tip)
            counts[name] = dict(levels)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            print(f"::error title=Security Gateway::{name}.json — {type(error).__name__}")
            errors.append(name + ".json")
    if errors:
        advice.add("Проверить журналы обязательных заданий и повторить запуск с полными отчётами.")
    blocked = bool(errors) or any(BLOCK.intersection(row) for row in counts.values())
    return {"decision": "BLOCK" if blocked else "ALLOW", "errors": errors,
            "counts": counts, "recommendations": sorted(advice)}


def markdown(result):
    lines = ["<!-- flaskr-security-gateway -->", "## Security Gateway · " + result["decision"],
             "", "| Проверка | Срабатывания |", "|---|---|"]
    for name, levels in result["counts"].items():
        summary = ", ".join(f"{key} — {n}" for key, n in sorted(levels.items()))
        lines.append(f"| {name} | {summary or '0'} |")
    if result["errors"]:
        lines += ["", "Ошибки проверок или отчётов — " + ", ".join(result["errors"])]
    if result["recommendations"]:
        lines += ["", "### Рекомендации", ""]
        lines.extend("- " + tip for tip in result["recommendations"])
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    result = evaluate(Path("reports"), json.loads(os.environ["JOB_RESULTS"]))
    output = Path("gateway")
    output.mkdir(exist_ok=True)
    (output / "decision.json").write_text(json.dumps(result, indent=2, ensure_ascii=False))
    (output / "summary.md").write_text(markdown(result))
    print("::notice title=Security Gateway::" + result["decision"])
    if result["errors"]:
        print("::error title=Обязательные проверки::" + ", ".join(result["errors"]))
    for scanner, levels in result["counts"].items():
        for level in sorted(BLOCK.intersection(levels)):
            print(f"::error title={scanner}::{level} — {levels[level]}")
    raise SystemExit(result["decision"] != "ALLOW")

"""Exercise the disposable Flaskr instance via a loopback-only ZAP proxy."""
import html
import json
import os
import re
import secrets
import time
from collections import Counter
from http.client import HTTPConnection
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import urlencode

BASE = "http://127.0.0.1:8000"
REPORTS = Path("reports")


def zap(view, **params):
    connection = HTTPConnection("127.0.0.1", 8090, timeout=10)
    try:
        connection.request("GET", f"/JSON/{view}/?{urlencode(params)}",
                           headers={"X-ZAP-API-Key": os.environ["ZAP_API_KEY"]})
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError(f"ZAP {view}: HTTP {response.status}")
        return json.load(response)
    finally:
        connection.close()


def exercise():
    cookies = SimpleCookie()
    seen = set()

    def visit(path, form=None, redirect=None):
        method = "GET" if form is None else "POST"
        headers = {"Host": "127.0.0.1:8000"}
        if cookies:
            headers["Cookie"] = cookies.output(header="", sep=";").strip()
        body = None
        if form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            body = urlencode(form)
        proxy = HTTPConnection("127.0.0.1", 8090, timeout=15)
        try:
            proxy.request(method, BASE + path, body, headers)
            response = proxy.getresponse()
            page = response.read().decode()
            if response.status != (302 if redirect else 200) or response.getheader("Location") != redirect:
                raise RuntimeError(f"{method} {path}: HTTP {response.status}, unexpected response")
            for name, value in response.getheaders():
                if name.lower() == "set-cookie":
                    cookies.load(value)
        finally:
            proxy.close()
        route = re.sub(r"^/\d+/", "/<int:id>/", path)
        if path == "/static/style.css":
            route = "/static/<path:filename>"
        seen.add(f"{method} {route}")
        return page

    visit("/")
    visit("/hello")
    visit("/static/style.css")
    credentials = {"username": "zap-" + secrets.token_hex(5), "password": secrets.token_hex(24)}
    visit("/auth/register")
    visit("/auth/register", credentials, "/auth/login")
    visit("/auth/login")
    visit("/auth/login", credentials, "/")
    if credentials["username"] not in visit("/"):
        raise RuntimeError("Login failed")
    visit("/create")
    visit("/create", {"title": "DAST", "body": "temporary post"}, "/")
    link = re.search(r'href="/(\d+)/update"', visit("/"))
    if not link:
        raise RuntimeError("Missing edit link")
    post = "/" + link.group(1)
    visit(post + "/update")
    visit(post + "/update", {"title": "DAST", "body": "updated by CI"}, "/")
    if "updated by CI" not in visit("/"):
        raise RuntimeError("Update failed")
    visit(post + "/delete", {}, "/")
    if "updated by CI" in visit("/"):
        raise RuntimeError("Delete failed")
    visit("/auth/logout", redirect="/")
    if credentials["username"] in visit("/"):
        raise RuntimeError("Logout failed")
    return seen


def main():
    for _ in range(60):
        try:
            version = zap("core/view/version")["version"]
            break
        except OSError:
            time.sleep(2)
    else:
        raise RuntimeError("ZAP startup timed out")

    expected = set(Path("routes.txt").read_text().splitlines())
    seen = exercise()
    if seen != expected:
        raise RuntimeError(f"Route mismatch: {sorted(seen ^ expected)}")
    for _ in range(60):
        time.sleep(2)
        if int(zap("pscan/view/recordsToScan")["recordsToScan"]) == 0:
            if not zap("pscan/view/currentTasks")["currentTasks"]:
                break
    else:
        raise RuntimeError("Passive scan timed out")

    messages = int(zap("core/view/numberOfMessages", baseurl=BASE)["numberOfMessages"])
    if messages < len(seen):
        raise RuntimeError("Incomplete proxy history")
    alerts = zap("alert/view/alerts", baseurl=BASE)["alerts"]
    # Omit cookies, evidence, request bodies and other session data.
    fields = ("pluginId", "alert", "risk", "confidence", "method", "url", "solution")
    findings = [{key: alert.get(key, "") for key in fields} for alert in alerts]
    report = dict(version=version, messages=messages, routes=sorted(seen), alerts=findings)
    (REPORTS / "zap.json").write_text(json.dumps(report, ensure_ascii=False, indent=2))
    counts = Counter(item["risk"] for item in findings)
    summary = f"ZAP {version} · {len(seen)}/{len(expected)} · HTTP: {messages} · " + ", ".join(
        f"{level}: {counts[level]}" for level in ("High", "Medium", "Low", "Informational")
    )
    print(f"::notice title=DAST::{summary}")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as output:
        print("## DAST\n", summary, file=output)
        for name in sorted({item["alert"] for item in findings}):
            print(f"- {name}", file=output)
            print(f"::notice title=ZAP::{name}")
    page = ['<!doctype html><meta charset="utf-8"><title>Flaskr · ZAP</title>',
            '<style>body{font:16px/1.5 system-ui;max-width:900px;margin:3rem auto}h2{color:#17546c}</style>',
            '<h1>Flaskr · Пассивный анализ ZAP</h1>', html.escape(summary),
            '<h2>Проверенные маршруты</h2><pre>', html.escape("\n".join(sorted(seen))), '</pre>']
    for item in findings:
        row = {key: html.escape(str(value)) for key, value in item.items()}
        page.append(f"<h2>{row['risk']} · {row['alert']}</h2>"
                    f"<code>{row['method']} {row['url']}</code><p>{row['solution']}</p>")
    (REPORTS / "zap.html").write_text("\n".join(page))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"::error::{type(error).__name__}: {error}")
        raise

"""Avisa en un Issue de los errores de una rama de trabajo y lo cierra cuando el pipeline vuelve a verde.

Uso: python scripts/notify.py '<toJSON(needs)>'
"""
import json
import os
import re
import subprocess
import sys
import time

LABEL = "ci/errores"
ESCAPES = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x08\x0b-\x1f\x7f]")
FINDING = re.compile(r"BLOQUEA .+|Check: CKV\w+.+|FAILED for resource: .+|FAILED tests/.+|leaks found: .+")


def findings(log, limit=15):
    """Lineas utiles del log, sin repetir. Sin acentos graves: el texto va dentro de un bloque de codigo."""
    found = dict.fromkeys(m[0].replace("`", "'").strip()[:200] for line in ESCAPES.sub("", log.replace("\r\n", "\n")).split("\n") if (m := FINDING.search(line)))
    return list(found)[:limit]


def body(branch, sha, actor, url, failed):
    parts = [f"El pipeline encontro errores en `{branch}` (commit {sha}).", f"Autor: @{actor} · [ver ejecucion]({url})"]
    for stage, lines in failed.items():
        parts.append(f"### {stage}\n```text\n" + "\n".join(lines or ["ver el log de la etapa"]) + "\n```")
    return "\n\n".join(parts + ["Puedes seguir trabajando en esta rama. No podra entrar a `staging` hasta que quede en verde."])


def gh(*args):
    return subprocess.run(["gh", *args], capture_output=True, text=True, check=True).stdout.strip()


def job_log(repo, job_id, attempts=6, wait=5):
    """El log puede tardar unos segundos en estar disponible. Sin log, se avisa igual."""
    for attempt in range(attempts):
        try:
            return gh("api", "--allow-escape-sequences", f"repos/{repo}/actions/jobs/{job_id}/logs")
        except subprocess.CalledProcessError as error:
            print(f"log {job_id} no disponible: {error.stderr.strip()}")
            if attempt < attempts - 1:
                time.sleep(wait)
    return ""


def main(needs):
    env = os.environ
    repo, branch, url = env["GITHUB_REPOSITORY"], env["GITHUB_REF_NAME"], f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}/actions/runs/{env['GITHUB_RUN_ID']}"
    stages = [name for name, job in json.loads(needs).items() if job["result"] != "success"]
    title = f"[{branch}] Pipeline con errores"
    issues = json.loads(gh("issue", "list", "-R", repo, "--label", LABEL, "--state", "open", "--limit", "100", "--json", "number,title"))
    number = next((str(i["number"]) for i in issues if i["title"] == title), None)
    if not stages:
        if number:
            gh("issue", "close", number, "-R", repo, "--comment", f"Corregido en {env['GITHUB_SHA'][:7]}. [Ejecucion en verde]({url})")
        print("sin errores")
        return
    jobs = json.loads(gh("api", f"repos/{repo}/actions/runs/{env['GITHUB_RUN_ID']}/jobs?per_page=100"))["jobs"]
    ids = {j["name"]: j["id"] for j in jobs}
    failed = {s: findings(job_log(repo, ids[s])) if s in ids else [] for s in stages}
    text = body(branch, env["GITHUB_SHA"][:7], env["GITHUB_ACTOR"], url, failed)
    with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        summary.write(text + "\n")
    if number:
        gh("issue", "comment", number, "-R", repo, "--body", text)
    else:
        gh("label", "create", LABEL, "-R", repo, "--color", "D93F0B", "--force")
        print(gh("issue", "create", "-R", repo, "--title", title, "--label", LABEL, "--assignee", env["GITHUB_ACTOR"], "--body", text))


if __name__ == "__main__":
    main(sys.argv[1])

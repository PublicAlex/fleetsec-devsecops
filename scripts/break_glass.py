"""Decide si un commit con etapas fallidas puede pasar por break-glass.

Exige, sobre el commit exacto: PR abierto hacia main con label break-glass, aprobacion vigente de
2 responsables de CODEOWNERS distintos del autor, registro en docs/break-glass e Issue CRITICAL abierto.
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REQUIRED = 2


def owners(text):
    return {o.lower() for line in text.splitlines() if not line.startswith("#") for o in re.findall(r"@([\w-]+)", line)}


def evaluate(pr, reviews, files, issues, code_owners, sha):
    problems = []
    if pr["state"] != "open" or pr["base"]["ref"] != "main" or pr["head"]["sha"] != sha:
        problems.append("el PR no esta abierto hacia main con este commit")
    if "break-glass" not in {label["name"] for label in pr["labels"]}:
        problems.append("falta el label break-glass")
    latest = {}
    for r in reviews:  # orden cronologico: vale la ultima decision de cada persona
        if r["state"] in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            latest[r["user"]["login"].lower()] = r
    approved = {u for u, r in latest.items() if r["state"] == "APPROVED" and r["commit_id"] == sha}
    approved = (approved & code_owners) - {pr["user"]["login"].lower()}
    if len(approved) < REQUIRED:
        problems.append(f"{len(approved)} de {REQUIRED} aprobaciones de CODEOWNERS sobre este commit")
    ids = {m[1] for f in files if f["status"] == "added" and (m := re.fullmatch(r"docs/break-glass/(\d+)\.md", f["filename"]))}
    if not ids:
        problems.append("falta el registro en docs/break-glass")
    if not any(i["title"] == f"[CRITICAL] Break-glass {n}" for n in ids for i in issues):
        problems.append("falta el Issue CRITICAL abierto")
    return problems, approved


def api(path):
    out = subprocess.run(["gh", "api", "--paginate", "--slurp", path], capture_output=True, text=True, check=True).stdout
    return [item for page in json.loads(out) for item in (page if isinstance(page, list) else [page])]


def main(sha):
    repo = f"repos/{os.environ['GITHUB_REPOSITORY']}"
    code_owners = owners(Path(".github/CODEOWNERS").read_text(encoding="utf-8"))
    issues = api(f"{repo}/issues?state=open&labels=break-glass,security/critical&per_page=100")
    problems = ["no hay un PR break-glass para este commit"]
    for found in api(f"{repo}/commits/{sha}/pulls"):
        number = found["number"]
        pr = api(f"{repo}/pulls/{number}")[0]
        problems, approved = evaluate(pr, api(f"{repo}/pulls/{number}/reviews?per_page=100"),
                                      api(f"{repo}/pulls/{number}/files?per_page=100"), issues, code_owners, sha)
        if not problems:
            print(f"BREAK-GLASS autorizado en PR #{number} por {', '.join(sorted(approved))}")
            return 0
    print("\n".join(f"BLOQUEA {p}" for p in problems))
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))

"""Quality gates del pipeline. Uso: python scripts/gates.py <gate> <archivos...>"""
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

BLOCKING = {"ERROR", "HIGH", "CRITICAL"}
DOCUMENTED = re.compile(r"\S.{9,}\(\d{4}-\d{2}-\d{2}, [\w .-]+\)")
SUPPRESSION = re.compile(r"(nosemgrep|checkov:skip=\w+)\s*:?(.*)")


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def semgrep(report):
    data = load(report)
    problems = [f"error de analisis: {e.get('message', e)}" for e in data["errors"] if e.get("level") == "error"]
    if not data["paths"]["scanned"]:
        problems.append("semgrep no analizo ningun archivo")
    return problems + [
        f"{r['extra']['severity']} {r['check_id']} {r['path']}:{r['start']['line']}"
        for r in data["results"] if r["extra"]["severity"].upper() in BLOCKING and not r["extra"].get("is_ignored")]


def undocumented(path, text):
    return [f"supresion sin razon, fecha y responsable: {path}:{n}" for n, line in enumerate(text.splitlines(), 1)
            if (m := SUPPRESSION.search(line)) and not DOCUMENTED.search(m[2])]


def suppressions(*_):
    files = subprocess.run(["git", "ls-files", "app", "terraform", "Dockerfile", ".github"],
                           capture_output=True, text=True, check=True).stdout.splitlines()
    problems = [p for f in files if Path(f).is_file() for p in undocumented(f, Path(f).read_text(encoding="utf-8"))]
    allow = [a.get("description", "") for a in tomllib.loads(Path(".gitleaks.toml").read_text(encoding="utf-8")).get("allowlists", [])]
    return problems + [f"supresion de Gitleaks sin documentar: {d}" for d in allow if not DOCUMENTED.search(d)]


def cvss(vuln):
    """Mayor CVSSv3 publicado; si no hay, se asume el peor caso segun la severidad."""
    scores = [s["V3Score"] for s in vuln.get("CVSS", {}).values() if "V3Score" in s]
    return max(scores) if scores else {"CRITICAL": 10.0, "HIGH": 8.9}.get(vuln["Severity"], 0.0)


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def sca(report, requirements_in):
    lines = Path(requirements_in).read_text(encoding="utf-8").splitlines()
    direct = {normalize(re.split(r"[\[<>=!~; ]", x.strip())[0]) for x in lines if x.strip() and x[0] not in "#-"}
    results = load(report).get("Results") or []
    if not results:
        return ["trivy no encontro dependencias que analizar"]
    problems = []
    for v in (v for r in results for v in r.get("Vulnerabilities") or []):
        kind, limit = ("directa", 8.0) if normalize(v["PkgName"]) in direct else ("indirecta", 9.0)
        if cvss(v) >= limit:
            problems.append(f"{v['VulnerabilityID']} {v['PkgName']} ({kind}) CVSS {cvss(v)} >= {limit}")
    return problems


def base_image(dockerfile):
    images = re.findall(r"^FROM\s+(?:--\S+\s+)*(\S+)", Path(dockerfile).read_text(encoding="utf-8"), re.M | re.I)
    pinned = re.compile(r"^[^:@]+(?:/[^:@]+)*:(?!latest\b)[\w.-]+@sha256:[0-9a-f]{64}$")
    return [f"imagen base sin tag y digest fijos: {i}" for i in images if not pinned.match(i)] or (
        [] if images else ["Dockerfile sin FROM"])


def alerts(report, risk):
    return [a for site in load(report)["site"] for a in site["alerts"] if int(a["riskcode"]) == risk]


def zap(report):
    return [f"HIGH {a['alert']} (CWE-{a['cweid']}) x{a['count']}" for a in alerts(report, 3)]


def coverage(openapi, log, minimum=80):
    """Operaciones del OpenAPI cuyo codigo se ejecuto, segun el log de la propia app.

    Un 401 en ruta protegida, un 422 o un 429 no cuentan: la peticion no llego al endpoint.
    """
    operations = {(m.upper(), p): bool(op.get("security")) for p, ops in load(openapi)["paths"].items() for m, op in ops.items()}
    seen = set()
    for line in Path(log).read_text(encoding="utf-8").splitlines():
        m = re.search(r'"message": "([A-Z]+) (/\S*) (\d{3}) \d+ms"', line)
        if m and (key := (m[1], m[2])) in operations:
            status = int(m[3])
            if status < 500 and status not in (422, 429, 411, 413) and not (status == 401 and operations[key]):
                seen.add(key)
    percent = 100 * len(seen) / len(operations)
    print(f"cobertura autenticada del OpenAPI: {len(seen)}/{len(operations)} = {percent:.0f}%")
    missing = [f"sin cubrir: {m} {p}" for m, p in sorted(operations.keys() - seen)]
    print("\n".join(missing))
    return [] if percent >= int(minimum) else [f"cobertura {percent:.0f}% < {minimum}%"]


def jobs(raw):
    return [f"etapa {name}: {j['result']}" for name, j in json.loads(raw).items() if j["result"] != "success"]


GATES = {f.__name__.replace("_", "-"): f for f in (semgrep, suppressions, sca, base_image, zap, coverage, jobs)}

if __name__ == "__main__":
    found = GATES[sys.argv[1]](*sys.argv[2:])
    print("\n".join(f"BLOQUEA {p}" for p in found) or f"OK {sys.argv[1]}")
    sys.exit(1 if found else 0)
